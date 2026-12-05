"""Container images as a scan source — the *deployment artefact* axis.

Source code says what an application *intends*, a capture what was *observed once*, an
endpoint scan what a service *offers right now*. A container image says what is **shipped**:
which crypto libraries are actually installed, which certificates and keys were baked in,
and which TLS/SSH configuration travels with the image. That is the artefact that gets
deployed, so it is the one an inventory has to be able to read.

The design deliberately reuses everything: an image reference is turned into a *local
directory* (its layers, flattened), and from there the existing pipeline — nine source-code
detectors, X.509, keystores, configs, dependency/package readers — runs unchanged. Only the
provenance differs (``source_kind="image"``).

Accepted references (a scheme is **required** so nothing is mistaken for a path):

    docker://nginx:1.27            pull/export via docker, podman or skopeo
    podman://alpine:3.20           same, preferring podman
    oci://registry.example/app:1   same, via skopeo when available
    oci-archive:/path/to/img.tar   a local OCI archive — no container runtime needed
    docker-archive:/path/img.tar   a local `docker save` archive — no runtime needed

Two things this module refuses to do, by design:

* **It never runs the image.** Inventorying by executing the target's own package manager
  (``docker run … rpm -qa``) would execute untrusted code from the scanned artefact.
  Everything here reads files.
* **It never guesses from binaries.** No string mining in ``libcrypto.so``; a version that
  cannot be read from package metadata is reported as unknown, not estimated.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import shutil
import subprocess
import tarfile
from dataclasses import dataclass, field

# reference schemes -> preferred exporter order
_SCHEMES: dict[str, tuple[str, ...]] = {
    "docker://": ("docker", "podman", "skopeo"),
    "podman://": ("podman", "docker", "skopeo"),
    "oci://": ("skopeo", "docker", "podman"),
}
_ARCHIVE_SCHEMES = ("oci-archive:", "docker-archive:")

EXPORT_TIMEOUT = 900            # pulling + exporting a large image is slow but bounded
MAX_ARCHIVE_BYTES = 20 << 30    # refuse absurd inputs rather than fill the disk
MAX_UNPACKED_BYTES = 20 << 30
_WHITEOUT = ".wh."
_OPAQUE = ".wh..wh..opq"


@dataclass
class ImageInfo:
    """What was unpacked, for provenance in the CBOM."""

    reference: str
    root: str
    digest: str = ""                       # config digest (the image id), when known
    layers: list[str] = field(default_factory=list)
    files: int = 0
    notes: list[str] = field(default_factory=list)


# ----------------------------------------------------------------------------- #
# reference handling
# ----------------------------------------------------------------------------- #
def is_image_ref(target: str) -> bool:
    """True for a container-image reference. A scheme is required, so a plain path or a
    git URL is never mistaken for an image."""
    t = (target or "").strip().lower()
    return t.startswith(tuple(_SCHEMES)) or t.startswith(_ARCHIVE_SCHEMES)


def split_ref(target: str) -> tuple[str, str]:
    """``docker://nginx:1.27`` -> ``("docker://", "nginx:1.27")``."""
    t = (target or "").strip()
    for scheme in (*_SCHEMES, *_ARCHIVE_SCHEMES):
        if t.lower().startswith(scheme):
            return scheme, t[len(scheme):]
    return "", t


def image_display_name(target: str) -> str:
    """A short label for the inventory: the image reference, or an archive's file name."""
    scheme, rest = split_ref(target)
    if scheme in _ARCHIVE_SCHEMES:
        return os.path.basename(rest.split(":")[0]) or rest
    return rest or target


def archive_path(target: str) -> str | None:
    """The local file an ``*-archive:`` reference points at, or None for a registry ref.

    The one place that knows this mapping, so export and clean-up cannot disagree about
    whether the archive was ours to create (and therefore ours to delete)."""
    scheme, rest = split_ref(target)
    if scheme not in _ARCHIVE_SCHEMES:
        return None
    # `oci-archive:path[:tag]` may carry a tag suffix; `docker-archive:` does not
    return rest.split(":")[0] if scheme == "oci-archive:" else rest


def runtime_available(target: str = "docker://") -> str | None:
    """The first exporter on PATH that can handle this reference scheme, or None."""
    scheme, _ = split_ref(target)
    for tool in _SCHEMES.get(scheme, ("docker", "podman", "skopeo")):
        if shutil.which(tool):
            return tool
    return None


# ----------------------------------------------------------------------------- #
# export: reference -> local archive
# ----------------------------------------------------------------------------- #
def export_image(target: str, dest_tar: str) -> tuple[str, str | None]:
    """Materialise `target` as a local archive at `dest_tar`.

    Returns ``(exporter, error)``; for an ``*-archive:`` reference nothing is exported and
    the exporter is ``"file"``. Missing images are *pulled* first by docker/podman `save`,
    which is what they do implicitly, so no explicit pull step is needed."""
    local = archive_path(target)
    if local is not None:
        return "file", None if os.path.isfile(local) else f"no such archive: {local}"

    _scheme, ref = split_ref(target)
    tool = runtime_available(target)
    if not tool:
        return "", ("no container tool found — install docker, podman or skopeo, "
                    "or pass a local archive (oci-archive:/path.tar)")
    if tool == "skopeo":
        cmd = [tool, "copy", f"docker://{ref}", f"oci-archive:{dest_tar}"]
    else:
        cmd = [tool, "save", ref, "-o", dest_tar]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, text=True,
                                   timeout=EXPORT_TIMEOUT)
    except subprocess.TimeoutExpired:
        return tool, f"{tool} timed out after {EXPORT_TIMEOUT}s exporting {ref}"
    except OSError as e:
        return tool, f"{tool} failed: {e}"
    if proc.returncode != 0:
        return tool, f"{tool} exited {proc.returncode}: {proc.stderr.strip()[:300]}"
    return tool, None


# ----------------------------------------------------------------------------- #
# unpack: archive -> flattened rootfs
# ----------------------------------------------------------------------------- #
def _layer_paths(archive: tarfile.TarFile) -> tuple[list[str], str, list[str]]:
    """(layer member names in application order, config digest, notes).

    Handles both layouts a `save`/`copy` can produce: the docker one (``manifest.json``
    with a ``Layers`` list) and the OCI one (``index.json`` -> manifest blob -> layers)."""
    notes: list[str] = []
    names = set(archive.getnames())
    if "manifest.json" in names:
        try:
            manifest = json.load(archive.extractfile("manifest.json"))
            entry = manifest[0] if isinstance(manifest, list) else manifest
            digest = os.path.basename(str(entry.get("Config", ""))).replace(".json", "")
            return list(entry.get("Layers") or []), digest, notes
        except (ValueError, KeyError, IndexError, TypeError, OSError) as e:
            notes.append(f"manifest.json unreadable ({e}); trying the OCI index")
    if "index.json" in names:
        try:
            index = json.load(archive.extractfile("index.json"))
            ref = index["manifests"][0]["digest"].replace(":", "/")
            manifest = json.load(archive.extractfile(f"blobs/{ref}"))
            layers = [f"blobs/{L['digest'].replace(':', '/')}" for L in manifest["layers"]]
            digest = str(manifest.get("config", {}).get("digest", "")).split(":")[-1]
            return layers, digest, notes
        except (ValueError, KeyError, IndexError, TypeError, OSError) as e:
            notes.append(f"OCI index unreadable ({e})")
    notes.append("no manifest.json/index.json in the archive — not an image archive?")
    return [], "", notes


def _decompress(raw: bytes) -> bytes:
    if raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    if raw[:4] == b"\x28\xb5\x2f\xfd":          # zstd layers (OCI media type +zstd)
        try:
            import zstandard  # optional; only needed for zstd layers
        except ImportError as e:
            raise RuntimeError("layer is zstd-compressed; `pip install zstandard`") from e
        return zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw)).read()
    return raw


def _safe_members(layer: tarfile.TarFile):
    """Yield the members that are safe to extract, with their names normalised.

    Skipped: whiteout markers (the caller applies those), anything that would escape the
    destination (absolute paths, ``..``) and device/fifo nodes. The member's name is
    rewritten here rather than by the caller, so validating and using a path stay together."""
    for member in layer.getmembers():
        name = member.name.lstrip("./")
        if not name or name.startswith("/") or ".." in name.split("/"):
            continue
        if os.path.basename(name).startswith(_WHITEOUT):
            continue
        if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
            continue
        member.name = name
        yield member


def _apply_whiteouts(layer: tarfile.TarFile, dest: str) -> None:
    """Delete what this layer marks as removed (OCI whiteout convention)."""
    for member in layer.getmembers():
        base = os.path.basename(member.name)
        if not base.startswith(_WHITEOUT):
            continue
        parent = os.path.dirname(member.name.lstrip("./"))
        if base == _OPAQUE:                      # the whole directory content is replaced
            victim = os.path.join(dest, parent)
            if os.path.isdir(victim):
                shutil.rmtree(victim, ignore_errors=True)
                os.makedirs(victim, exist_ok=True)
            continue
        victim = os.path.join(dest, parent, base[len(_WHITEOUT):])
        if os.path.isdir(victim) and not os.path.islink(victim):
            shutil.rmtree(victim, ignore_errors=True)
        elif os.path.lexists(victim):
            try:
                os.remove(victim)
            except OSError:
                pass


def unpack_image(archive_path: str, dest: str, reference: str = "") -> ImageInfo:
    """Flatten an image archive into `dest` and describe what was unpacked.

    Layers are applied in order with the whiteout convention, so `dest` ends up holding the
    file system a container would see — which is exactly what the file-based detectors want.
    Extraction is hardened: no absolute paths, no ``..``, no device nodes, and (on Python
    3.12+) tarfile's ``data`` filter on top.
    """
    info = ImageInfo(reference=reference or archive_path, root=dest)
    if os.path.getsize(archive_path) > MAX_ARCHIVE_BYTES:
        info.notes.append(f"archive larger than {MAX_ARCHIVE_BYTES >> 30} GiB — refused")
        return info
    os.makedirs(dest, exist_ok=True)
    unpacked = 0
    truncated = False
    with tarfile.open(archive_path) as archive:
        layers, digest, notes = _layer_paths(archive)
        info.digest, info.notes = digest, notes
        for name in layers:
            if truncated:                        # the cap holds for the image, not per layer
                break
            entry = archive.extractfile(name)
            if entry is None:                    # a directory-style layer entry: skip
                continue
            try:
                raw = _decompress(entry.read())
            except (OSError, RuntimeError, gzip.BadGzipFile) as e:
                info.notes.append(f"layer {name}: {e}")
                continue
            try:
                layer = _open_tar(raw)
            except tarfile.TarError as e:
                info.notes.append(f"layer {name}: not a tar ({e})")
                continue
            with layer:
                _apply_whiteouts(layer, dest)
                for member in _safe_members(layer):
                    unpacked += max(member.size, 0)
                    if unpacked > MAX_UNPACKED_BYTES:
                        info.notes.append(
                            f"unpacked size limit of {MAX_UNPACKED_BYTES >> 30} GiB reached — "
                            "the inventory of this image is incomplete")
                        truncated = True
                        break
                    try:
                        _extract(layer, member, dest)
                    except (OSError, tarfile.TarError):
                        continue                 # one bad entry must not abort the image
                    if member.isfile():
                        info.files += 1
            info.layers.append(name)
    return info


def _open_tar(raw: bytes) -> tarfile.TarFile:
    return tarfile.open(fileobj=io.BytesIO(raw))


def materialize(target: str, workdir: str) -> ImageInfo:
    """Export `target` and flatten it under ``workdir/rootfs``.

    One call for the whole reference -> local-directory step, so `sources.resolve_target`
    treats an image exactly like a git clone: acquire, hand back a root path, clean up later.
    The intermediate archive is deleted once unpacked, so peak disk use is roughly the image
    size twice rather than for the rest of the scan.
    """
    local = archive_path(target)
    archive = local or os.path.join(workdir, "image.tar")
    _exporter, error = export_image(target, archive)
    if error:
        raise RuntimeError(error)
    info = unpack_image(archive, os.path.join(workdir, "rootfs"),
                        reference=image_display_name(target))
    if local is None:                            # we exported it, so we remove it again
        try:
            os.remove(archive)
        except OSError:
            pass
    if not info.files:
        raise RuntimeError(f"no files unpacked from {target}"
                           + (f": {info.notes[0]}" if info.notes else ""))
    return info


def _extract(layer: tarfile.TarFile, member: tarfile.TarInfo, dest: str) -> None:
    """Extract one member, replacing anything an earlier layer put in its place."""
    target = os.path.join(dest, member.name)
    if member.isdir():
        os.makedirs(target, exist_ok=True)
        return
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.lexists(target):                  # a later layer overrides an earlier file
        if os.path.isdir(target) and not os.path.islink(target):
            shutil.rmtree(target, ignore_errors=True)
        else:
            os.remove(target)
    if hasattr(tarfile, "data_filter"):
        layer.extract(member, dest, filter="data")
    else:                                        # pragma: no cover - Python < 3.12
        layer.extract(member, dest)
