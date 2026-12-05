"""Tests for the container-image source: unpacking, and reading what is installed.

The image archives are built here rather than pulled, so the whole suite runs without a
container runtime and without network. The rpm Berkeley-DB and ndb backends are additionally
verified against *real* distribution images by `bench/validate_images.py` (report §12).
"""
import io
import json
import os
import sqlite3
import struct
import tarfile

import pytest
from shorsight.assessment import installed, ospackages
from shorsight.images import (
    ImageInfo,
    image_display_name,
    is_image_ref,
    split_ref,
    unpack_image,
)
from shorsight.knowledge.base import default_knowledge_base
from shorsight.model import AssetType
from shorsight.scanner import scan_target

KB = default_knowledge_base()


# --------------------------------------------------------------------------- #
# building image archives
# --------------------------------------------------------------------------- #
def _layer(entries: dict) -> bytes:
    """A layer tar. `entries` maps a member name to bytes (file) or None (directory)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, payload in entries.items():
            if payload is None:
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
                continue
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _image(tmp_path, layers: list[dict], name="img.tar") -> str:
    """A `docker save`-style archive (manifest.json + layer blobs) at tmp_path/name."""
    path = tmp_path / name
    with tarfile.open(path, "w") as tar:
        names = []
        for i, entries in enumerate(layers):
            blob = _layer(entries)
            member = f"blobs/sha256/layer{i}"
            info = tarfile.TarInfo(member)
            info.size = len(blob)
            tar.addfile(info, io.BytesIO(blob))
            names.append(member)
        manifest = json.dumps([{"Config": "blobs/sha256/deadbeef.json",
                                "RepoTags": ["local/test:1"], "Layers": names}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    return str(path)


# --------------------------------------------------------------------------- #
# reference handling
# --------------------------------------------------------------------------- #
def test_image_ref_detection():
    assert is_image_ref("docker://nginx:1.27")
    assert is_image_ref("oci-archive:/tmp/img.tar")
    assert is_image_ref("PODMAN://alpine:3.20")            # scheme is case-insensitive
    # a scheme is required, so nothing else is mistaken for an image
    assert not is_image_ref("/srv/app")
    assert not is_image_ref("https://github.com/o/r")
    assert not is_image_ref("nginx:1.27")
    assert split_ref("docker://nginx:1.27") == ("docker://", "nginx:1.27")
    assert image_display_name("docker://nginx:1.27") == "nginx:1.27"
    assert image_display_name("oci-archive:/tmp/img.tar") == "img.tar"


# --------------------------------------------------------------------------- #
# unpacking
# --------------------------------------------------------------------------- #
def test_layers_are_applied_in_order(tmp_path):
    archive = _image(tmp_path, [
        {"etc/ssl/openssl.cnf": b"first", "etc/keep": b"kept"},
        {"etc/ssl/openssl.cnf": b"second"},                # later layer wins
    ])
    info = unpack_image(archive, str(tmp_path / "root"))
    root = tmp_path / "root"
    assert (root / "etc/ssl/openssl.cnf").read_bytes() == b"second"
    assert (root / "etc/keep").read_bytes() == b"kept"
    assert info.files >= 3 and info.digest == "deadbeef" and len(info.layers) == 2


def test_whiteouts_delete_and_opaque_clears(tmp_path):
    archive = _image(tmp_path, [
        {"etc/ssl/cert.pem": b"x", "etc/ssl/other.pem": b"y",
         "var/lib/keys/a.key": b"k"},
        {"etc/ssl/.wh.cert.pem": b"", "var/lib/keys/.wh..wh..opq": b""},
    ])
    unpack_image(archive, str(tmp_path / "root"))
    root = tmp_path / "root"
    assert not (root / "etc/ssl/cert.pem").exists()        # whiteout removed the file
    assert (root / "etc/ssl/other.pem").exists()           # its sibling survived
    assert (root / "var/lib/keys").is_dir()
    assert list((root / "var/lib/keys").iterdir()) == []    # opaque cleared the directory


def test_unpack_refuses_path_escape(tmp_path):
    archive = _image(tmp_path, [{"../escaped": b"nope", "/abs": b"nope",
                                 "etc/ok": b"yes"}])
    unpack_image(archive, str(tmp_path / "root"))
    assert (tmp_path / "root/etc/ok").exists()
    assert not (tmp_path / "escaped").exists()
    assert not os.path.exists("/abs")


def test_unpack_reports_a_non_image_archive(tmp_path):
    plain = tmp_path / "plain.tar"
    with tarfile.open(plain, "w") as tar:
        info = tarfile.TarInfo("hello.txt")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"hi"))
    info = unpack_image(str(plain), str(tmp_path / "root"))
    assert info.files == 0 and info.notes and "manifest" in info.notes[0]


# --------------------------------------------------------------------------- #
# OS package databases
# --------------------------------------------------------------------------- #
_APK_DB = """C:Q1abc=
P:musl
V:1.2.5-r0
A:x86_64

C:Q1def=
P:libcrypto3
V:3.5.5-r0
A:x86_64

C:Q1ghi=
P:libgcrypt
V:1.10.3-r0
"""

_DPKG_STATUS = """Package: coreutils
Status: install ok installed
Version: 9.4-3ubuntu6

Package: libssl3t64
Status: install ok installed
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit
 shared libraries

Package: libgnutls30t64
Status: deinstall ok config-files
Version: 3.8.3-1.1ubuntu3
"""


def test_apk_and_dpkg_parsers():
    assert ("libcrypto3", "3.5.5-r0") in ospackages.parse_apk_installed(_APK_DB)
    assert len(ospackages.parse_apk_installed(_APK_DB)) == 3
    dpkg = ospackages.parse_dpkg_status(_DPKG_STATUS)
    assert ("libssl3t64", "3.0.13-0ubuntu3.4") in dpkg
    # a removed package keeps its paragraph but not its files -> must not be inventoried
    assert not any(name == "libgnutls30t64" for name, _ in dpkg)


def test_version_normalisation():
    assert ospackages.normalize_version("3.5.5-r0") == "3.5.5"
    assert ospackages.normalize_version("3.0.13-0ubuntu3.4") == "3.0.13"
    assert ospackages.normalize_version("1:1.1.1w-r1") == "1.1.1w"
    assert ospackages.normalize_version("3.2.6") == "3.2.6"


def _rpm_blob(name: str, version: str, release: str) -> bytes:
    """An RPM header blob as the databases store it: count/size, index entries, data."""
    tags = [(1000, name), (1001, version), (1002, release)]
    index, data = b"", b""
    for tag, value in tags:
        index += struct.pack(">iiii", tag, 6, len(data), 1)
        data += value.encode() + b"\x00"
    return struct.pack(">II", len(tags), len(data)) + index + data


def test_rpm_header_parser():
    header = ospackages.parse_rpm_header(_rpm_blob("openssl-libs", "3.2.6", "2.fc41"))
    assert header == {"name": "openssl-libs", "version": "3.2.6", "release": "2.fc41"}
    # a package *file* header carries an 8-byte magic the database blobs do not
    with_magic = b"\x8e\xad\xe8\x01" + b"\x00" * 4 + _rpm_blob("nss", "3.101", "1")
    assert ospackages.parse_rpm_header(with_magic)["name"] == "nss"
    assert ospackages.parse_rpm_header(b"") == {}
    assert ospackages.parse_rpm_header(b"\x00" * 8) == {}


def test_rpm_sqlite_backend(tmp_path):
    path = tmp_path / "rpmdb.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")
        for name, version, release in [("openssl-libs", "3.2.6", "2.fc41"),
                                       ("bash", "5.2.32", "1.fc41")]:
            db.execute("INSERT INTO Packages (blob) VALUES (?)",
                       (_rpm_blob(name, version, release),))
    records = ospackages.read_rpm_sqlite(str(path))
    assert ("openssl-libs", "3.2.6-2.fc41") in records and len(records) == 2


def _ndb(blobs: list[bytes]) -> bytes:
    """A minimal rpm 'ndb' ``Packages.db``, laid out like a real one.

    Page 0 is the 32-byte header ('RpmP', version, generation, slot pages) followed by
    16-byte 'Slot' entries filling the rest of the 4 KiB page; a slot's ``blkoff`` counts
    16-byte blocks from the start of the file to a 'BlbS' blob header. Magics and offsets
    were read off an openSUSE Leap 15.6 database — the format has no public specification,
    so a fixture that merely mirrored the parser would prove nothing."""
    slot_pages = 1
    head = struct.pack("<IIII", 0x506D7052, 0, 1, slot_pages) + b"\x00" * 16   # 'RpmP'
    slots = bytearray()
    body = bytearray()
    base_blocks = (slot_pages * 4096) // 16          # the blobs start after the slot page
    for i, blob in enumerate(blobs, start=1):
        blkoff = base_blocks + len(body) // 16
        body += struct.pack("<IIII", 0x53626C42, i, 0, len(blob)) + blob      # 'BlbS'
        body += b"\x00" * (-len(body) % 16)          # blocks are 16-byte aligned
        slots += struct.pack("<IIII", 0x746F6C53, i, blkoff, 1)               # 'Slot'
    page0 = (head + bytes(slots)).ljust(slot_pages * 4096, b"\x00")
    return page0 + bytes(body)


def test_rpm_ndb_backend():
    data = _ndb([_rpm_blob("libopenssl3", "3.1.4", "150600.5.3"),
                 _rpm_blob("libgcrypt20", "1.10.3", "1.1")])
    records = ospackages.parse_rpm_ndb(data)
    assert ("libopenssl3", "3.1.4-150600.5.3") in records
    assert ("libgcrypt20", "1.10.3-1.1") in records
    assert ospackages.parse_rpm_ndb(b"nope") == []


def test_collect_os_packages_maps_to_libraries(tmp_path):
    root = tmp_path / "rootfs"
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").write_text(_APK_DB)
    result = ospackages.collect_os_packages(str(root), KB)
    by_library = {p.library: p for p in result.packages}
    # musl is not cryptography and must not enter a cryptography inventory
    assert set(by_library) == {"OpenSSL", "libgcrypt"}
    assert by_library["OpenSSL"].version == "3.5.5"
    assert by_library["OpenSSL"].ecosystem == "conan"
    assert by_library["OpenSSL"].lookup_name == "openssl"
    assert result.managers == ["apk"]


def test_unreadable_rpm_backend_is_reported_not_ignored(tmp_path):
    """A database we cannot read must never look like "this image has no cryptography"."""
    root = tmp_path / "rootfs"
    (root / "var/lib/rpm").mkdir(parents=True)
    (root / "var/lib/rpm/Packages").write_bytes(b"\x00" * 64)      # not a valid BDB file
    result = ospackages.collect_os_packages(str(root), KB)
    assert result.packages == []
    assert result.notes and "NOT part of this inventory" in result.notes[0]


# --------------------------------------------------------------------------- #
# installed language distributions
# --------------------------------------------------------------------------- #
def test_installed_distributions(tmp_path):
    root = tmp_path / "rootfs"
    dist = root / "usr/lib/python3.12/site-packages/cryptography-44.0.0.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: cryptography\n"
                                   "Version: 44.0.0\nSummary: x\n")
    other = root / "usr/lib/python3.12/site-packages/requests-2.32.3.dist-info"
    other.mkdir(parents=True)
    (other / "METADATA").write_text("Name: requests\nVersion: 2.32.3\n")
    node = root / "app/node_modules/jsonwebtoken"
    node.mkdir(parents=True)
    (node / "package.json").write_text(json.dumps({"name": "jsonwebtoken", "version": "9.0.2"}))
    plain = root / "app/package.json"          # outside node_modules: a manifest, not installed
    plain.write_text(json.dumps({"name": "my-app", "version": "0.0.1"}))

    packages = installed.collect_distributions(str(root), KB)
    found = {(p.library, p.name, p.version, p.origin) for p in packages}
    assert ("pyca/cryptography", "cryptography", "44.0.0", "dist-info") in found
    assert ("jsonwebtoken", "jsonwebtoken", "9.0.2", "node_modules") in found
    assert all(p.name != "my-app" for p in packages)
    # `requests` is catalogued (it is a TLS client) — but a non-crypto package would not be
    assert "requests" in {p.name for p in packages}


def test_installed_becomes_library_assets_and_exact_versions(tmp_path):
    root = tmp_path / "rootfs"
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").write_text(_APK_DB)
    packages, notes = installed.collect(str(root), KB)
    assert notes == []
    fs = installed.findings(packages)
    assert fs and all(f.asset_type == AssetType.LIBRARY for f in fs)
    assert {f.library for f in fs} == {"OpenSSL", "libgcrypt"}
    assert all(f.location.file.endswith("installed") for f in fs)
    deps = installed.as_dependencies(packages)
    assert deps["conan"]["openssl"].version == "3.5.5"
    assert deps["conan"]["openssl"].exact is True          # installed == exactly this version


def test_installed_jar_is_identified_by_metadata_and_by_name(tmp_path):
    """A JAR states its own `groupId:artifactId` — and if it doesn't, its file name is the
    only identifier left, so the artifactId has to resolve too."""
    import zipfile
    root = tmp_path / "rootfs" / "opt" / "app" / "lib"
    root.mkdir(parents=True)
    with zipfile.ZipFile(root / "bc.jar", "w") as jar:
        jar.writestr("META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties",
                     "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78.1\n")
    with zipfile.ZipFile(root / "bcprov-jdk18on-1.77.jar", "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")   # no Maven metadata
    with zipfile.ZipFile(root / "commons-io-2.16.1.jar", "w") as jar:     # not cryptography
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")

    found = {(p.name, p.version, p.library)
             for p in installed.collect_distributions(str(tmp_path / "rootfs"), KB)}
    assert ("org.bouncycastle:bcprov-jdk18on", "1.78.1", "Bouncy Castle") in found
    assert ("bcprov-jdk18on", "1.77", "Bouncy Castle") in found
    assert not any(name.startswith("commons-io") for name, _v, _lib in found)


def test_pkg_info_and_pom_properties_parsers():
    assert installed.parse_pkg_info("Name: PyJWT\nVersion: 2.9.0\n") == ("PyJWT", "2.9.0")
    assert installed.parse_pkg_info("nothing here") == ("", "")
    pom = "groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.78.1\n"
    assert installed.parse_pom_properties(pom) == ("org.bouncycastle:bcprov-jdk18on", "1.78.1")
    assert installed.parse_pom_properties("version=1.0") == ("", "")


# --------------------------------------------------------------------------- #
# end to end through the scanner
# --------------------------------------------------------------------------- #
def test_scan_of_a_local_image_archive(tmp_path):
    """A full scan of an image archive: no runtime needed, and every source contributes."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from test_certs import _cert  # the X.509 fixture builder, shared
    cert = tmp_path / "c.pem"
    cert.write_bytes(_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048),
                           hashes.SHA256(), cn="image.example"))
    dist_meta = b"Name: cryptography\nVersion: 44.0.0\n"
    archive = _image(tmp_path, [{
        "lib/apk/db/installed": _APK_DB.encode(),
        "etc/ssl/certs/ca.pem": cert.read_bytes(),
        "etc/ssh/sshd_config": b"Ciphers aes256-ctr,3des-cbc\nMACs hmac-md5\n",
        "usr/lib/python3.12/site-packages/cryptography-44.0.0.dist-info/METADATA": dist_meta,
    }], name="full.tar")

    result = scan_target(f"oci-archive:{archive}", kb=KB)
    kinds = {f.location.source_kind for f in result.findings}
    canon = {f.algorithm.canonical for f in result.findings if f.algorithm}
    libs = {f.library for f in result.findings if f.asset_type == AssetType.LIBRARY}
    assert result.sources[0]["kind"] == "image"
    assert result.sources[0]["digest"] == "deadbeef"
    assert {"certificate", "config", "image"} <= kinds
    assert {"RSA-2048", "SHA-256"} <= canon                # the baked-in certificate
    assert {"AES-256-CTR", "3DES", "MD5"} <= canon         # the shipped sshd config
    assert {"OpenSSL", "libgcrypt", "pyca/cryptography"} <= libs
    assert result.dependencies["conan"]["openssl"].version == "3.5.5"
    assert result.dependencies["pypi"]["cryptography"].version == "44.0.0"


def test_image_info_defaults():
    info = ImageInfo(reference="x", root="/tmp/x")
    assert info.layers == [] and info.notes == [] and info.files == 0
