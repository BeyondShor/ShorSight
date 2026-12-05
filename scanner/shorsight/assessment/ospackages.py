"""Read the *installed* crypto libraries out of a distribution's package database.

In a container image the interesting cryptography is rarely declared anywhere: there is no
`requirements.txt` for the OpenSSL that the base image ships. The authoritative statement of
what is installed — and in which exact version — is the package manager's own database, and
that is a file we can read:

    apk   /lib/apk/db/installed                     line records
    dpkg  /var/lib/dpkg/status                      RFC822 paragraphs
    rpm   …/rpmdb.sqlite                            sqlite + RPM header blobs   (rpm >= 4.16)
          …/Packages                                Berkeley DB hash pages      (RHEL 8, AL2)
          …/Packages.db                             rpm's own "ndb" format      (SUSE)

Every parser here is **pure** (text/bytes in, records out), so all five formats are testable
against fixtures without a container runtime, and none of them executes anything from the
scanned image. Only packages that the knowledge base recognises as a crypto library are
returned: this is a cryptography inventory, not a general-purpose SBOM.

Versions are normalised to the upstream version, because that is what the CVE backends match:
``3.0.13-0ubuntu3.4`` (dpkg), ``3.5.5-r0`` (apk) and ``3.2.6`` + release ``2.fc41`` (rpm) all
become ``3.0.13`` / ``3.5.5`` / ``3.2.6``. An epoch (``1:1.2.3``) is dropped as well.
"""
from __future__ import annotations

import os
import re
import sqlite3
import struct
from dataclasses import dataclass, field

# where the databases live; both the historical and the /usr-merged rpm locations are probed
APK_DB = "lib/apk/db/installed"
DPKG_STATUS = "var/lib/dpkg/status"
RPM_DIRS = ("usr/lib/sysimage/rpm", "var/lib/rpm")
RPM_SQLITE = "rpmdb.sqlite"
RPM_BDB = "Packages"
RPM_NDB = "Packages.db"

_EPOCH = re.compile(r"^\d+:")


@dataclass
class OsPackage:
    """One installed package that provides cryptography."""

    package: str                 # the distribution's name, e.g. "openssl-libs"
    version: str                 # upstream version, normalised
    library: str = ""            # knowledge-base display name, e.g. "OpenSSL"
    ecosystem: str = ""          # where the CVE backend should look it up
    lookup_name: str = ""        # the package name to query with (e.g. "openssl")
    manager: str = ""            # apk | dpkg | rpm
    database: str = ""           # relative path of the database it came from


@dataclass
class OsPackages:
    """Result of reading a root filesystem's package databases."""

    packages: list[OsPackage] = field(default_factory=list)
    managers: list[str] = field(default_factory=list)   # databases actually read
    notes: list[str] = field(default_factory=list)      # detected-but-unread, etc.


def normalize_version(version: str) -> str:
    """Distribution version -> upstream version (what a CVE range is expressed in).

    Drops an epoch prefix and the distribution's own release/revision suffix. Per Debian
    policy the revision follows the *last* hyphen, and Alpine's ``-rN`` works the same way,
    so the split is from the right — an upstream version containing a hyphen survives."""
    v = _EPOCH.sub("", (version or "").strip())
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    return v


# ----------------------------------------------------------------------------- #
# apk (Alpine)
# ----------------------------------------------------------------------------- #
def parse_apk_installed(text: str) -> list[tuple[str, str]]:
    """``/lib/apk/db/installed`` -> [(name, version)].

    Records are separated by a blank line; ``P:`` is the package, ``V:`` its version."""
    out: list[tuple[str, str]] = []
    name = version = ""
    for line in text.splitlines():
        if not line.strip():
            if name:
                out.append((name, version))
            name = version = ""
            continue
        key, _, value = line.partition(":")
        if key == "P":
            name = value.strip()
        elif key == "V":
            version = value.strip()
    if name:
        out.append((name, version))
    return out


# ----------------------------------------------------------------------------- #
# dpkg (Debian / Ubuntu)
# ----------------------------------------------------------------------------- #
def parse_dpkg_status(text: str) -> list[tuple[str, str]]:
    """``/var/lib/dpkg/status`` -> [(name, version)] for *installed* packages only.

    A removed package keeps its paragraph with ``Status: deinstall ok config-files``; only
    ``install ok installed`` means the files (and therefore the crypto) are present."""
    out: list[tuple[str, str]] = []
    for para in re.split(r"\n\s*\n", text):
        if not para.strip():
            continue
        fields: dict[str, str] = {}
        for line in para.splitlines():
            if line[:1].isspace():                      # continuation line
                continue
            key, sep, value = line.partition(":")
            if sep:
                fields[key.strip().lower()] = value.strip()
        status = fields.get("status", "")
        if "installed" not in status.split() or "install" not in status.split():
            continue
        name, version = fields.get("package", ""), fields.get("version", "")
        if name:
            out.append((name, version))
    return out


# ----------------------------------------------------------------------------- #
# rpm — one header format, three storage backends
# ----------------------------------------------------------------------------- #
_RPM_TAGS = {1000: "name", 1001: "version", 1002: "release", 1022: "arch"}
_RPM_STRING_TYPES = (6, 8, 9)          # STRING, STRING_ARRAY, I18NSTRING
_RPM_HEADER_MAGIC = b"\x8e\xad\xe8\x01"
# Berkeley-DB page types, as observed in a real rpm database (page 0 is the hash metadata
# page, type 8): a type-13 hash page holds the index array, and the payload of an item too
# large for one page lives in a chain of type-7 overflow pages.
_BDB_P_OVERFLOW = 7
_BDB_P_HASH = 13
_BDB_HASH_MAGIC = 0x00061561


def parse_rpm_header(blob: bytes) -> dict[str, str]:
    """One RPM header blob -> ``{"name": …, "version": …, "release": …, "arch": …}``.

    Layout (rpm's ``lib/header.c``): ``nindex``/``hsize`` as big-endian uint32, then
    ``nindex`` index entries of 16 bytes — ``(tag, type, offset, count)``, big-endian — then
    the data store the offsets point into. Package *files* prefix an 8-byte magic; database
    blobs do not, so both are accepted."""
    if blob[:4] == _RPM_HEADER_MAGIC:
        blob = blob[8:]
    if len(blob) < 8:
        return {}
    nindex, hsize = struct.unpack(">II", blob[:8])
    start = 8 + 16 * nindex
    if nindex == 0 or nindex > 1 << 16 or start > len(blob):
        return {}
    data = blob[start:start + hsize] if hsize else blob[start:]
    out: dict[str, str] = {}
    for i in range(nindex):
        tag, typ, offset, _count = struct.unpack(
            ">iiii", blob[8 + 16 * i:24 + 16 * i])
        field_name = _RPM_TAGS.get(tag)
        if field_name is None or typ not in _RPM_STRING_TYPES:
            continue
        if not 0 <= offset < len(data):
            continue
        end = data.find(b"\x00", offset)
        if end < 0:
            continue
        out[field_name] = data[offset:end].decode("utf-8", "replace")
    return out


def _rpm_records(blobs) -> list[tuple[str, str]]:
    """Header blobs -> [(name, version-release)] — the release is kept so the caller can
    normalise it away consistently with the other package managers."""
    out: list[tuple[str, str]] = []
    for blob in blobs:
        header = parse_rpm_header(blob)
        name = header.get("name", "")
        if not name:
            continue
        version = header.get("version", "")
        release = header.get("release", "")
        out.append((name, f"{version}-{release}" if release else version))
    return out


def read_rpm_sqlite(path: str) -> list[tuple[str, str]]:
    """The sqlite backend (rpm >= 4.16: Fedora 33+, RHEL 9+): ``Packages(hnum, blob)``.

    Opened read-only and ``immutable=1`` so a stale ``-wal``/``-shm`` pair from the image
    cannot make sqlite try to recover (and write) anything."""
    uri = f"file:{path}?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as db:
        rows = db.execute("SELECT blob FROM Packages").fetchall()
    return _rpm_records(row[0] for row in rows)


def parse_rpm_bdb(data: bytes) -> list[tuple[str, str]]:
    """The Berkeley-DB hash backend (RHEL/UBI 8, CentOS 7, Amazon Linux 2).

    Page 0 is the hash metadata page (magic ``0x00061561`` at offset 12, page size at 20).
    Every page starts with a 26-byte header — ``lsn(8) pgno(4) prev(4) next(4) entries(2)
    hf_offset(2) level(1) type(1)`` — and ``P_HASH`` (type **13**) pages carry an index array
    of ``entries`` 2-byte offsets, alternating key and data, with the items themselves growing
    downwards from the end of the page. An RPM header is almost always larger than one page,
    so the data item is usually a 12-byte ``HOFFPAGE`` pointer (type byte 3) into a chain of
    ``P_OVERFLOW`` (type **8**) pages, each carrying ``hf_offset`` payload bytes."""
    if len(data) < 32:
        return []
    # the magic is written in the *writer's* byte order, which is how the file announces it
    endian = next((e for e in ("<", ">")
                   if struct.unpack_from(e + "I", data, 12)[0] == _BDB_HASH_MAGIC), "")
    if not endian:
        return []
    page_size, = struct.unpack_from(endian + "I", data, 20)
    if page_size == 0 or page_size > (1 << 20) or len(data) < page_size:
        return []

    def page_at(pgno: int) -> bytes:
        start = pgno * page_size
        return data[start:start + page_size]

    def overflow_chain(pgno: int, total: int) -> bytes:
        out = bytearray()
        seen: set[int] = set()
        while pgno and len(out) < total and pgno not in seen:
            seen.add(pgno)                            # a corrupt chain must not loop forever
            page = page_at(pgno)
            if len(page) < 26 or page[25] != _BDB_P_OVERFLOW:
                break
            next_pgno, = struct.unpack_from(endian + "I", page, 16)
            on_page, = struct.unpack_from(endian + "H", page, 22)
            out += page[26:26 + on_page]
            pgno = next_pgno
        return bytes(out[:total])

    blobs: list[bytes] = []
    for pgno in range(len(data) // page_size):
        page = page_at(pgno)
        if len(page) < page_size:
            continue
        entries, = struct.unpack_from(endian + "H", page, 20)
        if page[25] != _BDB_P_HASH or entries == 0 or entries % 2:
            continue
        if 26 + 2 * entries > page_size:              # not a plausible index array
            continue
        offsets = [struct.unpack_from(endian + "H", page, 26 + 2 * i)[0]
                   for i in range(entries)]
        for i in range(1, entries, 2):               # 0,2,4… are keys; 1,3,5… are values
            offset = offsets[i]
            if not 0 < offset < page_size:
                continue
            # items grow downwards from the end of the page: the item before this one
            # (in the index) marks where this one ends
            end = offsets[i - 1] if i else page_size
            item = page[offset:end]
            if len(item) >= 12 and item[0] == 3:     # H_OFFPAGE -> follow the chain
                pgno_off, total = struct.unpack_from(endian + "II", item, 4)
                blob = overflow_chain(pgno_off, total)
            else:
                blob = item[1:] if item else b""     # HKEYDATA: 1 type byte, then payload
            if blob[:4] == _RPM_HEADER_MAGIC or len(blob) > 8:
                blobs.append(blob)
    return _rpm_records(blobs)


# ndb magics, little-endian, verified against a real openSUSE Leap 15.6 database:
# "RpmP" file header, "Slot" slot entries, "BlbS" blob headers.
_NDB_SLOT_MAGIC = 0x746F6C53
_NDB_BLOB_MAGIC = 0x53626C42
_NDB_SLOT_SIZE = 16
_NDB_SLOTS_PER_PAGE = 4096 // _NDB_SLOT_SIZE


def parse_rpm_ndb(data: bytes) -> list[tuple[str, str]]:
    """rpm's own "ndb" backend (openSUSE / SLES).

    Layout: a 32-byte little-endian header (``RpmP``, version, generation, slot pages, four
    reserved words), then ``slot_pages`` pages of 4 KiB holding 16-byte slots
    (``Slot``, pkgidx, blkoff, blkcnt). A used slot points at ``blkoff * 16``, where a
    16-byte blob header (``BloS``, pkgidx, checksum, length) precedes the RPM header blob."""
    if len(data) < 32 or data[:4] != b"RpmP":
        return []
    _magic, _version, _generation, slot_pages = struct.unpack_from("<IIII", data, 0)
    if slot_pages == 0 or slot_pages > 1 << 16:
        return []
    blobs: list[bytes] = []
    # the 32-byte file header occupies the first two slot positions of the first page
    slot_count = slot_pages * _NDB_SLOTS_PER_PAGE - 2
    for i in range(slot_count):
        start = 32 + _NDB_SLOT_SIZE * i
        if start + 16 > len(data):
            break
        magic, _pkgidx, blkoff, _blkcnt = struct.unpack_from("<IIII", data, start)
        if magic != _NDB_SLOT_MAGIC:
            continue
        if not blkoff:                                # free slot
            continue
        head = blkoff * _NDB_SLOT_SIZE
        if head + 16 > len(data):
            continue
        blob_magic, _pkgidx2, _cksum, length = struct.unpack_from("<IIII", data, head)
        if blob_magic != _NDB_BLOB_MAGIC:
            continue
        if length and head + 16 + length <= len(data):
            blobs.append(data[head + 16:head + 16 + length])
    return _rpm_records(blobs)


# ----------------------------------------------------------------------------- #
# collection over a root filesystem
# ----------------------------------------------------------------------------- #
def _read(path: str, binary: bool = False):
    try:
        if binary:
            with open(path, "rb") as fh:
                return fh.read()
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def collect_os_packages(root: str, kb) -> OsPackages:
    """Read every package database under `root` and keep the crypto-relevant packages.

    `root` is a flattened image (or any root filesystem). A database that exists but cannot
    be read is reported in ``notes`` rather than silently skipped — an unreadable rpm backend
    must not look like "this image ships no cryptography"."""
    result = OsPackages()

    def add(records, manager: str, database: str) -> None:
        for name, version in records:
            identity = kb.os_package_identity(name)
            if not identity:
                continue
            library, ecosystem, lookup, _cpe = identity
            result.packages.append(OsPackage(
                package=name, version=normalize_version(version), library=library,
                ecosystem=ecosystem, lookup_name=lookup, manager=manager,
                database=database))
        if manager not in result.managers:
            result.managers.append(manager)

    apk = os.path.join(root, APK_DB)
    if os.path.isfile(apk):
        text = _read(apk)
        if text is None:
            result.notes.append(f"{APK_DB}: unreadable")
        else:
            add(parse_apk_installed(text), "apk", APK_DB)

    dpkg = os.path.join(root, DPKG_STATUS)
    if os.path.isfile(dpkg):
        text = _read(dpkg)
        if text is None:
            result.notes.append(f"{DPKG_STATUS}: unreadable")
        else:
            add(parse_dpkg_status(text), "dpkg", DPKG_STATUS)

    # one rpm database per root: some images ship /var/lib/rpm as a real directory holding
    # the same database as the /usr-merged location, so stop after the first one that answers
    rpm_seen = False
    for rpm_dir in RPM_DIRS:
        if rpm_seen:
            break
        base = os.path.join(root, rpm_dir)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        sqlite_path = os.path.join(base, RPM_SQLITE)
        bdb_path = os.path.join(base, RPM_BDB)
        ndb_path = os.path.join(base, RPM_NDB)
        if os.path.isfile(sqlite_path):
            rpm_seen = True
            try:
                add(read_rpm_sqlite(sqlite_path), "rpm", f"{rpm_dir}/{RPM_SQLITE}")
            except sqlite3.Error as e:
                result.notes.append(f"{rpm_dir}/{RPM_SQLITE}: sqlite error ({e})")
        elif os.path.isfile(bdb_path):
            rpm_seen = True
            data = _read(bdb_path, binary=True)
            records = parse_rpm_bdb(data) if data else []
            if records:
                add(records, "rpm", f"{rpm_dir}/{RPM_BDB}")
            else:
                result.notes.append(
                    f"{rpm_dir}/{RPM_BDB}: Berkeley-DB rpm database could not be read — "
                    "installed OS packages are NOT part of this inventory")
        elif os.path.isfile(ndb_path):
            rpm_seen = True
            data = _read(ndb_path, binary=True)
            records = parse_rpm_ndb(data) if data else []
            if records:
                add(records, "rpm", f"{rpm_dir}/{RPM_NDB}")
            else:
                result.notes.append(
                    f"{rpm_dir}/{RPM_NDB}: rpm 'ndb' database could not be read — "
                    "installed OS packages are NOT part of this inventory")
    return result
