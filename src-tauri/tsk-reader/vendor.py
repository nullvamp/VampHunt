"""Regenerate the offline source archive from Sleuth Kit's official release tarball."""
import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path

src = Path(sys.argv[1])
if hashlib.sha256(src.read_bytes()).hexdigest() != "3a8c1e7d18a9b81f3e5e8aa78313974aceaafc6e051d636bc92cd7168286eca9":
    raise SystemExit("Unexpected Sleuth Kit archive checksum")
with tarfile.open(src) as tar, zipfile.ZipFile(Path(__file__).with_name("sleuthkit-4.15.0.zip"), "w") as out:
    for member in sorted(tar, key=lambda m: m.name):
        name = member.name.removeprefix("sleuthkit-4.15.0/")
        if not member.isfile():
            continue
        if name == "tsk/auto/guid.cpp" or name.startswith("licenses/") or (name.startswith("tsk/") and (
            name.endswith((".h", ".hpp", ".inc")) or
            (name.split("/")[1] in ("base","vs","fs","pool","util","img")
             and name.endswith((".c", ".cpp")) and name != "tsk/base/crc.c")
        )):
            out.writestr(zipfile.ZipInfo(name), tar.extractfile(member).read(), zipfile.ZIP_DEFLATED)
