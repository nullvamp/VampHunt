"""Build a synthetic offline case with distinct Trash outcomes on separate Macs."""
import argparse
import gzip
import struct
from pathlib import Path

from mac_files_sample import generate

ORIGIN = "/Users/dana/Documents/"
TRASH = "/Users/dana/.Trash/"
WHEN = 1797753600  # 2026-12-20 08:00:00 UTC


def audit(code, seconds, fid, paths, status=0):
    body = struct.pack(">BIIIIIIIII", 0x24, 501, 501, 20, 501, 20, 1215, 40, 0, 0)
    for i, path in enumerate(paths):
        raw = path.encode() + b"\0"
        body += struct.pack(">BH", 0x23, len(raw)) + raw
        if i == 0:
            body += struct.pack(">B16xQI", 0x3E, fid, 0)
    body += struct.pack(">BBI", 0x27, status, 0)
    n = 25 + len(body)
    header = struct.pack(">BIBHHII", 0x14, n, 11, code, 0, WHEN + seconds, 375)
    return header + body + struct.pack(">BHI", 0x13, 0xB105, n)


def journal(rows):
    records = b"".join(
        path.lstrip("/").encode() + b"\0" + struct.pack("<QIQi", n, 0x800000 | flag, fid, 0)
        for n, (path, flag, fid) in enumerate(rows, 410)
    )
    return gzip.compress(b"3SLD" + struct.pack("<II", 0, len(records) + 12) + records, mtime=0)


def sample(root):
    generate(root)
    metadata = (root / "Users/dana/.Trash/.DS_Store").read_bytes()

    def put(name, content):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    old = [ORIGIN + "Old.pdf", TRASH + "Old.pdf"]
    brief = [ORIGIN + "Brief.pdf", TRASH + "Brief 2.pdf"]
    trail = "private/var/audit/20261220070000.20261220090000"
    put(trail, b"".join([
        audit(42, 3, 91, old, 1),
        audit(42, 10, 91, old),
        audit(6, 20, 91, [old[1]]),
        audit(42, 23, 92, ["/System/Volumes/Data" + p for p in brief]),
        audit(6, 24, 92, [brief[1]], 1),
        audit(42, 30, 93, [ORIGIN + "Audit-only.pdf", TRASH + "Audit-only.pdf"]),
    ]))
    put(".fseventsd/000000000000019a", journal([
        (old[0], 8, 91), (old[1], 8, 91), (old[1], 2, 91), (brief[1], 8, 92)
    ]))
    put("Restore" + TRASH + ".DS_Store", metadata)
    put("Restore/" + trail, audit(42, 11, 91, old) + audit(42, 19, 91, old[::-1]))
    put("Bracket" + TRASH + ".DS_Store", metadata)
    put("Bracket/" + trail, audit(10, 5, 91, [old[0]]) + audit(10, 55, 91, [old[1]]))
    put("Bracket/.fseventsd/000000000000019a", journal([(p, 8, 91) for p in old]))
    for folder in ["Studio", "Multiple", "Different"]:
        before = f"{folder}/Snapshots/20261220T080000Z"
        after = f"{folder}/Snapshots/20261220T090000Z"
        put(before + brief[0], b"same file")
        put(after + brief[1], b"same file" if folder != "Different" else b"different")
        put(after + TRASH + ".DS_Store", metadata)
        if folder == "Multiple":
            put(before + ORIGIN + "Another.pdf", b"same file")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    sample(parser.parse_args().output)
