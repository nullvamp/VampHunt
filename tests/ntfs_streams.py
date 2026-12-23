"""Create NTFS disk reader fixtures without modifying the source image."""
import argparse
import hashlib
from pathlib import Path
import struct


def generate(source, target):
    data = bytearray(source.read_bytes())
    if hashlib.sha256(data).hexdigest() != "e3612c182b8010e3599b5eb93bff427c7d824e85bdc2ddbe46e378e3ba814eb9":
        raise ValueError("Expected testdata/testfs1 from the ntfs 0.4.0 crate")

    original = data.copy()

    def put(at, fmt, *args):
        struct.pack_into("<" + fmt, data, at, *args)

    # Record 65, file-with-12345. Append a resident named $DATA attribute.
    record = 82944
    attr = record + 384
    name = "Zone.Identifier".encode("utf-16-le")
    text = b"[ZoneTransfer]\r\nZoneId=3\r\n"
    put(attr, "IIBBHHHIH", 128, 88, 0, len(name) // 2, 24, 0, 4, len(text), 56)
    data[attr + 24:attr + 24 + len(name)] = name
    data[attr + 56:attr + 56 + len(text)] = text
    put(attr + 88, "II", 0xffffffff, 0)
    put(record + 24, "I", 480)
    put(record + 40, "H", 5)

    # Record 66, 1000-bytes-file. One LZNT1 cluster and 15 sparse clusters.
    record = 83968
    attr = record + 352
    put(record + 112, "I", 0x820)
    put(record + 24, "I", 448)
    put(attr, "IIBBHHHQQHHIQQQQ", 128, 88, 1, 0, 72, 1, 2, 0, 15, 72, 4, 0, 8192, 1000, 1000, 512)
    data[attr + 72:attr + 88] = bytes.fromhex("21 01 07 0a 01 0f 00") + bytes(9)
    put(attr + 88, "II", 0xffffffff, 0)
    pos = 0xa07 * 512
    data[pos:pos + 1024] = bytes(1024)
    put(pos, "HBBH", 0xb003, 2, 65, 996)
    target.mkdir(exist_ok=True, parents=True)
    with (target / "streams.img").open("xb") as out:
        out.write(data)

    # Give record 66 two separated free clusters, then delete the record.
    data = original
    put(record + 16, "HH", 2, 0)
    put(record + 22, "H", 0)
    data[16 * 512 + 8] &= ~4
    data[record + 416:record + 424] = bytes.fromhex("21 01 01 0d 11 01 09 00")
    data[3329 * 512:3330 * 512] = b"a" * 512
    data[3338 * 512:3339 * 512] = b"b" * 512

    # Move its index entry into slack, restoring the sector tails before
    # moving entries and regenerating the update sequence array afterward.
    start = 0x228 * 512
    tail = start + 24 + 0x6f0
    entry = start + 1240
    for i in range(8):
        end = start + 512 * (i + 1)
        data[end - 2:end] = data[start + 42 + i * 2:start + 44 + i * 2]
    put(start + 28, "I", 0x6f0 - 112)
    data[entry:tail] = data[entry + 112:tail] + data[entry:entry + 112]
    for i in range(8):
        end = start + 512 * (i + 1)
        data[start + 42 + i * 2:start + 44 + i * 2] = data[end - 2:end]
        data[end - 2:end] = data[start + 40:start + 42]
    with (target / "fragments.img").open("xb") as out:
        out.write(data)
    # Mark only the second fragment as reused in the volume bitmap.
    data[0x235 * 512 + 3338 // 8] |= 1 << (3338 % 8)
    with (target / "reused.img").open("xb") as out:
        out.write(data)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("testfs1", type=Path)
    args.add_argument("target", type=Path)
    options = args.parse_args()
    generate(options.testfs1, options.target)
