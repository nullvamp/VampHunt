"""Generate a self-contained, synthetic DFIR sample. No mount or admin rights needed."""
from pathlib import Path
from struct import pack_into, pack
import sys
import zlib


def record(name, cluster, size=0, directory=False):
    base, _, ext = name.partition(".")
    short = f"{base.upper()[:8]:8}{ext.upper():3}".encode()
    alias = bytearray(32)
    alias[:11] = short
    alias[11] = 16 if directory else 32
    pack_into("<HHHI", alias, 22, 0x5000, 0x5c81, cluster, size)
    checksum = 0
    for byte in short:
        checksum = (((checksum & 1) << 7) + (checksum >> 1) + byte) & 255
    long = bytearray(32)
    long[0], long[11], long[13] = 0x41, 15, checksum
    encoded = (name + "\0").encode("utf-16-le").ljust(26, b"\xff")
    long[1:11], long[14:26], long[28:32] = encoded[:10], encoded[10:22], encoded[22:]
    return long + alias


def volume():
    b = bytearray(8192 * 512)
    b[:11] = b"\xeb\x3c\x90MSDOS5.0"
    pack_into("<HBHBHHBHHHII", b, 11, 512, 1, 1, 2, 512, 8192, 248, 32, 63, 255, 2048, 0)
    b[38] = 41
    b[43:62] = b"VAMPHUNT   FAT16   "
    b[510:512] = b"\x55\xaa"
    for sector in (1, 33):
        pack_into("<11H", b, sector * 512, 0xfff8, *([65535] * 10))

    def put(cluster, data):
        assert len(data) <= 512
        offset = (95 + cluster) * 512
        b[offset:offset + len(data)] = data

    def links(cluster, parent):
        return b"".join(pack("<11sB14xH4x", n.ljust(11), 16, c)
                        for n, c in [(b".", cluster), (b"..", parent)])

    def file(name, cluster, text):
        data = text.encode()
        put(cluster, data)
        return record(name, cluster, len(data))

    root = record("etc", 2, directory=True) + record("var", 3, directory=True)
    root += file("note.txt", 9, "VampHunt disk image sample\n")
    b[65 * 512:65 * 512 + len(root)] = root
    put(2, links(2, 0) + file("os-release", 10, "ID=debian\nPRETTY_NAME=Debian\n") +
        file("hostname", 5, "demo-node\n") +
        file("passwd", 6, "root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n") +
        file("group", 7, "sudo:x:27:sam\n"))
    put(3, links(3, 0) + record("log", 4, directory=True))
    log = "".join(f"2026-12-01T10:00:0{i}Z demo-node sshd[4]: {action} password for root from 192.0.2.7 port 2300 ssh2\n"
                  for i, action in enumerate(["Failed"] * 3 + ["Accepted"]))
    put(4, links(4, 3) + file("auth.log", 8, log))
    return b


def vmdk(raw, compressed=False):
    sectors = len(raw) // 512
    kind = "streamOptimized" if compressed else "monolithicSparse"
    data = bytearray(65536)
    pack_into("<4sIIQQQQIQQQ", data, 0, b"KDMV", 3 if compressed else 1,
              0x30001 if compressed else 1, sectors, 128, 1, 10, 512, 0, 11, 128)
    data[73:77] = b"\n \r\n"
    data[77] = int(compressed)
    desc = ('# Disk DescriptorFile\nversion=1\nCID=01234567\nparentCID=ffffffff\n'
            f'createType="{kind}"\nRW {sectors} SPARSE "Demo.vmdk"\n').encode()
    data[512:512 + len(desc)] = desc
    pack_into("<I", data, 11 * 512, 12)
    for n in range(0, len(raw), 65536):
        grain = raw[n:n+65536]
        if not any(grain):
            continue
        pack_into("<I", data, 12 * 512 + 4 * (n // 65536), len(data) // 512)
        if compressed:
            grain = zlib.compress(grain)
            data.extend(pack("<QI", n // 512, len(grain)))
        data.extend(grain)
        data.extend(bytes(-len(data) % 512))
    return data


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True, parents=True)
    raw = bytearray(2048 * 512)
    raw[450] = 6
    pack_into("<II", raw, 454, 2048, 8192)
    raw[510:512] = b"\x55\xaa"
    raw.extend(volume())
    (out / "Demo.dd").write_bytes(raw)
    (out / "Demo.vmdk").write_bytes(vmdk(raw))
    # A deleted record with readable data and one pointing to an active file.
    root = (2048 + 65) * 512 + 192
    lost = b"VampHunt deleted marker\n"
    for index, (name, cluster) in enumerate([("lost.txt", 11), ("reused.txt", 9)]):
        entry = record(name, cluster, len(lost))[-32:]
        entry[0] = 0xe5
        pos = root + index * 32
        raw[pos:pos+32] = entry
    pos = (2048 + 106) * 512
    raw[pos:pos+len(lost)] = lost
    def chunk(key, value):
        return pack(">I", len(value)) + key + value + pack(">I", zlib.crc32(key + value))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(4))) + chunk(b"IEND", b"")
    free = b"VampHunt free space marker\n" + png
    pos = (2048 + 110) * 512
    raw[pos:pos+len(free)] = free
    (out / "Recovery.vmdk").write_bytes(vmdk(raw))
    if "--fixtures" in sys.argv:
        (out / "Recovery.dd").write_bytes(raw)
        (out / "compressed.vmdk").write_bytes(vmdk(raw, True))
        (out / "single.img").write_bytes(volume())
