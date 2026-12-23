"""Create small physical disks with identical decoded bytes, including snapshots."""
from pathlib import Path
from struct import pack, pack_into
import sys
from uuid import UUID

from disk_image_sample import vmdk

M = 1 << 20
UID = UUID("04b39da0-1cfc-4000-a20f-4ad310382041")
CHILD = UUID("bacbd79c-e498-436f-bf3a-fe24369868f8")


def vhd(raw, kind, parent=None):
    footer = bytearray(512)
    pack_into(">8sIIQI4sI4sQQHBBI", footer, 0, b"conectix", 2, 65536,
              512 if kind != 2 else (1 << 64) - 1, 1, b"test", 65536,
              b"Wi2k", len(raw), len(raw), 150, 4, 17, kind)
    footer[68:84] = (CHILD if parent else UID).bytes
    pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
    if kind == 2:
        return raw + footer
    hdr = bytearray(1024)
    count = len(raw) // M
    pack_into(">8sQQIII", hdr, 0, b"cxsparse", (1 << 64) - 1, 1536, 65536, count, M)
    if parent:
        hdr[40:56] = UID.bytes
        name = "Base.vhd".encode("utf-16be")
        hdr[64:64 + len(name)] = name
    pack_into(">I", hdr, 36, ~sum(hdr) & 0xffffffff)
    bat, payload = bytearray(b"\xff" * 512), bytearray()
    for n in range(count):
        part = raw[n*M:(n+1)*M]
        bitmap = bytearray(512)
        for i in range(M//512):
            offset = n*M + i*512
            if not parent or raw[offset:offset+512] != parent[offset:offset+512]:
                bitmap[i//8] |= 128 >> (i%8)
        if not any(bitmap) or (not parent and not any(part)):
            continue
        pack_into(">I", bat, 4*n, 4 + len(payload)//512)
        payload.extend(bitmap)
        payload.extend(part)
    return footer + hdr + bat + payload + footer


def crc32c(b):
    crc = 0xffffffff
    for value in b:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc ^ 0xffffffff


def parent_locator():
    b = bytearray(44)
    b[:16] = UUID("B04AEFB7-D19E-4A81-B789-25B8E9445913").bytes_le
    pack_into("<H", b, 18, 2)
    for n, (key, value) in enumerate([("relative_path", "Base.vhdx"),
                                      ("parent_linkage", "{"+str(UID)+"}")]):
        k, v = key.encode("utf-16le"), value.encode("utf-16le")
        pack_into("<IIHH", b, 20+n*12, len(b), len(b)+len(k), len(k), len(v))
        b.extend(k+v)
    return b


def vhdx(raw, parent=None, fixed=False):
    data = bytearray(4*M)
    data[:8] = b"vhdxfile"
    ident = CHILD if parent else UID
    for n in [1, 2]:
        h = bytearray(4096)
        pack_into("<4sIQ16s16s16sHHIQ", h, 0, b"head", 0, n, ident.bytes_le,
                  ident.bytes_le, bytes(16), 0, 1, M, M)
        pack_into("<I", h, 4, crc32c(h))
        data[n*65536:n*65536+4096] = h
    regions = bytearray(65536)
    pack_into("<4sII", regions, 0, b"regi", 0, 2)
    for i, guid in enumerate(["8B7CA206-4790-4B9A-B8FE-575F050F886E",
                              "2DC27766-F623-4200-9D64-115E9BFD4A08"]):
        pack_into("<16sQII", regions, 16+i*32, UUID(guid).bytes_le, (2+i)*M, M, 1)
    pack_into("<I", regions, 4, crc32c(regions))
    data[3*65536:5*65536] = regions*2
    items = [("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", pack("<II", M, 2 if parent else int(fixed)), 4),
             ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", pack("<Q", len(raw)), 6),
             ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", pack("<I", 512), 6),
             ("CDA348C7-445D-4471-9CC9-E9885251C556", pack("<I", 4096), 6),
             ("BECA12AB-B2E6-4523-93EF-C309E000C746", ident.bytes_le, 6)]
    if parent:
        items.append(("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C", parent_locator(), 4))
    pack_into("<8sHH", data, 2*M, b"metadata", 0, len(items))
    for i, (guid, value, flags) in enumerate(items):
        pos = 65536+i*1024
        pack_into("<16sIII", data, 2*M+32+i*32, UUID(guid).bytes_le, pos, len(value), flags)
        data[2*M+pos:2*M+pos+len(value)] = value
    bitmap = bytearray(M)
    for n in range(len(raw)//M):
        part = raw[n*M:(n+1)*M]
        if parent:
            if part == parent[n*M:(n+1)*M]:
                continue
            for i in range(n*M//512, (n+1)*M//512):
                if raw[i*512:i*512+512] != parent[i*512:i*512+512]:
                    bitmap[i//8] |= 1 << (i%8)
            # Set only changed sectors in the child to exercise the ownership map.
            part = bytes(v if bitmap[(n*M+i)//4096] & (1 << (i//512%8)) else 0
                         for i,v in enumerate(part))
        elif not fixed and not any(part):
            continue
        pack_into("<Q", data, 3*M+8*n, len(data) | (7 if parent else 6))
        data.extend(part)
    if parent:
        pack_into("<Q", data, 3*M+8*4096, len(data) | 6)
        data.extend(bitmap)
    return data


def generate(folder):
    base = (folder/"Demo.dd").read_bytes()
    raw = (folder/"Recovery.dd").read_bytes()
    for name, content in [("Base.vhd", vhd(base, 2)), ("Fixed.vhd", vhd(raw, 2)),
                          ("Dynamic.vhd", vhd(raw, 3)), ("Child.avhd", vhd(raw, 4, base)),
                          ("Base.vhdx", vhdx(base)), ("Fixed.vhdx", vhdx(raw, fixed=True)),
                          ("Dynamic.vhdx", vhdx(raw)), ("Child.avhdx", vhdx(raw, base))]:
        (folder/name).write_bytes(content)
    child = bytearray(len(raw))
    for pos in range(0,len(raw),65536):
        if raw[pos:pos+65536] != base[pos:pos+65536]:
            child[pos:pos+65536] = raw[pos:pos+65536]
    disk = vmdk(child)
    desc = ('# Disk DescriptorFile\nversion=1\nCID=87654321\nparentCID=01234567\n'
            'createType="monolithicSparse"\nparentFileNameHint="Demo.vmdk"\n'
            f'RW {len(raw)//512} SPARSE "Child.vmdk"\n')
    disk[512:11*512] = desc.encode().ljust(10*512,b"\0")
    (folder/"Child.vmdk").write_bytes(disk)
    flat = '# Disk DescriptorFile\nversion=1\nCID=01234567\nparentCID=ffffffff\ncreateType="twoGbMaxExtentFlat"\n'
    flat += 'RW 2048 FLAT "Disk-f001.vmdk" 0\nRW 8192 FLAT "Disk-f002.vmdk" 0\n'
    (folder/"Disk-f001.vmdk").write_bytes(base[:M])
    (folder/"Disk-f002.vmdk").write_bytes(base[M:])
    (folder/"Disk.vmdk").write_text(flat,encoding="ascii")
    (folder/"External.vmdk").write_text(desc.replace('"Demo.vmdk"','"Disk.vmdk"').replace(
        'monolithicSparse','twoGbMaxExtentSparse').replace('"Child.vmdk"','"Delta-s001.vmdk"'),encoding="ascii")
    disk[512:11*512] = bytes(10*512)
    pack_into("<QQ",disk,28,0,0)
    (folder/"Delta-s001.vmdk").write_bytes(disk)


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
