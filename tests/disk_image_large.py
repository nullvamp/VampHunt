"""Exercise VampHunt's disk reader past one million records without mounting an image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into
import subprocess
import tempfile
import time


MARKER = b"Record after the first million\n"
FOLDERS = 128
CLUSTERS = 128
SLOTS = CLUSTERS * 2048 // 32 - 2


def entry(name, cluster=0, size=0, directory=False):
    return pack("<11sB10xHHHI", name.ljust(11), 16 if directory else 32,
                0x5000, 0x5C81, cluster, size)


def generate(path, live=False):
    # FAT16, 2 KiB clusters. Each folder occupies a contiguous chain.
    image = bytearray(64 * 1024 * 1024)
    image[:11] = b"\xeb\x3c\x90MSDOS5.0"
    pack_into("<HBHBHHBHHHII", image, 11, 512, 4, 1, 2, 512, 0, 248, 128,
              63, 255, 0, len(image) // 512)
    image[38] = 41
    image[43:62] = b"VAMPHUNT   FAT16   "
    image[510:512] = b"\x55\xaa"
    fat = bytearray(128 * 512)
    pack_into("<HHH", fat, 0, 0xfff8, 65535, 65535)
    root = 257 * 512
    data = root + 32 * 512
    image[root:root+32] = entry(b"NOTE    TXT", 2, 5)
    image[data:data+5] = b"live\n"
    names = b"".join(entry((b"X" if live else b"\xe5") + f"{i:07d}TXT".encode())
                     for i in range(SLOTS))
    for folder in range(FOLDERS):
        first = 3 + folder * CLUSTERS
        pos = root + 32 * (folder + 1)
        image[pos:pos+32] = entry(f"DIR{folder:05d}".encode(), first, directory=True)
        for cluster in range(first, first + CLUSTERS):
            nxt = cluster + 1 if cluster < first + CLUSTERS - 1 else 65535
            pack_into("<H", fat, cluster * 2, nxt)
        start = data + (first-2) * 2048
        image[start:start+CLUSTERS*2048] = (
            entry(b".", first, directory=True) + entry(b"..", directory=True) + names
        )
    for sector in (1, 129):
        image[sector*512:(sector+128)*512] = fat
    free_cluster = 3 + FOLDERS * CLUSTERS
    off = data + (free_cluster-2) * 2048
    image[off-32:off] = entry(b"\xe5ARKER  TXT", free_cluster, len(MARKER))
    image[off:off+len(MARKER)] = MARKER
    path.write_bytes(image)


def run(exe, live):
    with tempfile.TemporaryDirectory(prefix="vh-large-") as work:
        root = Path(work)
        source = root / "large.dd"
        generate(source, live)
        digest = sha256(source.read_bytes()).hexdigest()
        stage = root / ".vh-disk-test"
        stage.mkdir()
        req = dict(source=str(source), stage=str(stage), directory="Disk-test",
                   recovery=dict(deleted=True, unallocated=True, artifacts_only=live))
        start = time.monotonic()
        with subprocess.Popen([str(exe), "--read-disk-image"], stdin=subprocess.PIPE,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
            proc.stdin.write((json.dumps(req) + "\n").encode())
            proc.stdin.flush()
            try:
                proc.wait(timeout=300)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        result = json.loads((stage / "result.json").read_text(encoding="utf-8"))
        print("Read in %.2fs" % (time.monotonic() - start), flush=True)
        assert "Ok" in result, result
        summary = result["Ok"]
        assert digest == summary["sha256"] == sha256(source.read_bytes()).hexdigest()
        recovery = summary["volumes"][0]["recovery"]
        print("Live test" if live else "Deleted test", recovery, flush=True)
        assert not recovery["warnings"]
        assert recovery["deleted_files"] == 1
        assert recovery["metadata_only"] == (0 if live else FOLDERS * SLOTS - 1)
        if live:
            assert summary["deferred_files"] >= FOLDERS * SLOTS - 1
        else:
            assert (stage / "data/Volume-01/NOTE.TXT").read_bytes() == b"live\n"
        assert recovery["free_bytes"] > 0 and recovery["chunks"] > 0
        files = list((stage / "data/Recovered").rglob("_ARKER.TXT"))
        assert len(files) == 1 and files[0].read_bytes() == MARKER
        marker_hash = sha256(MARKER).hexdigest()
        with (stage / "files.jsonl").open("rb") as audit:
            rows = [(i, json.loads(row)) for i, row in enumerate(audit, 1)
                    if b"_ARKER.TXT" in row]
        assert len(rows) == 1
        index, record = rows[0]
        assert record["sha256"] == marker_hash
        assert record["recovery"]["method"] == "deleted"
        if not live:
            assert index > 1_000_000, index
            print("Marker at audit row", index, flush=True)
        print("Verified marker bytes, audit hash and read-only source", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("--live", action="store_true", help="Put the million entries in the live tree")
    args = cli.parse_args()
    run(args.exe.resolve(), args.live)
