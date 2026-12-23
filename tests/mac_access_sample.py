"""Build a small offline collection for testing Mac Terminal and access records."""

import argparse
import base64
import datetime
import gzip
import hashlib
import json
import plistlib
import struct
from pathlib import Path


def generate(sample):
    sample.mkdir(parents=True)

    def put(name, content):
        path = sample / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)

    put(
        "System/Library/CoreServices/SystemVersion.plist",
        plistlib.dumps({"ProductName": "macOS", "ProductVersion": "15.2"}),
    )
    put(
        "Library/Preferences/SystemConfiguration/preferences.plist",
        plistlib.dumps(
            {"System": {"Network": {"HostNames": {"LocalHostName": "Studio-Mac"}}}}
        ),
    )
    put(
        "private/var/db/dslocal/nodes/Default/users/dana.plist",
        plistlib.dumps(
            {
                "uid": ["501"],
                "gid": ["20"],
                "name": ["dana"],
                "home": ["/Users/dana"],
                "shell": ["/bin/zsh"],
                "generateduid": ["36EDE222-19B5-444C-AFAD-000000000501"],
            }
        ),
    )
    when = datetime.datetime(2026, 12, 21, 8, 30, tzinfo=datetime.UTC)

    def stamp(n):
        return (when + datetime.timedelta(seconds=n)).isoformat().replace("+00:00", "Z")

    ts = int(when.timestamp())
    put(
        "Users/dana/.zsh_history",
        f": {ts}:0;pwd\n: {ts + 31}:0;sudo /usr/bin/id EXCLUDED_ARGUMENT\n: {ts + 50}:0;echo 'example'\n",
    )
    put(
        "Users/dana/.zsh_sessions/DEMO-01.historynew",
        f": {ts + 10}:1;/usr/bin/whoami\n",
    )
    put(
        "Users/dana/.zsh_sessions/DEMO-01.session",
        f'echo Restored session: "$(/bin/date -r {ts + 120})"\n',
    )
    put("Users/dana/.bash_sessions/DEMO-02.history", f"#{ts + 18}\nls\n")
    put("Users/dana/.zprofile", "source /private/tmp/training-profile.sh\n")
    put("private/etc/sudoers.d/training", "dana ALL=(ALL:ALL) NOPASSWD: ALL\n")
    put(
        "private/etc/ssh/sshd_config",
        "PermitRootLogin no\nMatch User training\nPasswordAuthentication no\n",
    )
    # Deterministic test bytes in the public-key wire format.
    blob = (
        struct.pack(">I", 11)
        + b"ssh-ed25519"
        + struct.pack(">I", 32)
        + bytes(range(32))
    )
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip(
        "="
    )
    key = "ssh-ed25519 " + base64.b64encode(blob).decode()
    put("Users/dana/.ssh/authorized_keys", f"restrict {key} EXCLUDED_COMMENT\n")
    put("Users/dana/.ssh/known_hosts", f"[host.example]:2222 {key}\n")
    lines = [
        f"{stamp(n)} Studio-Mac sshd[220]: Failed password for dana from 192.0.2.14 port 5022 ssh2"
        for n in (1, 7, 14)
    ]
    lines.extend(
        [
            f"{stamp(19)} Studio-Mac sshd[220]: Accepted publickey for dana from 192.0.2.14 port 5022 ssh2: ED25519 {fp}",
            f"{stamp(33)} Studio-Mac sudo[401]: dana : TTY=ttys001 ; PWD=/Users/dana ; USER=root ; COMMAND=/usr/bin/id EXCLUDED_ARGUMENT",
            f"{stamp(40)} Studio-Mac screensharingd[302]: Authentication: SUCCEEDED :: User Name: dana :: Viewer Address: 192.0.2.25 :: Type: DH",
        ]
    )
    put("private/var/log/system.log", "\n".join(lines) + "\n")
    put(
        "private/var/log/system.log.0.gz",
        gzip.compress(
            b"Dec 20 12:04:00 Studio-Mac sshd[990]: Failed password for dana from 192.0.2.14 port 4000 ssh2\n",
            mtime=0,
        ),
    )

    def log(n, process, msg):
        return json.dumps(
            {
                "eventType": "logEvent",
                "timestamp": stamp(n),
                "processImagePath": process,
                "eventMessage": msg,
                "processID": 821,
                "userID": 0,
                "bootUUID": "11111111-2222-3333-4444-555555555555",
                "machTimestamp": str(n * 1000000),
            }
        )

    put(
        "access.ndjson",
        "\n".join(
            [
                log(
                    45,
                    "/usr/sbin/sshd",
                    "Accepted publickey for root from 198.51.100.4 port 4402 ssh2",
                ),
                log(
                    70,
                    "/usr/libexec/screensharingd",
                    "Authentication: FAILED :: User Name: dana :: Viewer Address: 192.0.2.25 :: Type: DH",
                ),
                log(
                    80,
                    "/usr/bin/sudo",
                    "dana : user NOT in sudoers ; TTY=ttys001 ; PWD=/Users/dana ; USER=root ; COMMAND=/bin/date",
                ),
            ]
        )
        + "\n",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New folder for the synthetic files")
    generate(parser.parse_args().output)
