"""Build a small offline collection for testing Mac network and device records."""

import argparse
import datetime
import gzip
import json
import plistlib
import sqlite3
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

    when = datetime.datetime(2026, 12, 21, 8, 30)

    def at(n):
        return when + datetime.timedelta(seconds=n)

    def put_plist(name, value):
        put(name, plistlib.dumps(value, fmt=plistlib.FMT_BINARY))

    sc = "Library/Preferences/SystemConfiguration/"
    put_plist(
        sc + "NetworkInterfaces.plist",
        {
            "Interfaces": [
                {"BSD Name": "en0", "IOMACAddress": bytes.fromhex("020000000009")}
            ]
        },
    )
    put_plist(
        "Library/Preferences/com.apple.wifi.known-networks.plist",
        {
            "wifi.network.ssid.4775657374": {
                "SSID": b"Guest",
                "AddedAt": at(-30),
                "JoinedByUserAt": at(0),
                "LastDiscoveredAt": at(5),
                "SupportedSecurityTypes": ["Open"],
                "BSSList": [{"BSSID": "02:00:00:00:00:02", "LastAssociatedAt": at(2)}],
            },
            "wifi.network.ssid.43616665": {
                "SSID": b"Cafe",
                "SupportedSecurityTypes": ["Open"],
                "LastDiscoveredAt": at(4),
            },
            "wifi.network.ssid.6775657374": {
                "SSID": b"guest",
                "SupportedSecurityTypes": ["Open"],
                "JoinedBySystemAt": at(3),
            },
        },
    )
    put(
        sc + "com.apple.airport.preferences.plist",
        plistlib.dumps(
            {
                "KnownNetworks": {
                    "Office": {
                        "SSIDString": "Office",
                        "SecurityType": "WPA2 Personal",
                        "LastConnected": at(-600),
                        "BSSIDHistory": [
                            {"BSSID": "02:00:00:00:00:01", "Timestamp": at(-600)}
                        ],
                    }
                }
            }
        ),
    )
    put_plist(
        "private/var/db/dhcpclient/leases/en0-1,02_00_00_00_00_09",
        {
            "SSID": "Guest",
            "LeaseStartDate": at(12),
            "LeaseLength": 3600,
            "IPAddress": "192.0.2.27",
            "RouterIPAddress": "192.0.2.1",
            "RouterHardwareAddress": bytes.fromhex("020000000001"),
            "PacketData": b"EXCLUDED_PACKET",
        },
    )
    db = sample / "private/var/networkd/db/netusage.sqlite"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    t = int((when - datetime.datetime(2001, 1, 1)).total_seconds())
    con.executescript(f"""
        CREATE TABLE ZPROCESS(Z_PK INTEGER PRIMARY KEY,ZPROCNAME TEXT,ZFIRSTTIMESTAMP REAL,ZTIMESTAMP REAL);
        CREATE TABLE ZLIVEUSAGE(Z_PK INTEGER PRIMARY KEY,ZHASPROCESS INTEGER,ZTIMESTAMP REAL,ZWIFIIN INTEGER,ZWIFIOUT INTEGER,ZWIREDIN INTEGER,ZWIREDOUT INTEGER);
        CREATE TABLE ZNETWORKATTACHMENT(Z_PK INTEGER PRIMARY KEY,ZIDENTIFIER TEXT,ZFIRSTTIMESTAMP REAL,ZTIMESTAMP REAL);
        CREATE TABLE ZLIVEROUTEPERF(Z_PK INTEGER PRIMARY KEY,ZHASNETWORKATTACHMENT INTEGER,ZTIMESTAMP REAL,ZBYTESIN INTEGER,ZBYTESOUT INTEGER);
        INSERT INTO ZPROCESS VALUES(1,'StudioSync',{t - 40000},{t + 25}),(2,'Browser',{t - 900},{t + 18});
        INSERT INTO ZLIVEUSAGE VALUES(1,1,{t - 10000},400,1073741824,50,100),(2,2,{t - 700},1024,1073741823,0,0);
        INSERT INTO ZNETWORKATTACHMENT VALUES(2,'Guest',{t + 4},{t + 30});
        INSERT INTO ZLIVEROUTEPERF VALUES(1,2,{t + 15},920,1800);
    """)
    con.close()
    volume = {
        "_name": "Field <Drive>",
        "volume_uuid": "22222222-3333-4444-5555-666666666666",
        "mount_point": "/Volumes/Field",
        "file_system": "ExFAT",
        "bsd_name": "disk5s1",
    }
    put(
        "hardware.json",
        json.dumps(
            {
                "SPUSBDataType": [
                    {
                        "_name": "USB Bus",
                        "_items": [
                            {
                                "_name": "Field SSD",
                                "vendor_id": "0x1234",
                                "product_id": "0x0001",
                                "serial_num": "LAB-001",
                                "Media": [{"bsd_name": "disk5", "volumes": [volume]}],
                            }
                        ],
                    }
                ],
                "SPStorageDataType": [
                    dict(
                        volume,
                        physical_drive={"protocol": "USB", "is_internal_disk": "no"},
                    ),
                    {
                        "_name": "System",
                        "bsd_name": "disk3s1",
                        "mount_point": "/",
                        "physical_drive": {
                            "protocol": "Apple Fabric",
                            "is_internal_disk": "yes",
                        },
                    },
                ],
            }
        ),
    )

    def log(n, proc, msg):
        return json.dumps(
            {
                "eventType": "logEvent",
                "timestamp": at(n).isoformat() + "Z",
                "processImagePath": proc,
                "eventMessage": msg,
                "processID": 0,
                "userID": 0,
                "bootUUID": "11111111-2222-3333-4444-555555555555",
                "machTimestamp": str(n * 1000000),
            }
        )

    daemon = "/usr/libexec/diskarbitrationd"
    put(
        "devices.ndjson",
        "\n".join(
            [
                log(
                    80,
                    "/kernel",
                    "USBMSC Identifier (non-unique): LAB-001 0x1234 0x0001 0x100",
                ),
                log(85, daemon, "mounted disk, id = /dev/disk5s1, success."),
                log(90, daemon, "mounted disk, id = /dev/disk6s1, failure."),
                log(240, daemon, "unmounted disk, id = /dev/disk5s1, success."),
                log(
                    255, "/usr/bin/logger", "mounted disk, id = /dev/disk3s1, success."
                ),
            ]
        )
        + "\n",
    )
    changes = b"".join(
        b"Volumes/Field\0" + struct.pack("<QI", i, flag)
        for i, flag in [(100, 0x02000000), (150, 0x04000000)]
    )
    put(
        ".fseventsd/0000000000000001",
        gzip.compress(
            b"1SLD" + struct.pack("<II", 0, len(changes) + 12) + changes, mtime=0
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New folder for the synthetic files")
    generate(parser.parse_args().output)
