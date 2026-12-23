"""Build a small offline collection for testing Mac file activity records."""

import argparse
import base64
import datetime
import plistlib
import struct
import zlib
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

    prefs = "Users/dana/Library/Preferences/"
    support = "Users/dana/Library/Application Support/"
    shared = support + "com.apple.sharedfilelist/"
    recent = shared + "com.apple.LSSharedFileList.ApplicationRecentDocuments/"

    def bookmark(path):
        data = bytearray(4)
        refs = bytearray()
        for part in path.strip("/").split("/"):
            b = part.encode()
            refs += struct.pack("<I", len(data))
            data += struct.pack("<II", len(b), 0x101) + b
            data += bytes(-len(data) % 4)
        array = len(data)
        data += struct.pack("<II", len(refs), 0x601) + refs
        data[:4] = struct.pack("<I", len(data))
        data += struct.pack("<8I", 24, 0xFFFFFFFE, 1, 0, 1, 0x1004, array, 0)
        return b"book" + struct.pack("<III", 48 + len(data), 0, 48) + bytes(32) + data

    ref = plistlib.UID
    put_plist(
        recent + "com.apple.Preview.sfl3",
        {
            "$archiver": "NSKeyedArchiver",
            "$version": 100000,
            "$top": {"root": ref(1)},
            "$objects": [
                "$null",
                {"NS.keys": [ref(2)], "NS.objects": [ref(3)]},
                "items",
                {"NS.objects": [ref(4), ref(5), ref(6)]},
                {
                    "Name": "Brief.pdf",
                    "Bookmark": {
                        "NS.data": bookmark("/Users/dana/Documents/Brief.pdf")
                    },
                    "CustomItemProperties": {
                        "com.apple.LSSharedFileList.DateLastSeen": {
                            "NS.time": float(
                                (when - datetime.datetime(2001, 1, 1)).total_seconds()
                            )
                        }
                    },
                },
                {
                    "Name": "Brief.pdf",
                    "Bookmark": bookmark("/Users/dana/Desktop/Brief.pdf"),
                },
                {"Name": "LICENSE", "Bookmark": bookmark("/LICENSE")},
            ],
        },
    )
    put_plist(
        shared + "com.apple.LSSharedFileList.RecentApplications.sfl2",
        {
            "items": [
                {"Name": "Review.app", "Bookmark": bookmark("/private/tmp/Review.app")}
            ]
        },
    )
    put_plist(
        prefs + "com.apple.finder.plist",
        {
            "FXRecentFolders": [
                {
                    "name": "Documents",
                    "file-bookmark": bookmark("/Users/dana/Documents"),
                }
            ],
            "SGTRecentFileSearches": [{"name": "EXCLUDED_SEARCH", "type": "name"}],
        },
    )
    put_plist(
        prefs + ".GlobalPreferences.plist",
        {"NSNavRecentPlaces": ["file:///Users/dana/Working%20Files"]},
    )
    put_plist(
        prefs + "com.apple.recentitems.plist",
        {
            "RecentDocuments": {
                "CustomListItems": [
                    {
                        "Name": "Checklist <2>.pdf",
                        "Bookmark": bookmark("/Users/dana/Documents/Checklist <2>.pdf"),
                    }
                ]
            }
        },
    )
    put_plist(
        support + "com.apple.spotlight.Shortcuts",
        {
            "EXCLUDED_SHORTCUT": {
                "DISPLAY_NAME": "Review.pkg",
                "URL": "file:///Users/dana/Downloads/Review.pkg",
                "LAST_USED": at(20),
            }
        },
    )
    put_plist(
        "Users/dana/Library/Safari/Downloads.plist",
        {
            "DownloadHistory": [
                {
                    "DownloadEntryPath": "/Users/dana/Downloads/Review.pkg",
                    "DownloadEntryURL": "https://example.test/Review.pkg",
                    "DownloadEntryDateAddedKey": at(-80),
                    "DownloadEntryDateFinishedKey": at(-70),
                }
            ]
        },
    )
    # Synthetic .DS_Store generated with atlas-dsstore. Brief 2.pdf has
    # an original name, Old.pdf is absent, and Folder has a nested item.
    put(
        "Users/dana/.Trash/.DS_Store",
        zlib.decompress(
            base64.b64decode(
                "eNrt100LgkAQBuDXkjLq0KV7l6BTUb8gRDpFHaTulgZBX6QeuvXTG9eVLCkQukTvA9u4s8OOLEIKwLBjfwRYeIyCio41GQbQBhEREf28ahqspvz05P+9xSMh+juG6biOnb7kvy+SMdHxlkZD5ys6mjxKop+SfNs3YeOCHQJs0cUYA5zhY3uO1rM4jC5S0YeLK0JEUnPAECucsEcs14Fkh3DgyZonV0uZB7JbkvUlc1RZR+o3uv4oleHHrnPdtZGr0Kvqjqequ5/0yd1jp1T3112ynk95mdexULPimZTrV9wn6/iywkeSiIiIiIiIvukO0/lQ3Q=="
            )
        ),
    )
    put("Users/dana/.Trash/Brief 2.pdf", "EXCLUDED_CONTENT")
    put("Users/dana/.Trash/Folder/Note.txt", "EXCLUDED_CONTENT")
    put(".Trashes/501/Field.txt", "EXCLUDED_CONTENT")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New folder for the synthetic files")
    generate(parser.parse_args().output)
