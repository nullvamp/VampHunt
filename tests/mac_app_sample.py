"""Generate an offline Mac application and browser collection for mac_app_sample_workflow."""

import argparse
import bz2
import datetime
import json
import plistlib
import sqlite3
import struct
from pathlib import Path


def generate(sample):
    sample.mkdir(parents=True)

    def put(rel, data):
        f = sample / rel
        f.parent.mkdir(exist_ok=True, parents=True)
        f.write_bytes(data)

    def plist(rel, obj):
        put(rel, plistlib.dumps(obj))

    plist(
        "System/Library/CoreServices/SystemVersion.plist",
        {
            "ProductName": "macOS",
            "ProductVersion": "15.2",
            "ProductBuildVersion": "24C101",
        },
    )
    plist(
        "Library/Preferences/SystemConfiguration/preferences.plist",
        {
            "System": {
                "System": {"ComputerName": "Studio Mac"},
                "Network": {"HostNames": {"LocalHostName": "Studio-Mac"}},
            }
        },
    )
    plist(
        "private/var/db/dslocal/nodes/Default/users/dana.plist",
        {
            "uid": ["501"],
            "gid": ["20"],
            "name": ["dana"],
            "home": ["/Users/dana"],
            "shell": ["/bin/zsh"],
            "realname": ["Dana"],
            "generateduid": ["36EDE222-19B5-444C-AFAD-000000000501"],
        },
    )

    def appdb(rel, sql):
        path = sample / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path)
        try:
            db.executescript(sql)
        finally:
            db.close()

    def database(rel, sql):
        appdb(Path("Users/dana/Library") / rel, sql)

    t = datetime.datetime(2026, 12, 21, 8, 30)
    sec = int((t - datetime.datetime(2001, 1, 1)).total_seconds())
    chrome = int((t - datetime.datetime(1601, 1, 1)).total_seconds() * 1e6)
    unix = int((t - datetime.datetime(1970, 1, 1)).total_seconds() * 1e6)
    database(
        "Safari/History.db",
        f"""
     CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT);
     CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item,visit_time,title,load_successful,redirect_source,redirect_destination);
     INSERT INTO history_items VALUES(1,'https://training.example/notes');
     INSERT INTO history_visits VALUES(5,1,{sec - 50}.5,'Field notes',1,NULL,NULL);
    """,
    )
    plist(
        "Users/dana/Library/Safari/Downloads.plist",
        {
            "DownloadHistory": [
                {
                    "DownloadEntryURL": "https://training.example/notes.pdf",
                    "DownloadEntryPath": "~/Downloads/Notes.pdf",
                    "DownloadEntryDateAddedKey": t - datetime.timedelta(seconds=45),
                    "DownloadEntryDateFinishedKey": t - datetime.timedelta(seconds=40),
                    "DownloadEntryProgressBytesSoFar": 920,
                    "DownloadEntryProgressTotalToLoad": 920,
                    "DownloadEntryIdentifier": "TRAINING-SAFARI",
                }
            ]
        },
    )
    database(
        "Application Support/Google/Chrome/Default/History",
        f"""
     CREATE TABLE visits(id INTEGER PRIMARY KEY,url,visit_time,from_visit,transition,visit_duration);
     CREATE TABLE urls(id INTEGER PRIMARY KEY,url,title);
     CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time,end_time,target_path,received_bytes,total_bytes,state,opened,referrer,tab_url,mime_type);
     CREATE TABLE downloads_url_chains(id,chain_index,url);
     INSERT INTO urls VALUES(1,'https://training.example/orders','Order details');
     INSERT INTO visits VALUES(19,1,{chrome - 1000000},0,1,8430000);
     INSERT INTO downloads VALUES(31,{chrome},{chrome + 2000000},'/Users/dana/Downloads/Invoice.pdf.pkg',900,900,1,0,'https://training.example/orders','https://training.example/orders','application/octet-stream');
     INSERT INTO downloads_url_chains VALUES (31,1,'https://cdn.example/Invoice.pdf.pkg'),(31,0,'https://training.example/download/31');
    """,
    )
    database(
        "Application Support/Firefox/Profiles/demo.default-release/places.sqlite",
        f"""
     CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id,visit_date,from_visit,visit_type);
     CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url,title);
     INSERT INTO moz_places VALUES(12,'https://training.example/help','Help center');
     INSERT INTO moz_historyvisits VALUES(14,12,{unix + 72000000},0,1);
    """,
    )
    database(
        "Preferences/com.apple.LaunchServices.QuarantineEventsV2",
        f"""
     CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineAgentName,LSQuarantineAgentBundleIdentifier,LSQuarantineDataURLString,LSQuarantineOriginURLString,LSQuarantineEventIdentifier,LSQuarantineTypeNumber);
     INSERT INTO LSQuarantineEvent VALUES({sec + 1},'Google Chrome','com.google.Chrome','https://cdn.example/Invoice.pdf.pkg','https://training.example/orders','TRAINING-Q1',0),
     ({sec - 42},'Safari','com.apple.Safari','https://training.example/notes.pdf','https://training.example/notes','TRAINING-Q2',0);
    """,
    )
    database(
        "Application Support/Knowledge/knowledgeC.db",
        f"""
     CREATE TABLE ZOBJECT(Z_PK INTEGER PRIMARY KEY,ZSTREAMNAME,ZSTARTDATE,ZENDDATE,ZVALUESTRING,ZSOURCE);
     CREATE TABLE ZSOURCE(Z_PK INTEGER PRIMARY KEY,ZDEVICEID);
     INSERT INTO ZSOURCE VALUES(1,'DEMO-A'),(2,'DEMO-B');
     INSERT INTO ZOBJECT VALUES(10,'/app/usage',{sec - 70},{sec - 23},'com.apple.Safari',1),(11,'/app/inFocus',{sec - 5},{sec + 6},'com.google.Chrome',2);
    """,
    )

    def make_bom():
        def be(*n):
            return struct.pack(">" + "I" * len(n), *n)

        members = [
            ".",
            "Applications",
            "Field Viewer.app",
            "Contents",
            "MacOS",
            "Field Viewer",
        ]
        nodes = [b"", b"tree" + be(1, 2, 4096, len(members)) + b"\0", b""]
        pairs = b""
        for i, v in enumerate(members):
            k = len(nodes)
            nodes.extend(
                [
                    be(i + 1, k + 1),
                    bytes([1 if i == 5 else 2]) + bytes(30),
                    be(i) + v.encode() + b"\0",
                ]
            )
            pairs += be(k, k + 2)
        nodes[2] = struct.pack(">HHII", 1, len(members), 0, 0) + pairs
        names = be(1, 1) + b"\x05Paths"
        payload = names
        idx = be(len(nodes))
        for node in nodes:
            idx += be(32 + len(payload), len(node))
            payload += node
        return (
            b"BOMStore"
            + be(1, len(nodes) - 1, 32 + len(payload), len(idx), 32, len(names))
            + payload
            + idx
        )

    def clock(n):
        return t + datetime.timedelta(seconds=n)

    def ts(n):
        return unix // 1000000 + n

    ident = "org.example.fieldviewer"
    exe = "/Applications/Field Viewer.app/Contents/MacOS/Field Viewer"
    pkg = "org.example.fieldviewer.pkg"
    plist(
        "Library/Receipts/InstallHistory.plist",
        [
            {
                "date": clock(60),
                "displayName": "Field Viewer",
                "displayVersion": "1.2",
                "packageIdentifiers": [pkg],
                "processName": "Installer",
            }
        ],
    )
    plist(
        "private/var/db/receipts/" + pkg + ".plist",
        {
            "InstallDate": clock(59),
            "PackageIdentifier": pkg,
            "InstallPrefixPath": "",
            "PackageVersion": "1.2",
            "PackageFileName": "Invoice.pdf.pkg",
            "InstallProcessName": "Installer",
        },
    )
    put("private/var/db/receipts/" + pkg + ".bom", make_bom())
    plist(
        "Applications/Field Viewer.app/Contents/Info.plist",
        {
            "CFBundleExecutable": "Field Viewer",
            "CFBundleIdentifier": ident,
            "CFBundleShortVersionString": "1.2",
        },
    )
    log = []
    for n, msg in [
        (17, "----- Begin install -----"),
        (
            20,
            "Extracting file:///Users/dana/Downloads/Invoice.pdf.pkg (destination=/private/tmp/sandbox, uid=0)",
        ),
        (59, "Writing receipt for " + pkg + " to /private/var/db/receipts"),
        (60, "Install Succeeded"),
        (61, "----- End install -----"),
    ]:
        log.append(f"{clock(n)}+00 Studio-Mac installd[845]: PackageKit: {msg}\n")
    put("private/var/log/install.log", "".join(log).encode())
    put(
        "private/var/log/install.log.0.bz2",
        bz2.compress(
            b"2026-12-19 18:15:39+03 Studio-Mac system_installd[98]: PackageKit: Install Failed: missing package\n"
        ),
    )
    appdb(
        "private/var/db/SystemPolicyConfiguration/ExecPolicy",
        f"""
     CREATE TABLE policy_scan_cache(pk INTEGER PRIMARY KEY,bundle_id,signing_identifier,team_identifier,cdhash,policy_match,malware_result,timestamp);
     INSERT INTO policy_scan_cache VALUES(1,'{ident}','{ident}','TRAINING','0123456789012345678901234567890123456789',7,0,{ts(90)});
     CREATE TABLE provenance_tracking(pk INTEGER PRIMARY KEY,url TEXT,bundle_id,cdhash,team_identifier,signing_identifier,flags,timestamp,link_pk);
     INSERT INTO provenance_tracking VALUES(2,'/Applications/Field Viewer.app','{ident}','0123456789012345678901234567890123456789','TRAINING','{ident}',2,{ts(91)},0);
    """,
    )
    plist(
        "private/var/db/SystemPolicyConfiguration/.LastGKReject",
        {"TimeStamp": clock(-7200), "XProtectMalwareType": "Training signature"},
    )
    database(
        "Application Support/com.apple.TCC/TCC.db",
        f"""
     CREATE TABLE access(service,client,client_type,auth_value,auth_reason,indirect_object_identifier,last_modified,csreq);
     INSERT INTO access VALUES('kTCCServiceAccessibility','{ident}',0,2,2,'UNUSED',{ts(120)},'EXCLUDED_CONTROL');
     INSERT INTO access VALUES('kTCCServiceCamera','{ident}',0,0,2,'UNUSED',{ts(135)},NULL);
    """,
    )
    appdb(
        "Library/Application Support/com.apple.TCC/TCC.db",
        f"""CREATE TABLE access(service,client,client_type,allowed,prompt_count,last_modified);
     INSERT INTO access VALUES('kTCCServiceScreenCapture','/Applications/Other.app/Contents/MacOS/Other',1,0,1,{ts(32)})""",
    )
    appdb(
        "private/var/protected/xprotect/db/XPdb",
        f"""CREATE TABLE events(id INTEGER PRIMARY KEY,dt,violated_rule,exec_path,exec_signing_id,exec_cdhash,exec_team_id,responsible_path,reported);
     INSERT INTO events VALUES(19,'2026-12-21 08:32:17','Training behavior rule','{exe}','{ident}','0123456789012345678901234567890123456789','TRAINING','/sbin/launchd',1);""",
    )
    plist(
        "Users/dana/Library/Logs/DiagnosticReports/XProtect_2026-12-21-070000_Demo.diag",
        [
            {
                "XProtectSignatureName": "Demo.Signature",
                "UserAction": "Cancel",
                "LSQuarantineDataURL": "https://training.example/other?private=EXCLUDED_CONTROL",
            }
        ],
    )
    plist(
        "Users/dana/Library/LaunchAgents/org.example.fieldviewer.plist",
        {"Label": ident, "ProgramArguments": [exe], "RunAtLoad": True},
    )

    def event(n, process, msg, sub, cat):
        return {
            "eventType": "logEvent",
            "timestamp": clock(n).isoformat() + "Z",
            "processImagePath": process,
            "eventMessage": msg,
            "subsystem": sub,
            "category": cat,
            "processID": 882,
            "userID": 501,
            "bootUUID": "11111111-2222-3333-4444-555555555555",
            "machTimestamp": str(n * 1000000),
        }

    logs = [
        event(
            90,
            "/usr/libexec/syspolicyd",
            "GK evaluateScanResult: 0, PST: (path: /Applications/Field Viewer.app), (team: TRAINING), (id: example)",
            "com.apple.syspolicy",
            "assessment",
        ),
        event(99, exe, "Application started", "org.example.fieldviewer", "Main"),
        event(
            150,
            "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorTraining",
            json.dumps({"status_message": "NoThreatDetected", "status_code": 20}),
            "com.apple.XProtectFramework.PluginAPI",
            "XPEvent.structured",
        ),
    ]
    put("events.ndjson", ("\n".join(map(json.dumps, logs)) + "\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output", type=Path, help="New folder for the 23 synthetic files"
    )
    generate(parser.parse_args().output)
