//! Evidence checks evaluated when a record is opened, reported or scanned.
//! Requiring uniqueness in both directions also handles duplicate collections.
use crate::mac_recovery::{link, Review};
use rusqlite::{Connection, OptionalExtension, Result};

fn candidate(db: &Connection, id: i64, criteria: &str) -> Result<Vec<i64>> {
    let mut q = db.prepare_cached(&format!(
        "SELECT b.event_id FROM mac_network a JOIN mac_network b
        ON b.scope=a.scope AND b.event_id<>a.event_id WHERE a.event_id=? AND {criteria} LIMIT 2"
    ))?;
    let ids = q
        .query_map([id], |r| r.get(0))?
        .collect::<Result<Vec<_>>>()?;
    Ok(ids)
}
fn pair(db: &Connection, id: i64, out: &mut Review, criteria: &str, role: &str) -> Result<bool> {
    let ids = candidate(db, id, criteria)?;
    if ids.is_empty() {
        return Ok(false);
    }
    if ids.len() != 1 || candidate(db, ids[0], criteria)? != [id] {
        out.details
            .push("Several records could match. No single record was selected.".into());
        return Ok(false);
    }
    link(db, out, Some(ids[0]), role)?;
    Ok(true)
}

pub(crate) fn review(db: &Connection, id: i64) -> Result<Option<Review>> {
    let Some(kind) = db
        .query_row("SELECT kind FROM mac_network WHERE event_id=?", [id], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    else {
        return Ok(None);
    };
    let (confidence,reason)=match kind.as_str(){
        "macos_net_saved"=>("Saved","A saved network may have synced from another device. This setting alone cannot establish a local connection."),
        "macos_net_discovery"=>("Observed","A nearby network was seen. Discovery alone does not establish a connection."),
        "macos_net_ap"=>("Recorded","This access point appears in Wi-Fi history. Its address alone cannot establish a physical location."),
        "macos_net_join"=>("Recorded","Wi-Fi history records a join. A matching local DHCP lease can support attribution to this Mac."),
        "macos_net_lease"=>("Recorded","The DHCP client saved an address lease. Its duration does not establish how long the device stayed connected."),
        "macos_net_interface"=>("Inventory","This interface appears in the captured configuration. A private address can differ from the hardware address."),
        "macos_net_usage"=>("Counters","The counters cover a period of activity. The last recorded time is not the time of a specific transfer. Destinations and individual files are unknown."),
        "macos_net_process"=>("Recorded","The process appears in network history without positive traffic counters."),
        "macos_net_attachment"=>("Recorded","Network attachment history records a network identifier and any available route counters."),
        "macos_net_usb"|"macos_net_volume"=>("Inventory","System Profiler describes the device or volume at capture. It does not supply an insertion time or prove files were copied."),
        "macos_net_mass_storage"=>("Observed","The kernel identified USB mass storage. The identifier may be shared by multiple devices. Mounting and file activity require separate evidence."),
        "macos_net_mount"|"macos_net_unmount"=>("Recorded","Disk Arbitration recorded a successful operation. A disk number can be reused and can also describe a disk image."),
        "macos_net_fs_mount"|"macos_net_fs_unmount"=>("Recorded","The filesystem journal recorded a volume change. Its event number is a sequence number. The transport is unknown."),
        _=>return Ok(None),
    };
    let mut out = Review {
        confidence: confidence.into(),
        reason: reason.into(),
        ..Default::default()
    };
    match kind.as_str() {
        "macos_net_join" | "macos_net_lease" => {
            let join = kind == "macos_net_join";
            let role = if join {
                "Matching DHCP lease"
            } else {
                "Matching Wi-Fi join"
            };
            if pair(db,id,&mut out,"a.ssid_hex=b.ssid_hex AND a.ssid_hex<>'' AND b.kind=CASE a.kind
                WHEN 'macos_net_join' THEN 'macos_net_lease' ELSE 'macos_net_join' END
                AND b.stamp BETWEEN strftime('%Y-%m-%d %H:%M:%S',substr(a.stamp,1,19),'-120 seconds')||substr(a.stamp,20)
                AND strftime('%Y-%m-%d %H:%M:%S',substr(a.stamp,1,19),'+120 seconds')||substr(a.stamp,20)
                AND (CASE a.kind WHEN 'macos_net_join' THEN b.ip ELSE a.ip END)<>''",role)?{
                out.confidence="Corroborated".into();
                out.reason="A Wi-Fi join and a DHCP lease in this collection have the same network name, byte for byte, within two minutes. This supports a local connection. The access point and session duration remain uncertain.".into();
            }
            if !join {
                let ids=candidate(db,id,"b.kind='macos_net_interface' AND b.interface=a.interface AND b.hardware=a.hardware COLLATE NOCASE AND a.hardware<>''")?;
                if let [other] = ids.as_slice() {
                    link(
                        db,
                        &mut out,
                        Some(*other),
                        "Matching interface and hardware address",
                    )?;
                }
            }
        }
        "macos_net_mount" | "macos_net_unmount" => {
            let matched=pair(db,id,&mut out,"a.boot=b.boot AND length(a.boot)=36 AND a.boot<>'00000000-0000-0000-0000-000000000000' AND a.disk=b.disk AND
               ((a.kind='macos_net_mount' AND b.kind='macos_net_unmount' AND a.stamp<b.stamp)
               OR (a.kind='macos_net_unmount' AND b.kind='macos_net_mount' AND a.stamp>b.stamp))",
               "Same disk number and boot")?;
            if matched {
                out.details.push("One mount and one later unmount share the same disk number and boot identifier. Missing log entries may conceal reuse.".into());
            }
        }
        "macos_net_volume" => {
            let matched=pair(db,id,&mut out,"b.kind='macos_net_volume' AND b.volume_uuid=a.volume_uuid AND length(a.volume_uuid)=36
               AND a.volume_uuid<>'00000000-0000-0000-0000-000000000000' AND b.disk=a.disk AND b.mount_path=a.mount_path
               AND b.transport='USB' COLLATE NOCASE AND a.transport='USB' COLLATE NOCASE
               AND ((a.locator GLOB 'SPUSB*' AND b.locator GLOB 'SPStorage*') OR
                    (b.locator GLOB 'SPUSB*' AND a.locator GLOB 'SPStorage*'))","Same volume in USB and storage inventory")?;
            if matched {
                out.details.push("The volume UUID, disk and mount point agree across two sections of one inventory.".into());
            }
        }
        _ => {}
    }
    // Keep the original clock recovery, source references and filesystem
    // context available when an activity record has additional device details.
    let original = match kind.as_str() {
        "macos_net_mass_storage" | "macos_net_mount" | "macos_net_unmount" => {
            Some("macos_unified_log")
        }
        "macos_net_fs_mount" | "macos_net_fs_unmount" => Some("macos_fsevent"),
        _ => None,
    };
    if let Some(original) = original {
        if let Some(previous) = crate::mac_recovery::review(db, id, original)? {
            if !previous.reason.is_empty() {
                out.details.push(previous.reason);
            }
            out.details.extend(previous.details);
            out.links.extend(previous.links);
        }
    }
    Ok(Some(out))
}
