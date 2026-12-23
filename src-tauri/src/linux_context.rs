//! One Linux assessment per extracted host. Discovery owns the snapshot.
//! Running a job does not rescan neighbouring directories or trust saved paths.
use crate::evidence::EvidenceInventory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Summary {
    pub root: String,
    pub host: Option<String>,
    pub timezone: Option<String>,
    pub time_status: String,
    pub byte_order: Option<String>,
    pub order_status: String,
    pub time_checks: Vec<String>,
    pub order_checks: Vec<String>,
    pub warnings: Vec<String>,
    pub matches: usize,
    #[serde(default)]
    pub mixed_hosts: bool,
    #[serde(default)]
    pub digest: String,
}
#[derive(Clone, Default)]
pub(crate) struct Capture {
    pub paths: Vec<String>,
    pub snapshots: Vec<Vec<u8>>,
}

pub(crate) fn extra(relative: &Path) -> bool {
    let Some(leaf) = relative.file_name().and_then(|v| v.to_str()) else {
        return false;
    };
    matches!(
        leaf,
        "timezone"
            | "localtime"
            | "machine-id"
            | "cpuinfo"
            | "fib_trie"
            | "if_inet6"
            | "sh"
            | "ls"
            | "env"
            | "bash"
            | "busybox"
            | "systemd"
            | "init"
    ) || leaf.starts_with("syslog")
        || leaf.starts_with("messages")
}

// A Linux filesystem tree can be under any prefix, including a folder per host.
// Detached single files form a group only with their own direct siblings.
fn split(path: &str) -> (&str, &str) {
    let parts: Vec<_> = path.split('/').collect();
    let n = parts
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, part)| {
            let next = parts.get(i + 1).copied();
            let is_root = match *part {
                "var" => matches!(next, Some("log" | "run" | "lib")),
                "run" => {
                    matches!(next, Some("utmp" | "modules-load.d" | "journal"))
                        && (i == 0 || parts[i - 1] != "var")
                }
                "proc" => matches!(next, Some("net" | "cpuinfo" | "modules")),
                "etc" | "bin" | "sbin" | "usr" => i + 1 < parts.len(),
                "home" => parts.get(i + 2).is_some_and(|s| s.starts_with('.')),
                "root" => next.is_some_and(|s| s.starts_with('.')),
                _ => false,
            };
            is_root.then_some(i)
        })
        .unwrap_or(parts.len() - 1);
    let n = if n > 0 && parts[n] == "bin" && parts[n - 1] == "usr" {
        n - 1
    } else {
        n
    };
    let pos = parts[..n].iter().map(|s| s.len() + 1).sum::<usize>();
    (path[..pos].trim_end_matches('/'), &path[pos..])
}

pub(crate) fn assess(root: &Path, inv: &mut EvidenceInventory) -> Result<(), String> {
    let displayed = crate::paths::display(root);
    let mut groups = BTreeMap::<String, BTreeSet<String>>::new();
    for item in &inv.artifacts {
        if !item.parser.starts_with("linux-") {
            continue;
        }
        let relative = Path::new(&item.path)
            .strip_prefix(&displayed)
            .map_err(|_| "Unexpected source outside the inventory")?
            .to_string_lossy()
            .replace('\\', "/");
        let (scope, sub) = split(&relative);
        let group = groups.entry(scope.to_owned()).or_default();
        if matches!(
            item.parser.as_str(),
            "linux-auth" | "linux-journal" | "linux-audit" | "linux-network"
        ) || matches!(
            sub,
            "etc/hostname" | "var/log/wtmp" | "var/log/btmp" | "run/utmp" | "var/run/utmp"
        ) {
            group.insert(sub.to_owned());
        }
    }
    for relative in &inv.capture.paths {
        let (scope, sub) = split(relative);
        if matches!(
            sub,
            "etc/timezone"
                | "etc/localtime"
                | "etc/machine-id"
                | "proc/cpuinfo"
                | "proc/net/fib_trie"
                | "proc/net/if_inet6"
                | "bin/sh"
                | "bin/bash"
                | "bin/ls"
                | "bin/busybox"
                | "usr/bin/bash"
                | "usr/bin/ls"
                | "usr/bin/env"
                | "usr/lib/systemd/systemd"
                | "sbin/init"
        ) || sub.starts_with("var/log/syslog")
            || sub.starts_with("var/log/messages")
        {
            if let Some(group) = groups.get_mut(scope) {
                group.insert(sub.to_owned());
            }
        }
    }
    if groups.is_empty() {
        return Ok(());
    }
    // Tests run the immutable build fixture and never access the portable installation.
    #[cfg(not(test))]
    let _guard = crate::parsers::job_guard()?;
    #[cfg(test)]
    let exe =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
    #[cfg(not(test))]
    let exe = crate::parsers::managed_path()?;
    if exe.is_symlink()
        || crate::jobs::sha256(&exe).as_deref() != Some(crate::jobs::APPROVED_VAMPARSER_SHA256)
    {
        return Err(
            "Restore Vamparser in Updates, then refresh the inventory for Linux context.".into(),
        );
    }
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08004000);
    }
    let mut child = cmd
        .arg("linux-context")
        .arg(root)
        .arg("--inventory-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stream = child.stdin.take().ok_or("Context input unavailable")?;
    let sent = serde_json::to_vec(&groups)
        .map_err(|e| e.to_string())
        .and_then(|b| stream.write_all(&b).map_err(|e| e.to_string()));
    drop(stream);
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if sent.is_err() || !output.status.success() {
        return Err("Linux context checks were incomplete. Refresh the inventory to retry.".into());
    }
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    for row in rows {
        let data = serde_json::to_vec(&row).map_err(|e| e.to_string())?;
        let mut summary: Summary = serde_json::from_value(row).map_err(|e| e.to_string())?;
        if !groups.contains_key(&summary.root) {
            return Err("Unexpected host folder in Linux assessment.".into());
        }
        summary.digest = format!("{:x}", Sha256::digest(&data));
        inv.linux_context.push(summary);
        inv.capture.snapshots.push(data);
    }
    Ok(())
}

pub(crate) fn save(audit: &Path, inv: &EvidenceInventory) -> Result<(), String> {
    for (summary, bytes) in inv.linux_context.iter().zip(&inv.capture.snapshots) {
        let path = audit.join(format!("linux-context-{}.json", summary.digest));
        if path.symlink_metadata().is_ok_and(|m| m.is_file())
            && crate::jobs::sha256(&path).as_ref() == Some(&summary.digest)
        {
            continue;
        }
        let mut file = tempfile::NamedTempFile::new_in(audit).map_err(|e| e.to_string())?;
        file.write_all(bytes)
            .and_then(|_| file.as_file().sync_all())
            .map_err(|e| e.to_string())?;
        if path.exists() {
            // Keep an altered snapshot for audit, then restore the verified copy.
            if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return Err("Unexpected Linux assessment path".into());
            }
            let original = audit.join(format!(
                "changed-{}-{}.json",
                summary.digest,
                chrono::Utc::now().timestamp_micros()
            ));
            fs::copy(&path, original).map_err(|e| e.to_string())?;
            file.persist(&path).map_err(|e| e.to_string())?;
        } else {
            file.persist_noclobber(&path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub(crate) fn for_job(
    case: &Path,
    root: &Path,
    input: &Path,
    parser: &str,
) -> Result<Option<(Summary, Vec<u8>)>, String> {
    if !parser.starts_with("linux-") {
        return Ok(None);
    }
    let rel = input
        .strip_prefix(root)
        .map_err(|_| "Invalid Linux source path")?
        .to_string_lossy()
        .replace('\\', "/");
    let (scope, _) = split(&rel);
    let Some(s) = crate::evidence::saved_context(case, root, scope)? else {
        return Ok(None);
    };
    let fail = || "The saved Linux assessment changed. Refresh the evidence inventory.".to_string();
    if s.digest.len() != 64 || !s.digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(fail());
    }
    let path = case
        .join("AUDIT")
        .join(format!("linux-context-{}.json", s.digest));
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 16 * 1024 * 1024)
        || path.canonicalize().ok().as_ref() != Some(&path)
    {
        return Err(fail());
    }
    let data = fs::read(path).map_err(|_| fail())?;
    if format!("{:x}", Sha256::digest(&data)) != s.digest {
        return Err(fail());
    }
    let mut snapshot: Summary = serde_json::from_slice(&data).map_err(|_| fail())?;
    if snapshot.root != scope {
        return Err(fail());
    }
    snapshot.digest = s.digest;
    Ok(Some((snapshot, data)))
}
