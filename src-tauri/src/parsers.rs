use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{RwLock, RwLockReadGuard},
};

// A compatible parser is part of this build's forensic contract. Never run an
// unverified candidate to ask it for its version.
pub(crate) const VERSION: &str = "0.24.0";
const RECOVERY: &[u8] = include_bytes!("../binaries/vamparser-x86_64-pc-windows-msvc.exe");
// Upgrade known previous builds only. Leave other builds alone.
const PREVIOUS_PARSERS: [&str; 4] = [
    "719ab27189feef99db9fd19c5251cacfa1a0471a97faab910967398eb2cb525f",
    "36748c1ea19fae0b0901fc1ac545c1e64a9917e18cb3fd10cc0c686b0b83fb76",
    "b7d5922328c312517f0f1515282f69e64be76dd64603b47c789a38247556549d",
    "f517acfd6e084cea18a0bc461b86d32243e4d543953db2cdc464a6a18ff444a7",
];
const MAX_BYTES: u64 = 32 * 1024 * 1024;
static PARSER: RwLock<()> = RwLock::new(());

pub(crate) fn job_guard() -> Result<RwLockReadGuard<'static, ()>, String> {
    PARSER
        .try_read()
        .map_err(|_| "Vamparser is being installed. Retry when installation finishes.".into())
}
pub(crate) fn managed_path() -> Result<PathBuf, String> {
    let mut path = env::current_exe().map_err(|e| e.to_string())?;
    path.set_file_name("vamparser.exe");
    Ok(path)
}

#[derive(Serialize, Debug)]
pub struct ParserStatus {
    version: &'static str,
    path: String,
    state: &'static str,
    used_fallback: bool,
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

fn inspect(path: &Path) -> ParserStatus {
    let state = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing",
        Ok(meta)
            if meta.is_file()
                && !is_link(&meta)
                && meta.len() <= MAX_BYTES
                && crate::jobs::sha256(path).as_deref()
                    == Some(crate::jobs::APPROVED_VAMPARSER_SHA256) =>
        {
            "ready"
        }
        _ => "invalid",
    };
    ParserStatus {
        version: VERSION,
        path: crate::paths::display(path),
        state,
        used_fallback: false,
    }
}

#[tauri::command]
pub async fn vamparser_status() -> Result<ParserStatus, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let path = managed_path()?;
        let status = inspect(&path);
        if status.state == "invalid" && !crate::updates::portable::awaiting_restart_confirmation() {
            if let Ok(_busy) = crate::updates::BUSY.try_lock() {
                // A read-only installation still offers the usual repair controls.
                return Ok(upgrade_previous(&path).unwrap_or_else(|_| inspect(&path)));
            }
        }
        Ok(status)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn read_local(source: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(source)
        .map_err(|e| format!("Cannot open the selected parser. {e}"))?;
    if !meta.is_file()
        || is_link(&meta)
        || meta.len() > MAX_BYTES
        || !source
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        return Err("Choose a regular Vamparser .exe file.".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(source)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn upgrade_previous(path: &Path) -> Result<ParserStatus, String> {
    let previous = read_local(path)?;
    let digest = format!("{:x}", Sha256::digest(&previous));
    if !PREVIOUS_PARSERS.contains(&digest.as_str()) {
        return Ok(inspect(path));
    }
    replace_parser(path, RECOVERY, Some(&previous))
}

fn install_bytes(path: &Path, bytes: &[u8]) -> Result<ParserStatus, String> {
    replace_parser(path, bytes, None)
}

fn replace_parser(
    path: &Path,
    bytes: &[u8],
    previous: Option<&[u8]>,
) -> Result<ParserStatus, String> {
    if format!("{:x}", Sha256::digest(bytes)) != crate::jobs::APPROVED_VAMPARSER_SHA256 {
        return Err(format!("This file does not match the approved Vamparser {VERSION} build. No files were changed."));
    }
    let _guard = PARSER
        .try_write()
        .map_err(|_| "Wait for the active parser job to finish.")?;
    let current = inspect(path);
    if current.state == "ready" {
        return Ok(current);
    }
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file() || is_link(&m)) {
        return Err("The installation path contains a link or directory. Choose a writable portable app folder.".into());
    }
    let dir = path.parent().ok_or("No application folder.")?;
    let mut file = tempfile::Builder::new()
        .prefix(".vamparser-")
        .tempfile_in(dir)
        .map_err(|e| {
            format!("Cannot write next to VampHunt.exe. Use a writable app folder. {e}")
        })?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    if inspect(file.path()).state != "ready" {
        return Err("The staged parser failed verification.".into());
    }
    if let Some(expected) = previous {
        if read_local(path)? != expected {
            return Err("Vamparser changed during the update. Recheck it in Updates.".into());
        }
    }
    file.persist(path).map_err(|e| {
        format!("Could not install vamparser.exe. Close other parser processes and retry. {e}")
    })?;
    let installed = inspect(path);
    if installed.state != "ready" {
        return Err("Vamparser could not be verified after installation.".into());
    }
    Ok(installed)
}

fn install_download(
    dest: &Path,
    download: Result<Vec<u8>, String>,
) -> Result<ParserStatus, String> {
    match download {
        Ok(bytes) => install_bytes(dest, &bytes),
        // A missing release can be recovered offline. A downloaded file
        // that fails verification must always produce a visible error.
        Err(e) if e == "GitHub returned 404" => {
            let mut status = install_bytes(dest, RECOVERY)?;
            status.used_fallback = true;
            Ok(status)
        }
        Err(e) => Err(format!(
            "Could not download Vamparser {VERSION}. {e} Use Restore or choose a local EXE."
        )),
    }
}

#[tauri::command]
pub async fn install_vamparser(
    method: String,
    source: Option<String>,
) -> Result<ParserStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = crate::updates::BUSY
            .try_lock()
            .map_err(|_| "An update is already in progress.")?;
        let dest = managed_path()?;
        match method.as_str() {
            "bundled" => install_bytes(&dest, RECOVERY),
            "local" => {
                let path = source.as_deref().ok_or("Select vamparser.exe.")?;
                install_bytes(&dest, &read_local(Path::new(path))?)
            }
            "download" => {
                let url = format!(
                    "https://github.com/nullvamp/Vamparser/releases/download/v{VERSION}/vamparser.exe"
                );
                install_download(&dest, crate::updates::get(&url, RECOVERY.len() as u64))
            }
            _ => Err("Unsupported parser source.".into()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
pub struct ParserCapability {
    id: &'static str,
    name: &'static str,
    artifacts: &'static [&'static str],
}

#[tauri::command]
pub fn parser_capabilities() -> Vec<ParserCapability> {
    vec![
        ParserCapability {
            id: "macos-unified",
            name: "Mac Unified Logs",
            artifacts: &["logarchive", "tracev3", "log show JSON"],
        },
        ParserCapability {
            id: "macos-fsevents",
            name: "Mac filesystem activity",
            artifacts: &[".fseventsd", "FSEvents v1, v2 and v3"],
        },
        ParserCapability {
            id: "macos-system",
            name: "Mac system and host",
            artifacts: &[
                "SystemVersion.plist",
                "SystemConfiguration preferences",
                "login window",
            ],
        },
        ParserCapability {
            id: "macos-accounts",
            name: "Mac users and groups",
            artifacts: &["Local directory users", "groups", "account policy"],
        },
        ParserCapability {
            id: "macos-files",
            name: "Mac files and user activity",
            artifacts: &[
                "Recent files and folders",
                "Finder and Spotlight searches",
                "Trash and Put Back records",
                "Spotlight stores",
            ],
        },
        ParserCapability {
            id: "macos-network",
            name: "Mac networks and external devices",
            artifacts: &[
                "Wi-Fi history",
                "Interfaces and DHCP",
                "Network usage",
                "USB and storage inventory",
            ],
        },
        ParserCapability {
            id: "macos-access",
            name: "Mac Terminal and remote access",
            artifacts: &[
                "Terminal history and sessions",
                "SSH keys and hosts",
                "SSH server settings",
                "Shell startup",
                "Sudo policy",
                "Remote access logs",
            ],
        },
        ParserCapability {
            id: "macos-apps",
            name: "Mac installations and permissions",
            artifacts: &[
                "Install history",
                "Installer logs",
                "Receipts and file lists",
                "App bundles",
                "Gatekeeper",
                "XProtect",
                "TCC permissions",
            ],
        },
        ParserCapability {
            id: "macos-web",
            name: "Mac browser and app activity",
            artifacts: &[
                "Safari",
                "Chromium",
                "Firefox",
                "Quarantine events",
                "KnowledgeC",
                "Biome",
                "Browser storage",
                "Recovered history",
            ],
        },
        ParserCapability {
            id: "macos-startup",
            name: "Mac startup and login items",
            artifacts: &[
                "LaunchAgents",
                "LaunchDaemons",
                "Background items",
                "Launch overrides",
            ],
        },
        ParserCapability {
            id: "macos-logins",
            name: "Mac logins and sessions",
            artifacts: &["utmpx", "OpenBSM audit trails"],
        },
        ParserCapability {
            id: "linux-system",
            name: "Linux host and accounts",
            artifacts: &["os-release", "hostname", "passwd", "group"],
        },
        ParserCapability {
            id: "linux-history",
            name: "Bash and Zsh history",
            artifacts: &[".bash_history", ".zsh_history", ".zhistory"],
        },
        ParserCapability {
            id: "linux-cron",
            name: "Cron schedules",
            artifacts: &["crontab", "cron.d", "crontabs"],
        },
        ParserCapability {
            id: "linux-unit",
            name: "Systemd services and timers",
            artifacts: &[".service", ".timer", ".service.d", ".timer.d"],
        },
        ParserCapability {
            id: "linux-journal",
            name: "Systemd journal",
            artifacts: &[".journal", ".journal~"],
        },
        ParserCapability {
            id: "linux-packages",
            name: "Linux package history",
            artifacts: &[
                "dpkg.log",
                "apt/history.log",
                "dnf.rpm.log",
                "yum.log",
                "pacman.log",
            ],
        },
        ParserCapability {
            id: "linux-network",
            name: "Linux network records",
            artifacts: &[
                "ufw.log",
                "proc/net/tcp",
                "proc/net/tcp6",
                "proc/net/udp",
                "proc/net/udp6",
                "etc/hosts",
                "etc/resolv.conf",
            ],
        },
        ParserCapability {
            id: "linux-sessions",
            name: "Linux login records",
            artifacts: &["wtmp", "btmp", "utmp", "lastlog"],
        },
        ParserCapability {
            id: "linux-processes",
            name: "Linux process snapshot",
            artifacts: &[
                "proc/PID/status",
                "proc/PID/stat",
                "proc/PID/cgroup",
                "proc/PID/fd",
                "proc/net",
            ],
        },
        ParserCapability {
            id: "linux-container",
            name: "Docker configuration",
            artifacts: &["config.v2.json", "hostconfig.json", "docker-inspect.json"],
        },
        ParserCapability {
            id: "linux-container-log",
            name: "Container logs",
            artifacts: &[
                "Docker JSON and local logs",
                "Kubernetes CRI logs",
                "Podman ctr.log",
            ],
        },
        ParserCapability {
            id: "linux-persistence",
            name: "Linux startup and modules",
            artifacts: &[
                "ld.so.preload",
                "modules-load.d",
                "etc/modules",
                "proc/modules",
                "autostart/*.desktop",
            ],
        },
        ParserCapability {
            id: "linux-access",
            name: "Linux access and startup",
            artifacts: &[
                "authorized_keys",
                "sudoers",
                "sudoers.d",
                ".bashrc",
                ".profile",
                ".zshrc",
                "profile.d",
            ],
        },
        ParserCapability {
            id: "linux-files",
            name: "Linux recent files and Trash",
            artifacts: &["recently-used.xbel", ".trashinfo"],
        },
        ParserCapability {
            id: "linux-audit",
            name: "Linux audit events",
            artifacts: &["audit.log", "audit.log.1", "audit.log.gz"],
        },
        ParserCapability {
            id: "linux-auth",
            name: "Linux SSH and sudo",
            artifacts: &["auth.log", "secure", "journal.json", "journal.jsonl"],
        },
        ParserCapability {
            id: "windows-search",
            name: "Windows Search",
            artifacts: &["windows.db", "windows.edb"],
        },
        ParserCapability {
            id: "timeline",
            name: "Windows Timeline",
            artifacts: &["activitiescache.db"],
        },
        ParserCapability {
            id: "pca",
            name: "Program Compatibility Assistant",
            artifacts: &[
                "pcaapplaunchdic.txt",
                "pcageneraldb0.txt",
                "pcageneraldb1.txt",
            ],
        },
        ParserCapability {
            id: "wer",
            name: "Windows Error Reporting",
            artifacts: &["report.wer"],
        },
        ParserCapability {
            id: "wmi",
            name: "WMI subscriptions",
            artifacts: &["objects.data"],
        },
        ParserCapability {
            id: "ntfs-log",
            name: "NTFS transaction log",
            artifacts: &["$logfile"],
        },
        ParserCapability {
            id: "browser-history",
            name: "Browser history",
            artifacts: &["history", "places.sqlite"],
        },
        ParserCapability {
            id: "powershell-history",
            name: "PowerShell history",
            artifacts: &["consolehost_history.txt", "psreadline"],
        },
        ParserCapability {
            id: "defender-history",
            name: "Defender detection history",
            artifacts: &["Defender DetectionHistory"],
        },
        ParserCapability {
            id: "scheduled-tasks",
            name: "Scheduled tasks",
            artifacts: &["task scheduler xml"],
        },
        ParserCapability {
            id: "evtx",
            name: "Event Logs",
            artifacts: &["evtx"],
        },
        ParserCapability {
            id: "registry",
            name: "Registry",
            artifacts: &[
                "system",
                "software",
                "sam",
                "security",
                "ntuser.dat",
                "usrclass.dat",
            ],
        },
        ParserCapability {
            id: "amcache",
            name: "Amcache",
            artifacts: &["amcache.hve"],
        },
        ParserCapability {
            id: "shimcache-hive",
            name: "Shimcache",
            artifacts: &["system"],
        },
        ParserCapability {
            id: "prefetch",
            name: "Prefetch",
            artifacts: &["pf"],
        },
        ParserCapability {
            id: "mft",
            name: "MFT",
            artifacts: &["$mft"],
        },
        ParserCapability {
            id: "usn",
            name: "USN Journal",
            artifacts: &["$j"],
        },
        ParserCapability {
            id: "srum",
            name: "SRUM",
            artifacts: &["srudb.dat"],
        },
        ParserCapability {
            id: "recycle-bin",
            name: "Recycle Bin",
            artifacts: &["$i"],
        },
        ParserCapability {
            id: "lnk",
            name: "LNK",
            artifacts: &["lnk"],
        },
        ParserCapability {
            id: "jump-lists",
            name: "Jump Lists",
            artifacts: &["automaticdestinations-ms", "customdestinations-ms"],
        },
    ]
}

#[tauri::command]
pub async fn locate_vamparser() -> Option<String> {
    let status = vamparser_status().await.ok()?;
    (status.state == "ready").then_some(status.path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repair_and_import_verify_the_pinned_build() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("vamparser.exe");
        assert_eq!(inspect(&dest).state, "missing");
        assert!(install_download(&dest, Ok(b"bad download".to_vec())).is_err());
        assert!(install_download(&dest, Err("connection failed".into())).is_err());
        assert!(!dest.exists());
        let fallback = install_download(&dest, Err("GitHub returned 404".into())).unwrap();
        assert!(fallback.used_fallback);
        assert_eq!(inspect(&dest).state, "ready");
        fs::remove_file(&dest).unwrap();
        assert!(
            !install_download(&dest, Ok(RECOVERY.to_vec()))
                .unwrap()
                .used_fallback
        );
        assert_eq!(inspect(&dest).state, "ready");
        fs::write(&dest, b"existing").unwrap();
        assert_eq!(inspect(&dest).state, "invalid");
        assert_eq!(upgrade_previous(&dest).unwrap().state, "invalid");
        assert!(replace_parser(&dest, RECOVERY, Some(b"changed")).is_err());
        assert!(install_bytes(&dest, b"untrusted").is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"existing");
        let source = dir.path().join("renamed.EXE");
        fs::write(&source, RECOVERY).unwrap();
        let guard = job_guard().unwrap();
        assert!(install_bytes(&dest, RECOVERY).is_err());
        drop(guard);
        assert_eq!(
            install_bytes(&dest, &read_local(&source).unwrap())
                .unwrap()
                .state,
            "ready"
        );
        assert!(source.is_file());
        assert_eq!(
            install_bytes(&dest, &read_local(&dest).unwrap())
                .unwrap()
                .state,
            "ready"
        );
        fs::remove_file(&dest).unwrap();
        assert_eq!(install_bytes(&dest, RECOVERY).unwrap().state, "ready");
        assert!(read_local(dir.path()).is_err());
    }
}
