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
const VERSION: &str = "0.1.0";
const RECOVERY: &[u8] = include_bytes!("../binaries/vamparser-x86_64-pc-windows-msvc.exe");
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
    tauri::async_runtime::spawn_blocking(|| Ok(inspect(&managed_path()?)))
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

fn install_bytes(path: &Path, bytes: &[u8]) -> Result<ParserStatus, String> {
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
