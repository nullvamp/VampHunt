//! Signed, portable Windows executable updates. Never replace the case, rules,
//! parser or WebView profile. The helper is a copy of this installed build.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use minisign_verify::{PublicKey, Signature};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{process::Command, thread, time::Instant};
const HELPER: &str = "VampHunt-update-helper.exe";
const RESUME: &str = "VAMPHUNT_RESUME_UPDATE";
const FOLDER: &str = ".vamphunt-update";
static PENDING: Mutex<Option<(String, String)>> = Mutex::new(None);
fn decode(text: &str) -> Result<String> {
    String::from_utf8(STANDARD.decode(text.trim()).map_err(err)?).map_err(err)
}
fn verify(bytes: &[u8], signature: &str) -> Result<()> {
    let public = PublicKey::decode(&decode(include_str!("../../release.pub"))?).map_err(err)?;
    let sig = Signature::decode(&decode(signature)?).map_err(err)?;
    public
        .verify(bytes, &sig, true)
        .map_err(|_| "Invalid VampHunt signature. Update cancelled.".into())
}
fn executable() -> Result<PathBuf> {
    std::env::current_exe().map_err(err)
}
fn stage_dir(exe: &Path) -> Result<PathBuf> {
    let root = exe.parent().ok_or("Unknown installation directory.")?;
    if !exe
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("vamphunt.exe"))
    {
        return Err("Portable restart requires VampHunt.exe.".into());
    }
    super::install::store_dir(root, FOLDER)
}
fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(err)?;
    file.write_all(bytes).map_err(err)?;
    file.as_file().sync_all().map_err(err)?;
    file.persist(path).map_err(err)?;
    Ok(())
}
fn verify_file(dir: &Path, hash: &str) -> Result<()> {
    let exe = dir.join("next.exe");
    if exe.is_symlink() || fs::metadata(&exe).map_err(err)?.len() > 192 * 1024 * 1024 {
        return Err("Invalid staged executable.".into());
    }
    let bytes = checked(fs::read(exe).map_err(err)?, hash)?;
    verify(
        &bytes,
        &fs::read_to_string(dir.join("next.sig")).map_err(err)?,
    )
}
pub(super) fn stage(f: &Feed, r: &Remote) -> Result<String> {
    if !newer(f, VERSION, &r.version)? {
        return Err("VampHunt is already current.".into());
    }
    let dir = stage_dir(&executable()?)?;
    let (bytes, url) = download(f, r)?;
    let sig = String::from_utf8(checked(get(&format!("{url}.sig"), 16384)?, &r.sig_hash)?)
        .map_err(err)?;
    verify(&bytes, &sig)?;
    replace_file(&dir.join("next.exe"), &bytes)?;
    replace_file(&dir.join("next.sig"), sig.as_bytes())?;
    *PENDING.lock().map_err(err)? = Some((r.version.clone(), r.hash.clone()));
    Ok("Verified. Restart whenever you are ready.".into())
}
#[tauri::command]
pub async fn restart_update(app: tauri::AppHandle, token: String) -> Result<()> {
    if !valid_sha(&token, 32) {
        return Err("Invalid resume token.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = BUSY.try_lock().map_err(|_| "An update is active.")?;
        let _write = STORE
            .try_write()
            .map_err(|_| "A rule scan is still running.")?;
        let (tag, hash) = PENDING
            .lock()
            .map_err(err)?
            .clone()
            .ok_or("Download the update before restarting.")?;
        let exe = executable()?;
        let dir = stage_dir(&exe)?;
        verify_file(&dir, &hash)?;
        let helper = dir.join(HELPER);
        replace_file(&helper, &fs::read(&exe).map_err(err)?)?;
        let mut watcher = crate::detections::engine_command(&helper)
            .arg("--apply-update")
            .arg(&tag)
            .arg(&hash)
            .arg(&token)
            .arg(std::process::id().to_string())
            .current_dir(&dir)
            .spawn()
            .map_err(err)?;
        let handshake = dir.join(format!("waiting-{token}"));
        let deadline = Instant::now() + Duration::from_secs(15);
        while !handshake.is_file() {
            if watcher.try_wait().map_err(err)?.is_some() || Instant::now() >= deadline {
                return Err("Update helper could not start. Your workspace is still open.".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
        fs::remove_file(handshake).map_err(err)?;
        app.exit(0);
        Ok(())
    })
    .await
    .map_err(err)?
}
fn resume_info() -> Option<(String, String)> {
    let value = std::env::var(RESUME).ok()?;
    let (token, state) = value.split_once(':')?;
    (valid_sha(token, 32) && matches!(state, "updated" | "restored"))
        .then(|| (token.into(), state.into()))
}
#[tauri::command]
pub fn resume_update() -> Option<(String, String)> {
    resume_info()
}
// Until the old helper has received the ready signal, a failed startup
// may still roll back to an executable that requires the old parser.
static RESTART_CONFIRMED: AtomicBool = AtomicBool::new(false);

pub(crate) fn awaiting_restart_confirmation() -> bool {
    !RESTART_CONFIRMED.load(Ordering::Acquire) && resume_info().is_some()
}

#[tauri::command]
pub fn update_ready(token: String) -> Result<()> {
    if !resume_info().is_some_and(|(key, _)| key == token) {
        return Err("No pending restart.".into());
    }
    let dir = stage_dir(&executable()?)?;
    replace_file(&dir.join(format!("ready-{token}")), b"ready")?;
    RESTART_CONFIRMED.store(true, Ordering::Release);
    Ok(())
}
fn launch(exe: &Path, token: &str, state: &str) -> Result<std::process::Child> {
    Command::new(exe)
        .current_dir(exe.parent().unwrap())
        .env(RESUME, format!("{token}:{state}"))
        .spawn()
        .map_err(err)
}
fn swap(dir: &Path, tag: &str, hash: &str, token: &str) -> Result<()> {
    if !valid_sha(token, 32) || !valid_sha(hash, 64) || !newer(feed(APP)?, VERSION, tag)? {
        return Err("Invalid restart request.".into());
    }
    let exe = dir
        .parent()
        .ok_or("Unknown installation directory.")?
        .join("VampHunt.exe");
    if stage_dir(&exe)? != dir || exe.is_symlink() {
        return Err("Wrong update directory.".into());
    }
    let backup = dir.join(format!("previous-{token}.exe"));
    let next = dir.join("next.exe");
    let ready = dir.join(format!("ready-{token}"));
    if backup.exists() || ready.exists() {
        return Err("Restart already attempted.".into());
    }
    verify_file(dir, hash)?;
    // A virus scanner may briefly hold the old image after process exit.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match fs::rename(&exe, &backup) {
            Ok(()) => break,
            Err(e) if Instant::now() >= deadline => return Err(err(e)),
            Err(_) => thread::sleep(Duration::from_millis(200)),
        }
    }
    let install = (|| -> Result<()> {
        verify_file(dir, hash)?;
        fs::rename(&next, &exe).map_err(err)?;
        let mut child = launch(&exe, token, "updated")?;
        let start = Instant::now();
        loop {
            if ready.is_file() {
                let _ = fs::remove_file(ready);
                let _ = fs::remove_file(backup.clone());
                return Ok(());
            }
            if child.try_wait().map_err(err)?.is_some() {
                return Err("New version failed to start.".into());
            }
            if start.elapsed() > Duration::from_secs(120) {
                // Never kill a live process. Retain the backup for recovery.
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }
    })();
    if let Err(problem) = install {
        if exe.exists() {
            fs::rename(&exe, dir.join(format!("failed-{token}.exe"))).map_err(err)?;
        }
        fs::rename(&backup, &exe).map_err(err)?;
        launch(&exe, token, "restored")?;
        return Err(problem);
    }
    Ok(())
}
#[cfg(windows)]
fn wait_for_parent(dir: &Path, token: &str, pid: u32) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    if !valid_sha(token, 32) {
        return Err("Invalid update token.".into());
    }
    // The handle identifies the original process even if Windows reuses its PID.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Err("Cannot monitor the current application.".into());
    }
    let result = replace_file(&dir.join(format!("waiting-{token}")), b"waiting").and_then(|_| {
        if unsafe { WaitForSingleObject(handle, 45000) } == WAIT_OBJECT_0 {
            Ok(())
        } else {
            Err("VampHunt is still running.".into())
        }
    });
    unsafe { CloseHandle(handle) };
    result
}
pub(crate) fn apply_if_requested() -> bool {
    let Ok(exe) = executable() else { return false };
    if !exe.file_name().is_some_and(|x| x == HELPER) {
        return false;
    }
    let dir = exe.parent().unwrap();
    if !dir.ends_with(FOLDER) {
        return true;
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 5 && args[0] == "--apply-update" {
        #[cfg(windows)]
        if wait_for_parent(dir, &args[3], args[4].parse().unwrap_or(0)).is_err() {
            return true;
        }
        if let Err(e) = swap(dir, &args[1], &args[2], &args[3]) {
            let _ = replace_file(&dir.join("last-error.txt"), e.as_bytes());
        }
    }
    true
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_unsigned_exe() {
        assert!(verify(b"unsigned", "invalid").is_err());
        assert!(PublicKey::decode(&decode(include_str!("../../release.pub")).unwrap()).is_ok());
    }
    #[test]
    #[ignore = "requires local signed test fixture"]
    fn signed_and_tampered() {
        let path = std::env::var("VH_SIGNED_TEST").unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let sig = fs::read_to_string(format!("{path}.sig")).unwrap();
        verify(&bytes, &sig).unwrap();
        bytes[0] ^= 1;
        assert!(verify(&bytes, &sig).is_err());
    }
}
