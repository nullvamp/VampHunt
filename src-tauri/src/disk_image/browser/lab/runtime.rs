//! Release builds carry the VM as a Windows resource. Verify every file against
//! the compiled manifest before installation and again before each launch.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
};
pub(super) const VERSION: &str = "1.1";
static SETUP: Mutex<()> = Mutex::new(());

#[cfg(windows)]
fn bundled() -> Option<&'static [u8]> {
    use windows_sys::Win32::System::LibraryLoader::*;
    // The resource belongs to the current executable and stays mapped until exit.
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        if module.is_null() {
            return None;
        }
        let entry = FindResourceW(module, 301usize as _, 10usize as _);
        if entry.is_null() {
            return None;
        }
        let len = SizeofResource(module, entry);
        let data = LoadResource(module, entry);
        if data.is_null() || len == 0 {
            return None;
        }
        let ptr = LockResource(data);
        if ptr.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts(ptr.cast(), len as usize))
    }
}
#[cfg(not(windows))]
fn bundled() -> Option<&'static [u8]> {
    None
}

pub(super) fn verify_release() -> Result<()> {
    let stage = tempfile::tempdir()?;
    unpack(
        io::Cursor::new(bundled().ok_or("Script Lab was not bundled.")?),
        stage.path(),
    )
}
fn manifest() -> Result<BTreeMap<String, String>> {
    Ok(serde_json::from_str(include_str!(
        "../../../../../scripts/lab/runtime.json"
    ))?)
}
fn directory() -> Result<PathBuf> {
    let id = format!(
        "{:x}",
        Sha256::digest(
            include_str!("../../../../../scripts/lab/runtime.json")
                .replace("\r\n", "\n")
                .as_bytes()
        )
    );
    Ok(PathBuf::from(
        std::env::var_os("LOCALAPPDATA").ok_or("Windows local app data is unavailable.")?,
    )
    .join("VampHunt")
    .join("ScriptLab")
    .join(&id[..16]))
}
fn check(root: &Path) -> Result<()> {
    let map = manifest()?;
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let item = item?;
        let path = item.path();
        let name = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("Invalid runtime path")?
            .replace('\\', "/");
        let meta = fs::symlink_metadata(path)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err("Redirected runtime component.".into());
            }
        }
        if meta.is_dir() && (name == "" || name == "share") {
            continue;
        }
        if !meta.is_file() || !map.contains_key(&name) {
            return Err("Unrecognized runtime component. Reinstall the Script Lab pack.".into());
        }
    }
    for (name, expected) in map {
        let mut digest = Sha256::new();
        io::copy(&mut fs::File::open(root.join(&name))?, &mut digest)?;
        if format!("{:x}", digest.finalize()) != expected {
            return Err(format!("Runtime verification failed for {name}.").into());
        }
    }
    Ok(())
}
fn unpack(input: impl Read + io::Seek, stage: &Path) -> Result<()> {
    let mut zip = zip::ZipArchive::new(input)?;
    let map = manifest()?;
    if zip.len() != map.len() {
        return Err("Choose the matching ScriptLab-x64.zip pack.".into());
    }
    fs::create_dir(stage.join("share"))?;
    let mut left = 480_000_000u64;
    for n in map.keys() {
        let mut input = zip.by_name(n)?;
        let mut out = fs::File::create_new(stage.join(n))?;
        let len = io::copy(&mut input.by_ref().take(left + 1), &mut out)?;
        left = left
            .checked_sub(len)
            .ok_or("Runtime exceeds pack size limit.")?;
    }
    check(stage)
}
fn install(input: impl Read + io::Seek) -> Result<()> {
    let root = directory()?;
    let parent = root.parent().unwrap();
    fs::create_dir_all(parent)?;
    let stage = tempfile::tempdir_in(parent)?;
    unpack(input, stage.path())?;
    if root.exists() {
        if check(&root).is_ok() {
            return Ok(());
        }
        let old = tempfile::tempdir_in(parent)?;
        fs::rename(&root, old.path().join("old"))?;
        if let Err(e) = fs::rename(stage.path(), &root) {
            fs::rename(old.path().join("old"), root)?;
            return Err(e.into());
        }
        // Retain unexpected contents for manual review.
        let _ = old.keep();
    } else {
        if let Err(e) = fs::rename(stage.path(), &root) {
            // A different VampHunt process may have finished installing first.
            if check(&root).is_err() {
                return Err(e.into());
            }
        }
    }
    Ok(())
}
#[cfg(windows)]
fn hypervisor() -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};
    let name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
    let available = unsafe {
        let lib = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x800);
        if lib.is_null() {
            false
        } else {
            let mut present = 0u32;
            let mut size = 0u32;
            let ok = GetProcAddress(lib, c"WHvGetCapability".as_ptr().cast()).is_some_and(|f| {
                let get: unsafe extern "system" fn(u32, *mut u32, u32, *mut u32) -> i32 =
                    std::mem::transmute(f);
                get(0, &mut present, 4, &mut size) == 0 && present == 1
            });
            windows_sys::Win32::Foundation::FreeLibrary(lib);
            ok
        }
    };
    if !available {
        return Err(
            "Enable Windows Hypervisor Platform and CPU virtualization, then restart Windows."
                .into(),
        );
    }
    Ok(())
}
#[cfg(not(windows))]
fn hypervisor() -> Result<()> {
    Err("The Script Lab VM requires Windows x64.".into())
}
fn ensure() -> Result<PathBuf> {
    let _guard = SETUP
        .lock()
        .map_err(|_| "Script Lab setup was interrupted.")?;
    let root = directory()?;
    if let Err(e) = check(&root) {
        match bundled() {
            Some(bytes) => install(io::Cursor::new(bytes))?,
            None if !root.exists() => {
                return Err(
                    "This build has no bundled runtime. Select ScriptLab-x64.zip in Updates."
                        .into(),
                )
            }
            None => return Err(e),
        }
    }
    Ok(root)
}
fn inspect() -> Result<Value> {
    let pack = ensure();
    let error = pack
        .as_ref()
        .err()
        .map(ToString::to_string)
        .or_else(|| hypervisor().err().map(|e| e.to_string()));
    Ok(
        json!({"ready":error.is_none(),"installed":pack.is_ok(),"bundled":bundled().is_some(),"message":error,"version":VERSION}),
    )
}
#[tauri::command]
pub(crate) async fn lab_runtime(pack: Option<String>) -> Response {
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(path) = pack {
            let _lock = crate::updates::BUSY
                .try_lock()
                .map_err(|_| "An update is already running.")?;
            let _setup = SETUP
                .lock()
                .map_err(|_| "Script Lab setup was interrupted.")?;
            install(fs::File::open(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
        inspect().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
pub(super) struct Machine {
    child: Child,
    pipe: String,
    #[cfg(windows)]
    _kill_on_close: std::os::windows::io::OwnedHandle,
}
impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[cfg(windows)]
fn bind(child: &Child) -> Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::*;
    unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let handle = OwnedHandle::from_raw_handle(h);
        let mut settings = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        settings.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&settings).cast(),
            std::mem::size_of_val(&settings) as u32,
        ) == 0
            || AssignProcessToJobObject(h, child.as_raw_handle()) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(handle)
    }
}
impl Machine {
    #[cfg(windows)]
    pub fn connect(&mut self) -> Result<fs::File> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let start = Instant::now();
        let name = format!(r"\\.\pipe\{}", self.pipe);
        loop {
            if self.child.try_wait()?.is_some() || start.elapsed() > Duration::from_secs(12) {
                return Err("Could not start the isolated VM. Check the runtime pack and Windows Hypervisor Platform.".into());
            }
            // SQOS_PRESENT + SECURITY_ANONYMOUS, with the server PID verified before any data is sent.
            match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(0x100000)
                .open(&name)
            {
                Ok(file) => {
                    let mut pid = 0;
                    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0
                        || pid != self.child.id()
                    {
                        return Err("Could not verify the isolated VM connection.".into());
                    }
                    return Ok(file);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    #[cfg(not(windows))]
    pub fn connect(&mut self) -> Result<fs::File> {
        Err("This pack requires Windows x64.".into())
    }
}
pub(super) fn launch() -> Result<Machine> {
    hypervisor()?;
    let root = ensure()?;
    let mut cmd = Command::new(root.join("qemu-system-x86_64.exe"));
    cmd.current_dir(&root).env_clear();
    for key in [
        "SystemRoot",
        "SystemDrive",
        "ProgramData",
        "WINDIR",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let pipe = format!("vh-lab-{}", uuid::Uuid::new_v4());
    cmd.args([
        "-L",
        "share",
        "-machine",
        "pc",
        "-accel",
        "whpx",
        "-cpu",
        "max",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-nic",
        "none",
        "-m",
        "1536",
        "-smp",
        "2",
        "-kernel",
        "kernel",
        "-initrd",
        "runtime.gz",
        "-append",
        "console=ttyS0 quiet loglevel=3 panic=1 random.trust_cpu=on",
        "-serial",
        "stdio",
        "-device",
        "virtio-serial-pci",
        "-chardev",
        &format!("pipe,id=vh,path={pipe}"),
        "-device",
        "virtserialport,chardev=vh,name=vh",
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    #[cfg(windows)]
    let job = match bind(&child) {
        Ok(j) => j,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    // Windows QEMU polls named pipes only when its main loop wakes. Keep the
    // otherwise idle serial console active so a delayed reply cannot stall I/O.
    // No script or evidence bytes pass through this handle.
    if let Some(mut wake) = child.stdin.take() {
        std::thread::spawn(move || {
            while wake.write_all(b"\n").is_ok() {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }
    Ok(Machine {
        child,
        pipe,
        #[cfg(windows)]
        _kill_on_close: job,
    })
}
