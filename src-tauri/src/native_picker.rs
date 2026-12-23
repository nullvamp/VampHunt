//! Windows can load third-party shell extensions in a file dialog. Keep them
//! in a short-lived copy of this executable, outside the case window.
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

const FLAG: &str = "--path-picker";
const FAILED: &str = "Windows could not open the file dialog. The case is still open.";

#[derive(Serialize, Deserialize)]
pub(crate) struct Options {
    title: String,
    #[serde(default)]
    initial: String,
    #[serde(default)]
    extensions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Request {
    owner: isize,
    options: Options,
    save_as: Option<String>,
}

#[tauri::command]
pub(crate) async fn pick_native(
    window: tauri::WebviewWindow,
    options: Options,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || run(&window, options, None))
        .await
        .map_err(|e| e.to_string())?
}

pub(crate) fn save(window: &tauri::WebviewWindow, name: &str) -> Result<Option<String>, String> {
    let options = Options {
        title: "Save a copy under a new name".into(),
        initial: String::new(),
        extensions: vec![],
    };
    run(window, options, Some(name.to_string()))
}

#[cfg(not(windows))]
fn run(_: &tauri::WebviewWindow, _: Options, _: Option<String>) -> Result<Option<String>, String> {
    Err(FAILED.into())
}

#[cfg(windows)]
fn run(
    window: &tauri::WebviewWindow,
    options: Options,
    save_as: Option<String>,
) -> Result<Option<String>, String> {
    use std::os::windows::process::CommandExt;
    let owner = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    let request = serde_json::to_vec(&Request {
        owner,
        options,
        save_as,
    })
    .map_err(|e| e.to_string())?;
    if request.len() > 256 * 1024 {
        return Err(FAILED.into());
    }
    let mut child = Command::new(std::env::current_exe().map_err(|_| FAILED)?)
        .arg(FLAG)
        .creation_flags(0x08000000) // CREATE_NO_WINDOW only suppresses the console.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    let sent = child.stdin.take().ok_or(FAILED)?.write_all(&request);
    let output = child.wait_with_output();
    // Windows disables the owner during Show. A crashed dialog can't undo it.
    let _ = window.set_enabled(true);
    let _ = window.set_focus();
    let result = output.map_err(|_| FAILED)?;
    if sent.is_err() || !result.status.success() {
        return Err(FAILED.into());
    }
    // A normal Cancel is JSON null. An empty or invalid response is a failure.
    serde_json::from_slice(&result.stdout).map_err(|_| FAILED.into())
}

pub(crate) fn worker_requested() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return false;
    }
    #[cfg(windows)]
    {
        let input = io::stdin().lock().take(256 * 1024);
        if let Ok(request) = serde_json::from_reader::<_, Request>(input) {
            let result = std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || show(request))
                .ok()
                .and_then(|worker| worker.join().ok());
            if let Some(Ok(path)) = result {
                let _ = serde_json::to_writer(io::stdout().lock(), &path);
            }
        }
    }
    true
}

fn starting_folder(raw: &str) -> Option<String> {
    let raw = crate::paths::readable(raw.trim().trim_matches('"'));
    let path = Path::new(&raw);
    if !path.is_absolute() || raw.replace('/', r"\").starts_with(r"\\") || raw.contains('\0') {
        return None;
    }
    let meta = path.metadata().ok()?;
    let folder = if meta.is_file() { path.parent()? } else { path };
    Some(crate::paths::display(folder))
}

#[cfg(windows)]
fn show(request: Request) -> windows::core::Result<Option<String>> {
    use windows::{
        core::{HRESULT, HSTRING, PCWSTR},
        Win32::{
            Foundation::{ERROR_CANCELLED, HWND},
            System::{
                Com::{
                    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize,
                    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
                },
                Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX},
            },
            UI::Shell::{
                Common::COMDLG_FILTERSPEC, FileOpenDialog, FileSaveDialog, IFileDialog, IShellItem,
                SHCreateItemFromParsingName, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST,
                FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
                SIGDN_FILESYSPATH,
            },
        },
    };
    let Options {
        title,
        initial,
        extensions,
    } = request.options;
    // SAFETY: The worker owns its STA. All COM objects are dropped before
    // CoUninitialize, and all UTF-16 buffers outlive the API calls using them.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        let result = (|| {
            let class = if request.save_as.is_some() {
                &FileSaveDialog
            } else {
                &FileOpenDialog
            };
            let dialog: IFileDialog = CoCreateInstance(class, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetTitle(&HSTRING::from(title))?;
            let mut flags = dialog.GetOptions()?
                | FOS_FORCEFILESYSTEM
                | FOS_PATHMUSTEXIST
                | FOS_NOCHANGEDIR
                | FOS_DONTADDTORECENT;
            if let Some(name) = request.save_as {
                dialog.SetFileName(&HSTRING::from(name))?;
            } else if extensions.is_empty() {
                flags |= FOS_PICKFOLDERS;
            } else {
                flags |= FOS_FILEMUSTEXIST;
                let spec = HSTRING::from(format!("*.{}", extensions.join(";*.")));
                let label = HSTRING::from(format!("Supported files ({spec})"));
                dialog.SetFileTypes(&[COMDLG_FILTERSPEC {
                    pszName: PCWSTR(label.as_ptr()),
                    pszSpec: PCWSTR(spec.as_ptr()),
                }])?;
            }
            dialog.SetOptions(flags)?;
            if let Some(path) = starting_folder(&initial) {
                let folder: windows::core::Result<IShellItem> =
                    SHCreateItemFromParsingName(&HSTRING::from(path), None);
                if let Ok(folder) = folder {
                    let _ = dialog.SetFolder(&folder);
                }
            }
            let owner = HWND(request.owner as _);
            if let Err(error) = dialog.Show(Some(owner)) {
                if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) {
                    return Ok(None);
                }
                return Err(error);
            }
            let name = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = name.to_string();
            CoTaskMemFree(Some(name.0.cast()));
            Ok(Some(path?))
        })();
        CoUninitialize();
        result
    }
}
