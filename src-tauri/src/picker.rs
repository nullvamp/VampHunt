//! List paths without loading Windows shell extensions into the application.
//! Only read one directory's names and types. Never open evidence for preview.
use crate::paths;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use tauri::Manager;

const PAGE: usize = 200;

#[derive(Serialize)]
pub(crate) struct Location {
    label: String,
    path: String,
    drive: bool,
}

pub(crate) fn picker_locations(app: tauri::AppHandle) -> Result<Vec<Location>, String> {
    let resolver = app.path();
    let mut locations = Vec::new();
    for (label, dir) in [
        ("Home", resolver.home_dir()),
        ("Desktop", resolver.desktop_dir()),
        ("Downloads", resolver.download_dir()),
        ("Documents", resolver.document_dir()),
    ] {
        if let Ok(dir) = dir {
            locations.push(Location {
                label: label.into(),
                path: paths::display(&dir),
                drive: false,
            });
        }
    }
    // Read the drive mask without probing removable media or mapped shares.
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
        // SAFETY: No parameters or caller-provided storage.
        let mask = unsafe { GetLogicalDrives() };
        for (index, drive) in ('A'..='Z').enumerate() {
            if mask & (1 << index) != 0 {
                locations.push(Location {
                    label: format!("{drive}:"),
                    path: format!(r"{drive}:\"),
                    drive: true,
                });
            }
        }
    }
    #[cfg(not(windows))]
    locations.push(Location {
        label: "/".into(),
        path: "/".into(),
        drive: true,
    });
    Ok(locations)
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Action {
    Initial,
    Browse,
    Choose,
}

#[derive(Deserialize)]
pub(crate) struct Request {
    path: String,
    action: Action,
    extensions: Vec<String>,
    query: String,
    after: Option<Item>,
}

#[derive(Deserialize, Serialize)]
struct Item {
    name: String,
    folder: bool,
}

impl Item {
    fn key(self) -> (bool, String, String) {
        (!self.folder, self.name.to_lowercase(), self.name)
    }
}

#[derive(Serialize, Default)]
pub(crate) struct Listing {
    path: String,
    parent: Option<String>,
    items: Vec<Item>,
    more: bool,
    skipped: usize,
    chosen: bool,
}

fn matches_file(path: &Path, extensions: &[String]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.iter().any(|ext| e.eq_ignore_ascii_case(ext)))
}

fn directory(entry: &fs::DirEntry) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
        // DirEntry metadata comes from FindNextFile, including for junctions.
        Ok(entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
    }
    #[cfg(not(windows))]
    Ok(entry.file_type()?.is_dir())
}

pub(crate) fn picker_list(request: Request) -> Result<Listing, String> {
    let raw = paths::readable(request.path.trim().trim_matches('"'));
    let mut path = PathBuf::from(&raw);
    if !path.is_absolute() || raw.contains('\0') {
        return Err("Enter a full path or choose a drive.".into());
    }
    #[cfg(windows)]
    if raw.replace('/', r"\").starts_with(r"\\.\") || raw.starts_with(r"\\?\") {
        return Err("Choose a folder or a file on a mounted drive.".into());
    }
    let problem = |err: std::io::Error| format!("Can't open this location. {err}");
    let metadata = fs::metadata(&path).map_err(problem)?;
    if request.action == Action::Initial && metadata.is_file() {
        path.pop();
    } else if !metadata.is_dir() {
        if !metadata.is_file() || !matches_file(&path, &request.extensions) {
            return Err(if request.extensions.is_empty() {
                "Choose a folder.".into()
            } else {
                "Choose a file with one of the listed extensions.".into()
            });
        }
        return Ok(Listing {
            path: raw,
            chosen: true,
            ..Default::default()
        });
    } else if request.action == Action::Choose && request.extensions.is_empty() {
        fs::read_dir(&path).map_err(problem)?;
        return Ok(Listing {
            path: raw,
            chosen: true,
            ..Default::default()
        });
    }

    let query = request.query.trim().to_lowercase();
    let after = request.after.map(Item::key);
    let mut result = Listing {
        path: paths::display(&path),
        parent: path.parent().map(paths::display),
        ..Default::default()
    };
    // Keep just the next page, even when the directory has millions of names.
    // The actual name breaks ties for case-sensitive volumes.
    let mut page = BTreeSet::new();
    for entry in fs::read_dir(path).map_err(problem)? {
        let Ok(entry) = entry else {
            result.skipped += 1;
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            result.skipped += 1;
            continue;
        };
        let Ok(folder) = directory(&entry) else {
            result.skipped += 1;
            continue;
        };
        if !folder && !matches_file(Path::new(&name), &request.extensions) {
            continue;
        }
        let key = Item { name, folder }.key();
        if !key.1.contains(&query) || after.as_ref().is_some_and(|cursor| &key <= cursor) {
            continue;
        }
        page.insert(key);
        if page.len() > PAGE {
            result.more = true;
            page.pop_last();
        }
    }
    result.items = page
        .into_iter()
        .map(|(file, _, name)| Item {
            name,
            folder: !file,
        })
        .collect();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &Path, extensions: &[&str]) -> Request {
        Request {
            path: paths::display(path),
            action: Action::Browse,
            extensions: extensions.iter().map(|s| s.to_string()).collect(),
            query: String::new(),
            after: None,
        }
    }

    #[test]
    fn browsing_never_commits_the_initial_file_or_modifies_evidence() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Case 01 – أدلة");
        fs::create_dir(&dir).unwrap();
        let disk = dir.join("disk.E01");
        fs::write(&disk, b"image").unwrap();
        fs::write(dir.join("backup.vhcase"), b"backup").unwrap();
        fs::create_dir(dir.join("nested")).unwrap();
        let mut initial = request(&disk, &["e01"]);
        initial.action = Action::Initial;
        let result = picker_list(initial).unwrap();
        assert!(!result.chosen);
        assert_eq!(result.path, paths::display(&dir));
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].name, "nested");
        assert_eq!(result.items[1].name, "disk.E01");
        let result = picker_list(request(&dir, &[])).unwrap();
        assert_eq!(result.items.len(), 1);
        assert!(result.items[0].folder);
        let mut folder = request(&dir, &[]);
        folder.action = Action::Choose;
        assert!(picker_list(folder).unwrap().chosen);
        let mut selected = request(&disk, &["e01"]);
        selected.action = Action::Choose;
        selected.path = format!("\"{}\"", selected.path);
        let result = picker_list(selected).unwrap();
        assert!(result.chosen);
        assert_eq!(result.path, paths::display(&disk));
        assert_eq!(fs::read(disk).unwrap(), b"image");
    }

    #[test]
    fn missing_locations_and_invalid_selections_are_recoverable() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file.txt");
        fs::write(&file, b"example").unwrap();
        assert!(picker_list(request(&file, &[])).is_err());
        assert!(picker_list(request(&file, &["img"])).is_err());
        assert!(picker_list(request(Path::new("relative"), &[])).is_err());
        fs::remove_file(&file).unwrap();
        assert!(picker_list(request(&file, &["txt"])).is_err());
        assert!(picker_list(request(root.path(), &[]))
            .unwrap()
            .items
            .is_empty());
    }

    #[test]
    fn search_reaches_late_entries_and_pages_do_not_overlap() {
        let root = tempfile::tempdir().unwrap();
        for n in 0..(PAGE + 1) {
            fs::write(root.path().join(format!("{n:04}.img")), []).unwrap();
        }
        let mut first = picker_list(request(root.path(), &["img"])).unwrap();
        assert_eq!(first.items.len(), PAGE);
        assert!(first.more);
        let mut second = request(root.path(), &["img"]);
        second.after = first.items.pop();
        let last = picker_list(second).unwrap();
        assert!(!last.more);
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.items[0].name, format!("{PAGE:04}.img"));
        let mut filtered = request(root.path(), &["img"]);
        filtered.query = format!("{PAGE:04}.IMG");
        let found = picker_list(filtered).unwrap();
        assert_eq!(found.items.len(), 1);
        assert_eq!(found.items[0].name, last.items[0].name);
    }
}
