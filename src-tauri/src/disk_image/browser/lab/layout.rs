//! Probe only shallow directory names in a disposable reader. Never follow links.
use super::*;
use cap_std::fs::Dir;

#[derive(Serialize, Deserialize)]
pub(crate) struct Probe {
    source: String,
    image: bool,
    #[serde(default)]
    completion: Option<Completion>,
}
#[derive(Serialize, Deserialize)]
struct Completion {
    volume: Option<usize>,
    volume_folder: Option<String>,
    selection: Option<String>,
    language: Language,
    components: Vec<String>,
    prefix: String,
}
impl Completion {
    // Tab never submits shell text and never opens an audit file.
    fn inspect(self, source: String, image: bool) -> Result<Value> {
        if image != self.volume.is_some()
            || self.components.len() > 64
            || self.components.iter().any(|s| {
                s.len() > 255
                    || s.contains(['\0', '/', '\\', ':'])
                    || matches!(s.as_str(), "" | "." | "..")
            })
            || self.prefix.len() > 255
            || !matches!(
                self.language,
                Language::PowerShell | Language::Bash | Language::Zsh
            )
        {
            return Err("Invalid completion path.".into());
        }
        let mut reader = scan::Reader::new(&Job {
            source,
            case: String::new(),
            code: String::new(),
            volume: self.volume,
            selection: self.selection,
            volume_folder: self.volume_folder,
            language: self.language,
            mount: None,
            terminal: None,
        })?;
        reader.complete(
            self.components,
            self.prefix,
            self.language == Language::PowerShell,
        )
    }
}
#[derive(Serialize, Debug)]
struct Root {
    path: String,
    system: &'static str,
    score: u8,
    drive: Option<String>,
}
fn letter(n: &str) -> Option<String> {
    let n = n.strip_suffix('$').unwrap_or(n);
    (n.len() == 1 && n.as_bytes()[0].is_ascii_alphabetic()).then(|| n.to_ascii_uppercase())
}
fn classify(dirs: &[String]) -> (&'static str, u8) {
    let has = |n: &str| dirs.iter().any(|v| v.eq_ignore_ascii_case(n));
    if has("Windows") {
        return (
            "Windows",
            10 + u8::from(has("Program Files")) + u8::from(has("Users")),
        );
    }
    if has("Library")
        || has("Applications")
        || has("System") && has("Users")
        || has("private") && has("Users")
    {
        return ("macOS", 8 + u8::from(has("Users")));
    }
    if has("ProgramData") || has("Program Files") {
        return ("Windows", 7);
    }
    if has("etc") || has("var") || has("home") {
        return ("Linux", 5 + u8::from(has("etc")) + u8::from(has("var")));
    }
    if has("Users") {
        return ("Unknown", 2);
    }
    ("Unknown", 0)
}
fn roots(mut read: impl FnMut(&[usize]) -> Result<Vec<(usize, String)>>) -> Result<Vec<Root>> {
    let mut work = std::collections::VecDeque::from([(vec![], String::new(), None)]);
    let mut found = vec![];
    let mut visited = 0;
    while let Some((trail, path, drive)) = work.pop_front() {
        if visited >= 40 {
            break;
        }
        visited += 1;
        let Ok(items) = read(&trail) else {
            if trail.is_empty() {
                return Err("Cannot read the source root.".into());
            }
            continue;
        };
        let (system, mut score) = classify(&items.iter().map(|x| x.1.clone()).collect::<Vec<_>>());
        let system = if system == "Unknown" && drive.is_some() {
            score = score.max(if drive.as_deref() == Some("C") { 3 } else { 1 });
            "Windows"
        } else {
            system
        };
        if trail.is_empty()
            || score > 0
            || drive.is_some()
            || path
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .starts_with("volume-")
        {
            found.push(Root {
                path: path.clone(),
                system,
                score,
                drive: drive.clone(),
            });
        }
        if score >= 5 || trail.len() >= 4 {
            continue;
        }
        let few = items.len() <= 4;
        for (idx, n) in items {
            if found.len() + work.len() >= 40 {
                break;
            }
            let low = n.to_ascii_lowercase();
            if n.is_empty()
                || n.len() > 240
                || matches!(n.as_str(), "." | "..")
                || n.contains(['\\', '/', ':', '\0'])
            {
                continue;
            }
            let drive = letter(&n);
            if !few
                && drive.is_none()
                && !low.starts_with("volume-")
                && !low.starts_with("disk-")
                && !matches!(
                    low.as_str(),
                    "root" | "evidence" | "ubuntu" | "linux" | "macos" | "rootfs"
                )
            {
                continue;
            }
            let mut sub = trail.clone();
            sub.push(idx);
            work.push_back((
                sub,
                if path.is_empty() {
                    n
                } else {
                    format!("{path}/{n}")
                },
                drive,
            ));
        }
    }
    found.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| (b.drive.as_deref() == Some("C")).cmp(&(a.drive.as_deref() == Some("C"))))
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(found)
}
fn folder(dir: &Dir) -> Result<Vec<Root>> {
    let mut paths: Vec<std::path::PathBuf> = vec![];
    roots(|trail| {
        let rel = trail
            .last()
            .map(|idx| paths[*idx].clone())
            .unwrap_or_else(std::path::PathBuf::new);
        let entries = if trail.is_empty() {
            dir.entries()?
        } else {
            dir.read_dir(&rel)?
        };
        let mut names = vec![];
        for item in entries.take(4096).flatten() {
            let Ok(n) = item.file_name().into_string() else {
                continue;
            };
            let path = rel.join(&n);
            if let Ok(m) = dir.symlink_metadata(&path) {
                if m.is_dir() && !scan::link(&m) {
                    names.push((paths.len(), n));
                    paths.push(path);
                }
            }
        }
        Ok(names)
    })
}
pub(super) fn inspect(p: Probe) -> Result<Value> {
    let path = Path::new(&p.source);
    if !path.is_absolute() {
        return Err("Select a source.".into());
    }
    if let Some(args) = p.completion {
        return args.inspect(p.source, p.image);
    }
    if !p.image {
        return Ok(
            json!({"roots":folder(&Dir::open_ambient_dir(path,cap_std::ambient_authority())?)?}),
        );
    }
    let mut image = Image::open(path)?;
    let mut result = image.describe();
    for (idx, volume) in result["volumes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        if !volume["issue"].is_null() {
            continue;
        }
        let choices = roots(|trail| {
            let d = image.directory(idx, trail)?;
            Ok(d.listing
                .names
                .iter()
                .filter(|n| !n.deleted && n.directory)
                .take(4096)
                .filter(|n| d.info(n.index).is_ok_and(|m| m.kind == 2))
                .map(|n| (n.index, n.name.clone()))
                .collect())
        });
        match choices {
            Ok(list) => volume["roots"] = json!(list),
            Err(e) => volume["issue"] = json!(e.to_string()),
        }
    }
    image.inputs.check_unchanged()?;
    Ok(result)
}
