use super::*;
use std::io::{copy, Cursor};
use walkdir::WalkDir;
use zip::ZipArchive;

fn safe_name(path: &str) -> bool {
    path.len() <= 360
        && path.split('/').all(|part| {
            let device = part
                .split('.')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !part.contains(['\\', ':', '*', '?', '<', '>', '|', '"'])
                && !part.chars().any(char::is_control)
                && !matches!(
                    device.as_str(),
                    "CON" | "AUX" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
                )
                && !(device.len() == 4 && (device.starts_with("COM") || device.starts_with("LPT")))
        })
}
fn allowed(f: &Feed, name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let yara = n.ends_with(".yar") || n.ends_with(".yara");
    let yaml = n.ends_with(".yml") || n.ends_with(".yaml");
    let base = n.rsplit('/').next().unwrap_or("");
    let license = base.starts_with("license") || base.starts_with("licence");
    match f.id {
        "elastic" => n.starts_with("yara/rules/") && yara,
        "signature-base" => {
            n.starts_with("yara/")
                && yara
                && (base.starts_with("expl_") || base.contains("cve_") || base.contains("cve-"))
        }
        "volexity" | "reversinglabs" => yara,
        "yara-core" => n == "packages/core/yara-rules-core.yar" || license,
        "hayabusa-rules" => {
            (yaml && (n.starts_with("sigma/") || n.starts_with("hayabusa/")))
                || n.starts_with("config/")
                || license
        }
        "chainsaw-rules" => (yaml && n.starts_with("rules/")) || license,
        "sigma-core" => (yaml && n.starts_with("rules/")) || n == "version.txt" || license,
        "yara-x-engine" => n == "yr.exe" || license,
        "hayabusa-engine" => {
            n.starts_with("hayabusa-") && n.ends_with("-win-x64.exe") && !n.contains('/')
                || n.starts_with("config/")
                || license
        }
        "chainsaw-engine" => {
            n == "chainsaw/chainsaw.exe"
                || n == "chainsaw.exe"
                || n.starts_with("chainsaw/mappings/")
                || license
        }
        _ => false,
    }
}
fn write_once(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = fs::File::create_new(path).map_err(err)?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(err)
}
fn compile(root: &Path, stage: &Path, file: &Path) -> Result<()> {
    let temp = tempfile::tempdir_in(stage.parent().unwrap()).map_err(err)?;
    let mut command = crate::detections::engine_command(&root.join("active/yara-x/yr.exe"));
    command.args(["compile", "--disable-warnings"]);
    if stage.join("path-context").exists() {
        crate::detections::path_context(&mut command, "", "");
    }
    let out = command
        .arg("-o")
        .arg(temp.path().join("check.yarc"))
        .arg(file)
        .output()
        .map_err(err)?;
    if !out.status.success() {
        return Err(format!(
            "YARA-X rejected the update. {}",
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(390)
                .collect::<String>()
        ));
    }
    Ok(())
}
fn prepare(root: &Path, stage: &Path, bytes: &[u8], f: &Feed, r: &Remote) -> Result<String> {
    if f.id == "kev" {
        let catalog = kev::parse(bytes)?;
        write_once(&stage.join("catalog.json"), bytes)?;
        return Ok(format!("CISA catalog verified · {} entries", catalog.count));
    }
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(err)?;
    if zip.len() > 65_000 {
        return Err("Archive entry limit exceeded.".into());
    }
    let mut total = 0;
    let mut sources = Vec::new();
    let mut skipped = 0;
    let mut external = String::new();
    if f.id == "signature-base" {
        let index = zip
            .file_names()
            .position(|name| name.ends_with("/yara/external-variable-rules.txt"))
            .ok_or("Missing list of scanner-specific rules.")?;
        zip.by_index(index)
            .map_err(err)?
            .take(65536)
            .read_to_string(&mut external)
            .map_err(err)?;
    }
    if f.id == "volexity" {
        // Some Volexity documents call math.min without importing the module.
        sources.push("import \"math\"".to_owned());
    }
    let mut count = 0;
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).map_err(err)?;
        if file.is_dir() {
            continue;
        }
        let name = if f.branch.is_empty() {
            file.name()
        } else {
            file.name().split_once('/').map(|(_, s)| s).unwrap_or("")
        };
        if !allowed(f, name) {
            continue;
        }
        if external
            .lines()
            .any(|n| Some(n.trim()) == name.rsplit('/').next())
        {
            match name.rsplit('/').next().unwrap_or("") {
                "expl_citrix_netscaler_adc_exploitation_cve_2023_3519.yar"
                | "expl_connectwise_screenconnect_vuln_feb24.yar" => {
                    if !stage.join("path-context").exists() {
                        write_once(&stage.join("path-context"), b"1")?;
                    }
                }
                _ => {
                    skipped += 1;
                    continue;
                }
            }
        }
        if file.is_symlink()
            || !safe_name(name)
            || file.size() > 128 * 1024 * 1024
            || total + file.size() > 600 * 1024 * 1024
        {
            return Err(format!("Rejected unsafe or oversized archive entry {name}"));
        }
        total += file.size();
        let path = stage.join(name);
        let mut data = Vec::new();
        let len = file.size();
        copy(&mut (&mut file).take(len + 1), &mut data).map_err(err)?;
        if data.len() as u64 != len {
            return Err("Archive size mismatch.".into());
        }
        if f.path.starts_with("feeds/") {
            sources.push(String::from_utf8(data).map_err(err)?);
            continue;
        }
        if f.group != "Engines"
            && path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("exe") || s.eq_ignore_ascii_case("dll"))
        {
            return Err("Unexpected executable in rules.".into());
        }
        fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
        write_once(&path, &data)?;
        count += 1;
    }
    if f.path.starts_with("feeds/") {
        let (source, rules, issues) = crate::detections::prepare_feed(sources)?;
        if rules == 0 || issues != 0 {
            return Err(format!(
                "No usable rules or {issues} conflicting rule names."
            ));
        }
        let path = stage.join("rules.yar");
        write_once(&path, source.as_bytes())?;
        compile(root, stage, &path)?;
        let mut note = format!("{rules} rules compiled with YARA-X");
        if skipped > 0 {
            note.push_str(&format!(" · {skipped} scanner-specific files excluded"))
        }
        return Ok(note);
    }
    if count == 0 {
        return Err("Expected files missing from archive.".into());
    }
    if f.id == "yara-core" {
        let path = stage.join("packages/core/yara-rules-core.yar");
        if !path.is_file() {
            return Err("Missing YARA Forge Core package.".into());
        }
        compile(root, stage, &path)?;
        return Ok("YARA-X compilation passed".into());
    }
    if f.group == "Engines" {
        let exe = WalkDir::new(stage)
            .into_iter()
            .flatten()
            .find(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "exe"))
            .ok_or("Missing engine executable.")?;
        let output = crate::detections::engine_command(exe.path())
            .arg(if f.id == "hayabusa-engine" {
                "help"
            } else {
                "--version"
            })
            .output()
            .map_err(err)?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() || !text.contains(r.version.trim_start_matches('v')) {
            return Err("Engine version check failed.".into());
        }
        if f.id == "yara-x-engine" {
            let core = root.join("active/yara-core/packages/core/yara-rules-core.yar");
            if core.exists() {
                let temp = tempfile::tempdir().map_err(err)?;
                let out = crate::detections::engine_command(exe.path())
                    .args(["compile", "--disable-warnings", "-o"])
                    .arg(temp.path().join("core.yarc"))
                    .arg(core)
                    .output()
                    .map_err(err)?;
                if !out.status.success() {
                    return Err("New YARA-X cannot compile the installed core rules.".into());
                }
            }
        }
        return Ok("Release digest and engine version verified".into());
    }
    let required: &[&str] = match f.id {
        "hayabusa-rules" => &["hayabusa", "sigma", "config"],
        "chainsaw-rules" => &["rules/evtx", "rules/mft"],
        _ => &["rules"],
    };
    if required.iter().any(|dir| !stage.join(dir).is_dir()) {
        return Err("Missing required rule directories.".into());
    }
    let mut parsed = 0;
    for file in WalkDir::new(stage)
        .into_iter()
        .flatten()
        .filter(|f| f.file_type().is_file())
    {
        if file
            .path()
            .extension()
            .is_some_and(|s| s == "yml" || s == "yaml")
        {
            let text = fs::read_to_string(file.path()).map_err(err)?;
            for doc in serde_yaml_ng::Deserializer::from_str(&text) {
                serde::de::IgnoredAny::deserialize(doc).map_err(|e| {
                    format!(
                        "Invalid YAML in {}. {e}",
                        file.file_name().to_string_lossy()
                    )
                })?;
                parsed += 1;
            }
        }
    }
    if parsed == 0 {
        return Err("No rule documents in download.".into());
    }
    Ok(format!("{parsed} YAML documents checked"))
}
pub(super) fn store_dir(root: &Path, path: &str) -> Result<PathBuf> {
    let mut dir = root.to_owned();
    for part in path.split('/') {
        dir.push(part);
        if !dir.exists() {
            fs::create_dir(&dir).map_err(err)?
        }
        let meta = fs::symlink_metadata(&dir).map_err(err)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err("Cannot update a linked rules directory.".into());
            }
        }
        if !meta.is_dir() || meta.is_symlink() {
            return Err("Invalid rule storage path.".into());
        }
    }
    Ok(dir)
}
fn activate(root: &Path, stage: &Path, f: &Feed, doc: &Value) -> Result<()> {
    let target = root.join("active").join(f.path);
    let temp = stage.parent().unwrap();
    let backup = temp.join("previous");
    let mut next = tempfile::NamedTempFile::new_in(root).map_err(err)?;
    next.write_all(&serde_json::to_vec_pretty(doc).map_err(err)?)
        .map_err(err)?;
    next.as_file().sync_all().map_err(err)?;
    let existed = target.exists();
    if existed {
        store_dir(root, &format!("active/{}", f.path))?;
        fs::rename(&target, &backup).map_err(err)?;
    }
    let mut activated = false;
    let result = fs::rename(stage, &target).map_err(err).and_then(|_| {
        activated = true;
        next.persist(root.join("manifest.json")).map_err(err)?;
        Ok(())
    });
    if let Err(error) = result {
        if activated {
            fs::rename(&target, stage).map_err(err)?;
        }
        if existed {
            fs::rename(&backup, &target).map_err(err)?;
        }
        return Err(error);
    }
    Ok(())
}
pub(super) fn install(root: &Path, f: &Feed, r: &Remote) -> Result<String> {
    let mut doc = manifest(root)?;
    let current = installed(root, &doc, f);
    if !current.is_empty() && !newer(f, current, &r.version)? {
        return Ok("Already up to date".into());
    }
    let cache = store_dir(root, "cache")?;
    store_dir(
        root,
        if f.path.starts_with("feeds/") {
            "active/feeds"
        } else {
            "active"
        },
    )?;
    let temp = tempfile::Builder::new()
        .prefix("update-")
        .tempdir_in(&cache)
        .map_err(err)?;
    let stage = temp.path().join("next");
    fs::create_dir(&stage).map_err(err)?;
    let (bytes, url) = download(f, r)?;
    let validation = prepare(root, &stage, &bytes, f, r)?;
    let _exclusive = STORE
        .try_write()
        .map_err(|_| "Rules are in use. Retry after the scan finishes.")?;
    let sources = doc["sources"].as_array_mut().unwrap();
    sources.retain(|s| s["name"] != f.id);
    sources.push(json!({"name":f.id,"repository":format!("https://github.com/{}",f.repo),"release":r.version,"asset":r.asset,
        "url":url,"sha256":sha(&bytes),"installed_utc":Utc::now().to_rfc3339(),"validation":validation}));
    if let Err(e) = activate(root, &stage, f, &doc) {
        if temp.path().join("previous").exists() {
            let path = temp.keep();
            return Err(format!(
                "{e}. Previous version retained in {}",
                path.display()
            ));
        }
        return Err(e);
    }
    Ok(validation)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn traversal_and_filtering() {
        for p in [
            "../run.sh",
            "bad:x",
            "a\\b",
            "/root",
            "dir/nul.txt",
            "dir/.. /x",
        ] {
            assert!(!safe_name(p))
        }
        assert!(!allowed(feed("elastic").unwrap(), "yara/rules/app.exe"));
        assert!(allowed(
            feed("signature-base").unwrap(),
            "yara/expl_example.yar"
        ));
        assert!(!allowed(
            feed("signature-base").unwrap(),
            "yara/generic.yar"
        ));
    }
    #[test]
    fn activation_restores_prior_pack_if_manifest_cannot_commit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let old = store_dir(root, "active/kev").unwrap();
        fs::write(old.join("catalog.json"), "original").unwrap();
        let next = store_dir(root, "cache/next").unwrap();
        fs::create_dir(root.join("manifest.json")).unwrap();
        assert!(activate(root, &next, feed("kev").unwrap(), &json!({})).is_err());
        assert_eq!(
            fs::read_to_string(old.join("catalog.json")).unwrap(),
            "original"
        );
    }
}
