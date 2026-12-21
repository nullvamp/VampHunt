//! Public GitHub feeds only. The UI supplies a catalog ID, never a URL or path.
mod checks;
mod install;
pub(crate) mod kev;
pub(crate) mod portable;

use chrono::Utc;
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, RwLock, RwLockReadGuard},
    time::Duration,
};
use tauri::Manager;
use ureq::{
    tls::{RootCerts, TlsConfig, TlsProvider},
    Agent,
};

type Result<T> = std::result::Result<T, String>;
static STORE: RwLock<()> = RwLock::new(());
pub(crate) static BUSY: Mutex<()> = Mutex::new(());
pub(crate) fn read_guard() -> Result<RwLockReadGuard<'static, ()>> {
    STORE
        .read()
        .map_err(|_| "Restart VampHunt before reading rule packs.".into())
}
const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP: &str = "vamphunt";
#[derive(Clone, Copy)]
struct Feed {
    id: &'static str,
    name: &'static str,
    repo: &'static str,
    group: &'static str,
    path: &'static str,
    branch: &'static str,
    optional: bool,
}
macro_rules! feed {
    ($id:literal,$name:literal,$repo:literal,$group:literal,$path:literal,$branch:literal,$opt:literal) => {
        Feed {
            id: $id,
            name: $name,
            repo: $repo,
            group: $group,
            path: $path,
            branch: $branch,
            optional: $opt,
        }
    };
}
static FEEDS: &[Feed] = &[
    feed!(
        "vamphunt",
        "VampHunt",
        "nullvamp/VampHunt",
        "Application",
        "",
        "",
        false
    ),
    feed!(
        "yara-core",
        "YARA Forge Core",
        "YARAHQ/yara-forge",
        "YARA",
        "yara-core",
        "",
        false
    ),
    feed!(
        "elastic",
        "Elastic Security",
        "elastic/protections-artifacts",
        "YARA",
        "feeds/elastic",
        "main",
        false
    ),
    feed!(
        "signature-base",
        "Signature Base · exploits",
        "Neo23x0/signature-base",
        "YARA",
        "feeds/signature-base",
        "master",
        false
    ),
    feed!(
        "volexity",
        "Volexity",
        "volexity/threat-intel",
        "YARA",
        "feeds/volexity",
        "main",
        true
    ),
    feed!(
        "reversinglabs",
        "ReversingLabs",
        "reversinglabs/reversinglabs-yara-rules",
        "YARA",
        "feeds/reversinglabs",
        "develop",
        true
    ),
    feed!(
        "kev",
        "CISA KEV",
        "cisagov/kev-data",
        "Intelligence",
        "kev",
        "develop",
        false
    ),
    feed!(
        "hayabusa-rules",
        "Hayabusa rules",
        "Yamato-Security/hayabusa-rules",
        "Event & artifact rules",
        "hayabusa-rules",
        "main",
        false
    ),
    feed!(
        "sigma-core",
        "Sigma Core",
        "SigmaHQ/sigma",
        "Event & artifact rules",
        "sigma-core",
        "",
        false
    ),
    feed!(
        "chainsaw-rules",
        "Chainsaw rules",
        "WithSecureLabs/chainsaw",
        "Event & artifact rules",
        "chainsaw-rules",
        "master",
        false
    ),
    feed!(
        "yara-x-engine",
        "YARA-X",
        "VirusTotal/yara-x",
        "Engines",
        "yara-x",
        "",
        false
    ),
    feed!(
        "hayabusa-engine",
        "Hayabusa",
        "Yamato-Security/hayabusa",
        "Engines",
        "hayabusa-engine",
        "",
        false
    ),
    feed!(
        "chainsaw-engine",
        "Chainsaw",
        "WithSecureLabs/chainsaw",
        "Engines",
        "chainsaw-engine",
        "",
        false
    ),
];
pub(crate) fn managed_yara() -> impl Iterator<Item = (&'static str, &'static str)> {
    FEEDS
        .iter()
        .filter(|f| f.path.starts_with("feeds/"))
        .map(|f| (f.path, f.name))
}
fn feed(id: &str) -> Result<&'static Feed> {
    FEEDS
        .iter()
        .find(|f| f.id == id)
        .ok_or_else(|| "Unknown update source.".into())
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Remote {
    version: String,
    notes: String,
    date: String,
    asset: String,
    hash: String,
    sig_hash: String,
}
static CLIENT: LazyLock<Agent> = LazyLock::new(|| {
    Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .https_only(true)
        .max_redirects(5)
        .user_agent(concat!("VampHunt/", env!("CARGO_PKG_VERSION")))
        .timeout_global(Some(Duration::from_secs(150)))
        .build()
        .into()
});
pub(crate) fn get(url: &str, limit: u64) -> Result<Vec<u8>> {
    request(url, limit, false).map_err(|e| match e {
        checks::Failure::Other(message) => message,
        checks::Failure::Limited(_) => "GitHub paused downloads. Try again later.".into(),
    })
}
fn request(url: &str, limit: u64, catalog: bool) -> std::result::Result<Vec<u8>, checks::Failure> {
    let mut response = CLIENT
        .get(url)
        .config()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(if limit <= 4_194_304 {
            20
        } else {
            150
        })))
        .build()
        .call()
        .map_err(|e| format!("GitHub request failed. {e}"))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        if catalog && matches!(status, 403 | 429) {
            let mut body = String::new();
            let _ = response
                .body_mut()
                .as_reader()
                .take(4096)
                .read_to_string(&mut body);
            if let Some(wait) = checks::rate_limit(
                status,
                response.headers(),
                &body,
                Utc::now().timestamp_millis(),
            ) {
                return Err(checks::Failure::Limited(wait));
            }
        }
        return Err(format!("GitHub returned {status}").into());
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > limit {
        return Err("Download exceeds the size limit.".to_string().into());
    }
    Ok(bytes)
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn checked(bytes: Vec<u8>, hash: &str) -> Result<Vec<u8>> {
    if sha(&bytes) != hash {
        return Err("SHA-256 verification failed. No files were changed.".into());
    }
    Ok(bytes)
}
fn version(v: &str) -> Result<Version> {
    let v = Version::parse(v.trim_start_matches('v')).map_err(err)?;
    if !v.pre.is_empty() {
        return Err("Only stable builds are supported.".into());
    }
    Ok(v)
}
fn newer(f: &Feed, current: &str, next: &str) -> Result<bool> {
    if next.is_empty() {
        return Ok(false);
    }
    if !f.branch.is_empty() {
        return Ok(next != current);
    }
    if f.id == APP || f.group == "Engines" {
        return Ok(version(next)?.cmp_precedence(&version(current)?).is_gt());
    }
    Ok(next.trim_start_matches('r') > current.trim_start_matches('r'))
}
fn valid_sha(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit())
}
fn lookup(f: &Feed) -> std::result::Result<Remote, checks::Failure> {
    let suffix = if f.branch.is_empty() {
        "releases/latest".to_owned()
    } else {
        format!("commits/{}", f.branch)
    };
    let url = format!("https://api.github.com/repos/{}/{suffix}", f.repo);
    let raw = match request(&url, 4_194_304, true) {
        Err(checks::Failure::Other(e)) if f.id == APP && e == "GitHub returned 404" => {
            return Ok(Remote::default())
        }
        other => other?,
    };
    parse_remote(f, &raw).map_err(Into::into)
}
fn parse_remote(f: &Feed, raw: &[u8]) -> Result<Remote> {
    let data: Value = serde_json::from_slice(raw).map_err(err)?;
    if !f.branch.is_empty() {
        let commit = data["sha"].as_str().unwrap_or("");
        if !valid_sha(commit, 40) {
            return Err("Missing GitHub revision.".into());
        }
        return Ok(Remote {
            version: commit.into(),
            date: data["commit"]["committer"]["date"]
                .as_str()
                .unwrap_or("")
                .into(),
            notes: data["commit"]["message"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(900)
                .collect(),
            ..Default::default()
        });
    }
    let tag = data["tag_name"].as_str().unwrap_or("");
    if tag.is_empty()
        || tag.len() > 70
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        || data["prerelease"] != false
        || data["draft"] != false
    {
        return Err("Expected a stable GitHub release.".into());
    }
    let mut remote = Remote {
        version: tag.into(),
        date: data["published_at"].as_str().unwrap_or("").into(),
        notes: data["body"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(if f.id == APP { 12000 } else { 1900 })
            .collect(),
        ..Default::default()
    };
    let asset = match f.id {
        APP => {
            version(tag)?;
            "VampHunt.exe".into()
        }
        "yara-core" => "yara-forge-rules-core.zip".into(),
        "sigma-core" => "sigma_core.zip".into(),
        "yara-x-engine" => format!("yara-x-{tag}-x86_64-pc-windows-msvc.zip"),
        "hayabusa-engine" => format!("hayabusa-{}-win-x64.zip", tag.trim_start_matches('v')),
        "chainsaw-engine" => "chainsaw_x86_64-pc-windows-msvc.zip".into(),
        _ => return Err("Missing release policy.".into()),
    };
    let digest = |name: &str| {
        data["assets"]
            .as_array()?
            .iter()
            .find(|a| a["name"] == name)?["digest"]
            .as_str()?
            .strip_prefix("sha256:")
            .filter(|s| valid_sha(s, 64))
            .map(str::to_owned)
    };
    remote.hash = digest(&asset).unwrap_or_default();
    if f.id == APP {
        remote.sig_hash = digest("VampHunt.exe.sig").unwrap_or_default()
    }
    remote.asset = asset;
    Ok(remote)
}
fn manifest(root: &Path) -> Result<Value> {
    let data = fs::read_to_string(root.join("manifest.json")).map_err(err)?;
    let value: Value = serde_json::from_str(data.trim_start_matches('\u{feff}')).map_err(err)?;
    if !value["sources"].is_array() {
        return Err("Invalid rule manifest.".into());
    }
    Ok(value)
}
fn installed<'a>(root: &Path, doc: &'a Value, f: &Feed) -> &'a str {
    if f.id == APP {
        return VERSION;
    }
    if !root.join("active").join(f.path).is_dir() {
        return "";
    }
    doc["sources"]
        .as_array()
        .and_then(|items| items.iter().find(|s| s["name"] == f.id))
        .and_then(|s| s["release"].as_str())
        .unwrap_or("")
}
fn can_install(f: &Feed, r: &Remote) -> bool {
    !f.branch.is_empty() || (!r.hash.is_empty() && (f.id != APP || !r.sig_hash.is_empty()))
}
fn inventory(root: &Path, catalog: &checks::Catalog) -> Result<Value> {
    let _read = read_guard()?;
    let doc = manifest(root).unwrap_or_else(|_| json!({"sources":[]}));
    let cache = &catalog.remotes;
    let errors = &catalog.errors;
    let items = FEEDS.iter().map(|f|{
        let current=installed(root,&doc,f);
        let r=cache.get(f.id);
        let next=r.map(|r|r.version.as_str()).unwrap_or("");
        let status=if errors.contains_key(f.id) {"error"} else if r.is_none() {"unchecked"} else if next.is_empty() {"unpublished"}
            else if current.is_empty() {"missing"} else if newer(f,current,next).unwrap_or(false) {"update"} else {"current"};
        let entry=doc["sources"].as_array().and_then(|rows|rows.iter().find(|x|x["name"]==f.id));
        json!({"id":f.id,"group":f.group,"name":f.name,"repo":f.repo,"optional":f.optional,"installed":current,
            "status":status,"error":errors.get(f.id),"latest":next,"notes":r.map(|x|x.notes.as_str()),"date":r.map(|x|&x.date),
            "available":r.is_some_and(|r|can_install(f,r)),"note":entry.and_then(|e|e["validation"].as_str())})
    }).collect::<Vec<_>>();
    Ok(json!({"items":items, "schedule":catalog.schedule}))
}

#[tauri::command]
pub async fn update_inventory(app: tauri::AppHandle) -> Result<Value> {
    tauri::async_runtime::spawn_blocking(move || {
        checks::run(
            &crate::detections::rules_root(Some(&app)),
            app.path().app_cache_dir().ok().as_deref(),
            false,
        )
    })
    .await
    .map_err(err)?
}

#[tauri::command]
pub async fn check_updates(app: tauri::AppHandle) -> Result<Value> {
    tauri::async_runtime::spawn_blocking(move || {
        checks::run(
            &crate::detections::rules_root(Some(&app)),
            app.path().app_cache_dir().ok().as_deref(),
            true,
        )
    })
    .await
    .map_err(err)?
}
fn download(f: &Feed, r: &Remote) -> Result<(Vec<u8>, String)> {
    if !can_install(f, r) {
        return Err("No verifiable Windows asset in this release.".into());
    }
    let url = if f.id == "kev" {
        format!(
            "https://raw.githubusercontent.com/{}/{}/known_exploited_vulnerabilities.json",
            f.repo, r.version
        )
    } else if !f.branch.is_empty() {
        format!("https://codeload.github.com/{}/zip/{}", f.repo, r.version)
    } else {
        format!(
            "https://github.com/{}/releases/download/{}/{}",
            f.repo, r.version, r.asset
        )
    };
    let bytes = get(&url, 192 * 1024 * 1024)?;
    Ok((
        if f.branch.is_empty() {
            checked(bytes, &r.hash)?
        } else {
            bytes
        },
        url,
    ))
}
#[tauri::command]
pub async fn install_update(app: tauri::AppHandle, id: String, expected: String) -> Result<String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = BUSY
            .try_lock()
            .map_err(|_| "An update is already in progress.")?;
        let f = feed(&id)?;
        let r = checks::remote(&id)?;
        if expected != r.version || expected.is_empty() {
            return Err("Version changed. Check again.".into());
        }
        if id == APP {
            return portable::stage(f, &r);
        }
        install::install(&crate::detections::rules_root(Some(&app)), f, &r)
    })
    .await
    .map_err(err)?
}
#[tauri::command]
pub fn show_release(id: String) -> Result<()> {
    let f = feed(&id)?;
    let url = format!(
        "https://github.com/{}/{}",
        f.repo,
        if f.branch.is_empty() {
            "releases"
        } else {
            "commits"
        }
    );
    #[cfg(windows)]
    crate::detections::engine_command(
        &PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing Windows directory.")?)
            .join("explorer.exe"),
    )
    .arg(url)
    .spawn()
    .map_err(err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_stable_only() {
        assert!(newer(feed(APP).unwrap(), "0.9.9", "v0.10.0").unwrap());
        assert!(!newer(feed(APP).unwrap(), "0.9.9", "v0.9.8").unwrap());
        assert!(newer(feed(APP).unwrap(), "0.9.9", "v0.10.0-beta").is_err());
        assert!(feed("../rules").is_err());
        assert!(checked(vec![1, 2], "wrong").is_err());
    }
    #[test]
    #[ignore = "uses a pinned public rule archive in a disposable test directory"]
    fn signature_context_pack() {
        let root = PathBuf::from(std::env::var_os("VH_TEST_UPDATES").unwrap());
        assert!(root.ends_with("test-rules"));
        let r = Remote {
            version: "a64d7083c60480dac8771b5b8ed3f156c193d93c".into(),
            ..Default::default()
        };
        println!(
            "{}",
            install::install(&root, feed("signature-base").unwrap(), &r).unwrap()
        );
        assert!(root
            .join("active/feeds/signature-base/path-context")
            .is_file());
    }
    #[test]
    #[ignore = "queries public GitHub, installs only to an isolated test directory"]
    fn check_public_catalog() {
        let root = PathBuf::from(std::env::var_os("VH_TEST_UPDATES").unwrap());
        assert!(root.ends_with("test-rules"));
        let rows = checks::run(&root, None, true).unwrap();
        for row in rows["items"].as_array().unwrap() {
            println!(
                "{} {} {} {}",
                row["name"], row["status"], row["latest"], row["error"]
            );
        }
        assert!(FEEDS.iter().all(|f| checks::remote(f.id).is_ok()));
        let mut failed = vec![];
        for id in std::env::var("VH_TEST_INSTALL")
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
        {
            println!("Testing {id}");
            let result = install::install(&root, feed(id).unwrap(), &checks::remote(id).unwrap());
            println!("{result:?}");
            if result.is_err() {
                failed.push(id.to_owned());
            }
        }
        assert!(failed.is_empty(), "Failed validation: {failed:?}");
    }
}
