//! KEV is a local cross-reference, never proof of exploitation.
use super::*;
use regex::Regex;
use std::{collections::BTreeSet, sync::Arc};
use walkdir::WalkDir;
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Advisory {
    #[serde(rename = "cveID")]
    id: String,
    vendor_project: String,
    product: String,
    date_added: String,
    vulnerability_name: String,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Catalog {
    catalog_version: String,
    pub(super) count: usize,
    vulnerabilities: Vec<Advisory>,
}
static CVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)CVE[-_ ](20[0-9]{2})[-_ ]([0-9]{4,7})\b|CVE[-_ ](20[0-9]{2})[-_ ]([0-9]{4,7})_",
    )
    .unwrap()
});
fn ids(text: &str) -> BTreeSet<String> {
    CVE.captures_iter(text)
        .map(|c| {
            format!(
                "CVE-{}-{}",
                c.get(1).or(c.get(3)).unwrap().as_str(),
                c.get(2).or(c.get(4)).unwrap().as_str()
            )
        })
        .collect()
}
pub(super) fn parse(data: &[u8]) -> Result<Catalog> {
    let mut c: Catalog = serde_json::from_slice(data).map_err(err)?;
    if c.count == 0
        || c.count != c.vulnerabilities.len()
        || c.vulnerabilities
            .iter()
            .any(|v| !ids(&v.id).contains(&v.id))
    {
        return Err("Invalid CISA KEV catalog.".into());
    }
    c.vulnerabilities
        .sort_by(|a, b| b.date_added.cmp(&a.date_added));
    Ok(c)
}
type Cache = Option<(PathBuf, std::time::SystemTime, Arc<Catalog>)>;
static CACHE: Mutex<Cache> = Mutex::new(None);
pub(crate) fn load(root: &Path) -> Result<Arc<Catalog>> {
    let file = root.join("active/kev/catalog.json");
    let modified = fs::metadata(&file)
        .and_then(|m| m.modified())
        .map_err(err)?;
    let mut cached = CACHE.lock().map_err(err)?;
    if let Some((path, date, c)) = &*cached {
        if path == &file && *date == modified {
            return Ok(c.clone());
        }
    }
    let c = Arc::new(parse(&fs::read(&file).map_err(err)?)?);
    *cached = Some((file, modified, c.clone()));
    Ok(c)
}
pub(crate) fn matches(catalog: &Catalog, rule: &str, title: &str) -> Vec<String> {
    let candidates = ids(&format!("{rule} {title}"));
    if candidates.is_empty() {
        return vec![];
    }
    catalog
        .vulnerabilities
        .iter()
        .filter(|v| candidates.contains(&v.id))
        .map(|v| v.id.clone())
        .collect()
}
#[tauri::command]
pub async fn kev_overview(app: tauri::AppHandle) -> Result<Value> {
    tauri::async_runtime::spawn_blocking(move||{
        let root=crate::detections::rules_root(Some(&app));
        let _read=read_guard()?;
        let catalog=load(&root)?;
        let mut refs=BTreeSet::new();
        for file in WalkDir::new(&root).follow_links(false).into_iter()
            .filter_entry(|e|e.depth()==0||!matches!(e.file_name().to_str(),Some("cache"|".git"|"kev"|"hayabusa-engine"|"chainsaw-engine"|"yara-x")))
            .flatten().filter(|f|f.file_type().is_file()){
            let ext=file.path().extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            if !matches!(ext.as_str(),"yar"|"yara"|"yaml"|"yml")&&file.file_name()!="correlations.json"{continue}
            if file.metadata().is_ok_and(|m|m.len()<=64*1024*1024) {
                if let Ok(s)=fs::read_to_string(file.path()){refs.extend(ids(&s));}
            }
        }
        let rows=catalog.vulnerabilities.iter().map(|v|json!({"id":v.id,"name":v.vulnerability_name,"date":v.date_added,"referenced":refs.contains(&v.id)})).collect::<Vec<_>>();
        Ok(json!({"version":catalog.catalog_version,"rows":rows}))
    }).await.map_err(err)?
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_known_ids() {
        let c=parse(br#"{"catalogVersion":"2026.01.01","count":1,"vulnerabilities":[{"cveID":"CVE-2025-1234","vendorProject":"Lab","product":"Example","dateAdded":"2026-01-01","vulnerabilityName":"Test"}]}"#).unwrap();
        assert_eq!(
            matches(&c, "EXPL_CVE_2025_1234_WIN", "CVE-2025-1234"),
            ["CVE-2025-1234"]
        );
        assert!(matches(&c, "CVE-2025-12345", "General").is_empty());
        assert!(parse(b"{}").is_err());
    }
}
