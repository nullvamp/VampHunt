use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{BufWriter, Write},
    path::Path,
    sync::LazyLock,
};

#[cfg(target_os = "windows")]
use std::{os::windows::process::CommandExt, process::Command};

const REPORT_LOGO_BASE64: &str = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxNjAiIGhlaWdodD0iMTYwIiB2aWV3Qm94PSIwIDAgNDAgNDAiPgogIDxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzhCODRGNyIgc3Ryb2tlLXdpZHRoPSI1LjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICA8cGF0aCBkPSJNMjQgNiBMMTAuNSAxOS41IEwxMi40IDIxLjQiLz4KICAgIDxwYXRoIGQ9Ik0xNy4yIDMxLjIgTDI4LjIgMjAuMiIvPgogIDwvZz4KICA8cmVjdCB4PSIxOC4yIiB5PSIxNy45IiB3aWR0aD0iMy44IiBoZWlnaHQ9IjMuOCIgcng9IjAuNSIgZmlsbD0iIzhCODRGNyIvPgo8L3N2Zz4K";

const REPORT_CSS: &str = include_str!("report.css");

#[derive(Deserialize)]
struct CaseRecord {
    id: String,
    name: String,
    examiner: String,
    #[serde(default)]
    created_utc: Option<String>,
}

#[derive(Serialize)]
pub struct GeneratedReport {
    name: String,
    path: String,
    kind: String,
    bytes: u64,
    modified_utc: String,
}
fn esc(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// Preserve the original fraction, including trailing zeros. Only the whole
// seconds need a timezone conversion. Never change the database or CSV.
static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(?: ?(Z|UTC|[+-][0-9]{2}:?[0-9]{2}))?\b").unwrap()
});

fn time_markup(parts: &regex::Captures<'_>) -> Option<String> {
    let local = format!("{} {}", &parts[1], &parts[2]);
    let zone = parts.get(4).map_or("Z", |m| m.as_str());
    let utc = if zone.starts_with(['+', '-']) {
        DateTime::parse_from_str(&format!("{local}{zone}"), "%Y-%m-%d %H:%M:%S%z")
            .ok()?
            .naive_utc()
    } else {
        NaiveDateTime::parse_from_str(&local, "%Y-%m-%d %H:%M:%S").ok()?
    };
    let seconds = utc.format("%Y-%m-%d %H:%M:%S");
    let fraction = parts.get(3).map_or("", |m| m.as_str());
    Some(format!(
        r#"<time title="{seconds}{fraction} UTC">{seconds} UTC</time>"#
    ))
}

fn report_time(value: &str) -> String {
    TIMESTAMP
        .captures(value)
        .filter(|parts| &parts[0] == value)
        .and_then(|parts| time_markup(&parts))
        .unwrap_or_else(|| esc(value))
}

fn timed_text(value: &str) -> String {
    // In surrounding text only convert timestamps with an explicit zone.
    let mut html = String::new();
    let mut start = 0;
    for parts in TIMESTAMP.captures_iter(value) {
        if parts.get(4).is_none() {
            continue;
        }
        if let Some(time) = time_markup(&parts) {
            let matched = parts.get(0).unwrap();
            html.push_str(&esc(&value[start..matched.start()]));
            html.push_str(&time);
            start = matched.end();
        }
    }
    html.push_str(&esc(&value[start..]));
    html
}

fn severity_class(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "unknown",
    }
}

fn count_severity(counts: &mut [usize; 5], value: &str) {
    let index = match severity_class(value) {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };
    counts[index] += 1;
}

fn format_count(value: i64) -> String {
    let digits = value.to_string();
    let mut result = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(c);
    }
    result
}

fn mac_review_html(db:&rusqlite::Connection,id:i64,kind:&str)->Result<String,String>{
    let Some(c)=crate::mac_recovery::review(db,id,kind).map_err(|e|e.to_string())? else{return Ok(String::new())};
    Ok(render_mac_review(&c))
}

fn render_mac_review(c:&crate::mac_recovery::Review)->String{
    let mut html=format!("<p><strong>{}</strong> &middot; {}</p>",esc(&c.confidence),esc(&c.reason));
    for action in &c.activity {
        html.push_str(&format!("<p><strong>{}</strong> &middot; {}<br>{}</p>",
            esc(action.label),esc(action.confidence),timed_text(&action.time)));
    }
    for detail in &c.details {html.push_str(&format!("<p>{}</p>",timed_text(detail)))}
    for link in &c.links {
        html.push_str(&format!("<p><strong>{} &middot; event {}</strong><br>{}</p>",esc(&link.role),link.event_id,timed_text(&link.summary)));
    }
    html
}

fn browser_history_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"web_activity")?{return Ok(String::new())}
    let count=|q|db.query_row(q,[],|r|r.get::<_,i64>(0)).map_err(|e|e.to_string());
    let sources=count("SELECT count(*) FROM web_sources WHERE snapshot IS NOT NULL")?;
    let warnings=count("SELECT count(*) FROM web_warnings")?;
    let records=count("SELECT count(*) FROM events WHERE source_table='browser_context'")?;
    let synced=count("SELECT count(*) FROM web_activity WHERE origin='Synced' AND kind IN ('browser_visit','macos_web_visit')")?;
    if sources+warnings+records+synced==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Browser evidence review</strong> &middot; Supporting records {}</summary><p>Visits marked as synced &middot; {}. Site references may reflect background activity. Gaps in history cannot establish private browsing.</p>",format_count(records),format_count(synced));
    if sources>0{
      let (unique,copies,only):(i64,i64,i64)=db.query_row("WITH items AS (
         SELECT s.group_root,s.profile,s.account,a.identity,count(*) AS copies,max(s.snapshot IS NULL) AS current,max(s.snapshot IS NOT NULL) AS saved
         FROM web_sources s JOIN web_activity a ON a.source_id=s.id WHERE s.account IS NOT NULL AND a.identity IS NOT NULL
         GROUP BY s.group_root,s.profile,s.account,a.identity)
         SELECT count(*),coalesce(sum(copies-1),0),coalesce(sum(current=0),0) FROM items WHERE saved=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|e|e.to_string())?;
      html.push_str(&format!("<p><strong>Snapshot sources</strong> {sources} &middot; <strong>Distinct dated visits and downloads in snapshots</strong> {unique} &middot; <strong>Matching copies</strong> {copies} &middot; <strong>Found only in snapshots</strong> {only}</p><p>A missing current match alone cannot establish deletion.</p>"));
    }
    if warnings>0{
      html.push_str(&format!("<p>Browser recovery warnings &middot; {warnings}</p>"));
      let mut q=db.prepare("SELECT path,detail FROM web_warnings ORDER BY source_id LIMIT 20").map_err(|e|e.to_string())?;
      let mut rows=q.query([]).map_err(|e|e.to_string())?;
      while let Some(r)=rows.next().map_err(|e|e.to_string())?{
        html.push_str(&format!("<p>{}<br><code>{}</code></p>",esc(&r.get::<_,String>(1).map_err(|e|e.to_string())?),esc(&r.get::<_,String>(0).map_err(|e|e.to_string())?)));
      }
    }
    if records>50{html.push_str("<p>Showing up to 50 supporting records. Event explorer has every original entry.</p>")}
    let mut locations=if has_table(db,"web_locations")?{
        Some(db.prepare("SELECT coalesce((SELECT locator FROM web_locations WHERE event_id=?1),'')").map_err(|e|e.to_string())?)
    }else{None};
    let mut q=db.prepare("SELECT a.event_id,a.kind,a.domain,a.stamp,a.device,s.profile FROM web_activity a JOIN events e ON e.id=a.event_id
      JOIN web_sources s ON s.id=a.source_id WHERE e.source_table='browser_context' ORDER BY a.confidence='Recovered' DESC,a.event_id LIMIT 50").map_err(|e|e.to_string())?;
    let mut rows=q.query([]).map_err(|e|e.to_string())?;
    while let Some(r)=rows.next().map_err(|e|e.to_string())?{
       let id=r.get::<_,i64>(0).map_err(|e|e.to_string())?;
       let text=|i|r.get::<_,Option<String>>(i).map(|v|v.unwrap_or_default()).map_err(|e|e.to_string());
       if let Some(c)=crate::normalize::browser::review(db,id).map_err(|e|e.to_string())?{
         let caption=match text(1)?.as_str(){
             "browser_recovered_visit"=>"Earlier visit",
             "browser_recovered_download"=>"Earlier download",
             "browser_fragment"=>"Domain in unused space",
             "browser_tombstone"=>"Safari removal marker",
             "browser_cookie"=>"Cookie metadata",
             "browser_cache"=>"Cache entry",
             "browser_session"=>"Saved tab",
             "browser_storage"=>"Site storage",
             "biome_app_focus"=>"Biome app focus",
             "biome_web_usage"=>"Biome site activity",
             "biome_device"=>"Biome device",
             _=>"Site reference",
         };
         html.push_str(&format!("<details><summary>Event {id} &middot; {} &middot; {caption} {}</summary><p>{} {}</p><p>{}</p>",esc(&c.confidence),esc(&text(2)?),timed_text(&text(3)?),esc(&text(4)?),esc(&c.reason)));
         for s in c.details{html.push_str(&format!("<p>{}</p>",esc(&s)))}
         let mut location=esc(&text(5)?);
         if let Some(query)=locations.as_mut(){
            let locator:String=query.query_row([id],|r|r.get(0)).map_err(|e|e.to_string())?;
            if !locator.is_empty(){location.push_str(" &middot; ");location.push_str(&esc(&locator))}
         }
         html.push_str(&format!("<code>{location}</code></details>"));
       }
    }
    html.push_str("</details>");Ok(html)
}

fn app_evidence_html(db:&Connection)->Result<String,String>{
    if !has_table(db,"mac_apps")? { return Ok(String::new()) }
    let (total,members,warnings):(i64,i64,i64)=db.query_row(
        "SELECT count(*),coalesce(sum(kind='macos_app_member'),0),(SELECT count(*) FROM mac_app_issues) FROM mac_apps",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|e|e.to_string())?;
    if total+warnings==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Mac installations and permissions</strong> &middot; Records {} &middot; Package files {}</summary><p>Permission times show the last record change. A package listing or policy scan alone cannot establish execution. See Event explorer for all rows and file lists.</p>",format_count(total-members),format_count(members));
    if warnings>0{
        html.push_str(&format!("<p>Parser warnings &middot; {warnings}</p>"));
        let mut q=db.prepare("SELECT path,issue FROM mac_app_issues ORDER BY path LIMIT 20").map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            html.push_str(&format!("<p>{}<br><code>{}</code></p>",esc(&r.get::<_,String>(1).map_err(|e|e.to_string())?),esc(&r.get::<_,String>(0).map_err(|e|e.to_string())?)));
        }
    }
    for (label,kinds) in [
        ("Installation history and installer results","'macos_app_install','macos_app_installer','macos_app_receipt'"),
        ("Application bundles and privacy decisions","'macos_app_permission','macos_app_bundle'"),
        ("Gatekeeper","'macos_app_assessment','macos_app_scan','macos_app_reject','macos_app_provenance'"),
        ("XProtect","'macos_app_xprotect_behavior','macos_app_xprotect_signature','macos_app_remediator'"),
    ]{
        let mut q=db.prepare(&format!("SELECT a.event_id,a.kind,e.summary,a.stamp,a.account,a.target,a.locator,a.filename,a.team,a.cdhash,a.path,a.state
            FROM mac_apps a JOIN events e ON a.event_id=e.id WHERE a.kind IN ({kinds})
            ORDER BY a.kind IN ('macos_app_reject','macos_app_xprotect_signature') DESC,a.stamp DESC,a.event_id LIMIT 26")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut seen=0;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            if seen==0{html.push_str(&format!("<h4>{label}</h4>"))}
            if seen==25{html.push_str("<p>Showing 25 records. Open Event explorer for the remaining entries.</p>");break}
            seen+=1;
            let id:i64=r.get(0).map_err(|e|e.to_string())?;
            let field=|i|r.get::<_,Option<String>>(i).map(|v|v.unwrap_or_default()).map_err(|e|e.to_string());
            let stamp=field(3)?;
            let date=if stamp.is_empty(){"Time unknown".into()}else{timed_text(&stamp)};
            let mut title=field(2)?;
            for i in [10,11]{
                let v=field(i)?;
                if !v.is_empty()&&!title.contains(&v){title.push_str(" - ");title.push_str(&v)}
            }
            html.push_str(&format!("<details><summary>{date} &middot; {}</summary><p>Event {id}",esc(&title)));
            for (i,caption) in [(4,"Account"),(5,"Target"),(8,"Team ID"),(9,"Code directory hash")]{
                let v=field(i)?;
                if !v.is_empty(){html.push_str(&format!(" &middot; {caption} {}",esc(&v)))}
            }
            html.push_str(&format!("</p>{}<code>{} &middot; {}</code></details>",mac_review_html(db,id,&field(1)?)?,esc(&field(7)?),esc(&field(6)?)));
        }
    }
    html.push_str("</details>");
    Ok(html)
}

fn mac_files_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"mac_files")?{return Ok(String::new())}
    let total:i64=db.query_row("SELECT count(*) FROM mac_files",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if total==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Mac file activity and Trash</strong> &middot; {} records</summary><p>Open a record to inspect its source and related paths. Search text and download origins stay in Event explorer.</p>",format_count(total));
    for (heading,kinds) in [
        ("Incomplete sources","'macos_files_warning'"),
        ("Files in Trash and retained Put Back records","'macos_files_trash','macos_files_putback'"),
        ("Recent documents, applications and servers","'macos_files_recent','macos_files_application','macos_files_server'"),
        ("Finder folders, favorites and file dialogs","'macos_files_folder','macos_files_favorite','macos_files_place'"),
        ("Finder searches and Spotlight shortcuts","'macos_files_search','macos_files_shortcut'"),
        ("Spotlight index and app metadata","'macos_files_index','macos_files_core'"),
    ]{
        let mut q=db.prepare(&format!("SELECT a.event_id,a.kind,e.summary,a.stamp,a.filename,a.locator,
          a.account,a.basis,a.file_id,CAST(a.size AS TEXT)
          FROM mac_files a JOIN events e ON a.event_id=e.id WHERE a.kind IN ({kinds}) ORDER BY a.stamp DESC,a.event_id LIMIT 26")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut seen=0;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            if seen==0{html.push_str(&format!("<h4>{heading}</h4>"))}
            if seen==25{html.push_str("<p>Showing 25 records. Open Event explorer for the remaining entries.</p>");break}
            seen+=1;
            let id:i64=r.get(0).map_err(|e|e.to_string())?;
            let field=|i|r.get::<_,Option<String>>(i).map(|v|v.unwrap_or_default()).map_err(|e|e.to_string());
            let stamp=field(3)?;
            let review=crate::mac_files::review(db,id).map_err(|e|e.to_string())?;
            let date=if !stamp.is_empty(){timed_text(&stamp)}
                else if let Some(action)=review.as_ref().and_then(|c|c.activity.iter().find(|a|a.confidence!="Unknown")){
                    format!("{} &middot; {} &middot; {}",esc(action.label),esc(action.confidence),timed_text(&action.time))
                } else {"Time unknown".into()};
            html.push_str(&format!("<details><summary>{date} &middot; {}</summary><p>Event {id}",esc(&field(2)?)));
            for (i,title) in [(6,"Account"),(7,"Time source"),(8,"File ID"),(9,"Bytes")]{
                let value=field(i)?;
                if !value.is_empty(){html.push_str(&format!(" &middot; {title} {}",esc(&value)))}
            }
            html.push_str(&format!("</p>{}<code>{} &middot; {}</code></details>",review.as_ref().map(render_mac_review).unwrap_or_default(),esc(&field(4)?),esc(&field(5)?)));
        }
    }
    html.push_str("</details>");
    Ok(html)
}

fn mac_network_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"mac_network")?{return Ok(String::new())}
    let total:i64=db.query_row("SELECT count(*) FROM mac_network",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if total==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Mac networks and external devices</strong> &middot; {} records</summary>",format_count(total));
    for (heading,kinds) in [
        ("Wi-Fi joins and DHCP leases","'macos_net_join','macos_net_lease'"),
        ("Saved networks, access points and interfaces","'macos_net_saved','macos_net_ap','macos_net_discovery','macos_net_interface'"),
        ("Network usage","'macos_net_usage','macos_net_attachment','macos_net_process'"),
        ("USB and storage inventory","'macos_net_volume','macos_net_usb'"),
        ("Device and volume activity","'macos_net_mass_storage','macos_net_mount','macos_net_unmount','macos_net_fs_mount','macos_net_fs_unmount'"),
    ]{
        let mut q=db.prepare(&format!("SELECT a.event_id,a.kind,e.summary,a.stamp,a.filename,a.locator,
          a.interface,a.router,a.volume_uuid,a.vendor,a.product,a.since_utc,CAST(a.bytes_in AS TEXT),a.hardware
          FROM mac_network a JOIN events e ON a.event_id=e.id WHERE a.kind IN ({kinds}) ORDER BY a.stamp DESC,a.event_id LIMIT 26")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut seen=0;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            if seen==0{html.push_str(&format!("<h4>{heading}</h4>"))}
            if seen==25{html.push_str("<p>Showing 25 records. Open Event explorer for the remaining entries.</p>");break}
            seen+=1;
            let id:i64=r.get(0).map_err(|e|e.to_string())?;
            let field=|i|r.get::<_,Option<String>>(i).map(|v|v.unwrap_or_default()).map_err(|e|e.to_string());
            let stamp=field(3)?;
            let date=if stamp.is_empty(){"Time unknown".into()}else{timed_text(&stamp)};
            html.push_str(&format!("<details><summary>{date} &middot; {}</summary><p>Event {id}",esc(&field(2)?)));
            for (i,title) in [(6,"Interface"),(7,"Router"),(8,"Volume UUID"),(9,"Vendor"),(10,"Product"),(11,"Counter start"),(12,"Bytes received"),(13,"Hardware address")]{
                let value=field(i)?;
                if !value.is_empty(){html.push_str(&format!(" &middot; {title} {}",if i==11{timed_text(&value)}else{esc(&value)}))}
            }
            html.push_str(&format!("</p>{}<code>{} &middot; {}</code></details>",mac_review_html(db,id,&field(1)?)?,esc(&field(4)?),esc(&field(5)?)));
        }
    }
    html.push_str("</details>");
    Ok(html)
}

fn mac_access_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"mac_access")? {return Ok(String::new())}
    let total:i64=db.query_row("SELECT count(*) FROM mac_access",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if total==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Mac Terminal and remote access</strong> &middot; {} records</summary><p>Saved commands can appear in more than one history file. Open the source in Event explorer for command arguments. Access settings alone cannot establish a login.</p>",format_count(total));
    for (label,kinds) in [
        ("SSH and Screen Sharing authentication","'macos_access_ssh_ok','macos_access_screen_ok','macos_access_ssh_failed','macos_access_screen_failed'"),
        ("Sudo requests and policy","'macos_access_sudo','macos_access_denied','macos_access_grant'"),
        ("SSH keys, hosts and server settings","'macos_access_key','macos_access_host','macos_access_sshd'"),
        ("Shell startup and Terminal sessions","'macos_access_startup','macos_access_session'"),
        ("Saved commands","'macos_access_history'"),
    ]{
        let mut q=db.prepare(&format!("SELECT a.event_id,a.kind,e.summary,a.stamp,a.filename,a.locator,a.port,a.session FROM mac_access a JOIN events e ON a.event_id=e.id
        WHERE a.kind IN ({kinds}) ORDER BY a.kind IN ('macos_access_ssh_ok','macos_access_screen_ok') DESC,a.stamp DESC,a.event_id LIMIT 26")).map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut seen=0;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            if seen==0{html.push_str(&format!("<h4>{label}</h4>"))}
            if seen==25{html.push_str("<p>Showing 25 records. Open Event explorer for the remaining entries.</p>");break}
            seen+=1;
            let id:i64=r.get(0).map_err(|e|e.to_string())?;
            let field=|i|r.get::<_,Option<String>>(i).map(|v|v.unwrap_or_default()).map_err(|e|e.to_string());
            let stamp=field(3)?;
            let date=if stamp.is_empty(){"Time unknown".into()}else{timed_text(&stamp)};
            html.push_str(&format!("<details><summary>{date} &middot; {}</summary><p>Event {id}",esc(&field(2)?)));
            if let Some(port)=r.get::<_,Option<i64>>(6).map_err(|e|e.to_string())?{
                html.push_str(&format!(" &middot; Port {port}"))
            }
            if !field(7)?.is_empty(){html.push_str(&format!(" &middot; Session {}",esc(&field(7)?)))}
            html.push_str(&format!("</p>{}<code>{} &middot; {}</code></details>",mac_review_html(db,id,&field(1)?)?,esc(&field(4)?),esc(&field(5)?)));
        }
    }
    html.push_str("</details>");
    Ok(html)
}

fn mac_web_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"mac_web_index")? {return Ok(String::new())}
    let count=|sql| db.query_row(sql,[],|r|r.get::<_,i64>(0)).map_err(|e|e.to_string());
    let visits=if has_table(db,"web_sources")?{
        count("SELECT count(*) FROM macos_index m JOIN events e ON e.id=m.event_id LEFT JOIN web_sources s ON s.source=e.source_database WHERE m.kind='macos_web_visit' AND s.snapshot IS NULL")?
    }else{count("SELECT count(*) FROM macos_index WHERE kind='macos_web_visit'")?};
    let records=count("SELECT count(*) FROM mac_web_index")?;
    if visits+records==0{return Ok(String::new())}
    let mut html=format!("<details class=\"linux-context\"><summary><strong>Mac browser and app activity</strong> &middot; {visits} visits</summary><p>{records} download, quarantine and app records. A download or quarantine entry alone cannot establish execution. Open Event explorer for complete URLs and visit history.</p>");
    if records>50{html.push_str("<p>Showing up to 50 entries, with downloads first.</p>")}
    let mut q=db.prepare("SELECT event_id,kind,account,coalesce(target,agent,bundle,browser),coalesce(started,ended),source_path,locator,browser,profile,device,ended
        FROM mac_web_index ORDER BY kind='macos_web_download' DESC,kind='macos_web_quarantine' DESC,event_id LIMIT 50").map_err(|e|e.to_string())?;
    let mut rows=q.query([]).map_err(|e|e.to_string())?;
    while let Some(r)=rows.next().map_err(|e|e.to_string())?{
        let id=r.get::<_,i64>(0).map_err(|e|e.to_string())?;
        let kind=r.get::<_,String>(1).map_err(|e|e.to_string())?;
        let field=|i|r.get::<_,Option<String>>(i).map(|v|esc(v.as_deref().unwrap_or(""))).map_err(|e|e.to_string());
        let caption=esc(&kind.trim_start_matches("macos_web_").replace('_'," "));
        html.push_str(&format!("<details><summary>Event {id} &middot; {caption} &middot; {}</summary>",field(3)?));
        let context=[field(2)?,field(7)?,field(8)?,field(9)?].into_iter().filter(|v|!v.is_empty()).collect::<Vec<_>>().join(" &middot; ");
        let start=field(4)?;
        let finish=field(10)?;
        let times=if finish.is_empty()||start==finish{start}else{format!("{start} to {finish}")};
        html.push_str(&format!("<p>{context}</p><p>{}</p>{}<code>{} &middot; {}</code></details>",timed_text(&times),mac_review_html(db,id,&kind)?,field(5)?,field(6)?));
    }
    html.push_str("</details>");
    Ok(html)
}

fn mac_startup_html(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"macos_index")? {return Ok(String::new())}
    let indexed=has_table(db,"mac_startup_index")?;
    let source=if indexed {"SELECT event_id,source_path,locator FROM mac_startup_index UNION ALL "}else{""};
    let sql=format!("WITH records AS ({source} SELECT m.event_id AS event_id,NULL AS source_path,NULL AS locator FROM macos_index m JOIN events h ON h.id=m.event_id WHERE m.kind IN ('macos_login_hook','macos_logout_hook') AND h.parser='macos-system')
        SELECT e.id,e.event_type,e.summary,e.user,e.host,r.source_path,r.locator,e.source_database,e.source_row_id,count(*) OVER ()
        FROM records r JOIN events e ON e.id=r.event_id ORDER BY e.id LIMIT 50");
    let mut s=db.prepare(&sql).map_err(|e|e.to_string())?;
    let mut rows=s.query([]).map_err(|e|e.to_string())?;
    let mut html=String::new();
    while let Some(row)=rows.next().map_err(|e|e.to_string())? {
        let field=|i|row.get::<_,Option<String>>(i).map(|v|esc(v.as_deref().unwrap_or(""))).map_err(|e|e.to_string());
        let id=row.get::<_,i64>(0).map_err(|e|e.to_string())?;
        let kind=row.get::<_,String>(1).map_err(|e|e.to_string())?;
        if html.is_empty(){
            let count=row.get::<_,i64>(9).map_err(|e|e.to_string())?;
            html=format!("<details class=\"linux-context\"><summary><strong>Mac startup and login items</strong> &middot; {count}</summary><p>A confirmed launch requires a launchd record and a matching child process on the same Mac and boot. A saved setting or file change alone cannot establish execution.</p>");
            if count>50 {html.push_str("<p>Showing the first 50 records. Open Event explorer for the full list.</p>")}
        }
        html.push_str(&format!("<details><summary>Event {id} &middot; {}</summary>",field(2)?));
        let identity=[field(4)?,field(3)?].into_iter().filter(|x|!x.is_empty()).collect::<Vec<_>>().join(" &middot; ");
        if !identity.is_empty(){html.push_str(&format!("<p>{identity}</p>"))}
        html.push_str(&mac_review_html(db,id,&kind)?);
        html.push_str(&format!("<code>{} {}</code><br><code>{} &middot; row {}</code></details>",field(5)?,field(6)?,field(7)?,field(8)?));
    }
    if !html.is_empty(){html.push_str("</details>")}
    if indexed {
        let count=db.query_row("SELECT count(*) FROM mac_startup_issues",[],|r|r.get::<_,i64>(0)).map_err(|e|e.to_string())?;
        if count>0{html.push_str(&format!("<p>Unreadable startup files &middot; {count}. See Parser jobs for details.</p>"))}
    }
    Ok(html)
}

fn mac_checks(db:&rusqlite::Connection)->Result<String,String>{
    if !has_table(db,"mac_log_review")? {return Ok(String::new())}
    let counts=db.query_row("SELECT
        (SELECT count(*) FROM mac_log_review WHERE estimate IS NOT NULL),
        (SELECT count(*) FROM mac_log_review WHERE donor IS NOT NULL),
        (SELECT count(*) FROM mac_log_review WHERE basis='Matching boot clock from collection'),
        (SELECT count(*) FROM mac_log_check WHERE confidence='Corroborated'),
        (SELECT count(*) FROM mac_file_context WHERE confidence='Corroborated'),
        (SELECT count(*) FROM mac_observations WHERE kind LIKE 'macos_file_%')",[],|r|
        Ok([r.get::<_,i64>(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?])).map_err(|e|e.to_string())?;
    let mut html=String::from("<details class=\"linux-context\"><summary><strong>Mac evidence checks</strong></summary><p>");
    for (label,n) in ["Header estimates","Messages recovered from other traces","Entries with matching collection clocks",
        "Times checked against exports","Corroborated file changes","Audit paths checked"].into_iter().zip(counts){
        html.push_str(&format!("{label} &middot; {}<br>",format_count(n)));
    }
    html.push_str("</p><p>Estimated times stay outside the verified timeline. A linked audit time or account belongs to the audit operation. The filesystem journal records the change in sequence.</p>");
    if has_table(db,"macos_index")? {
        let mut q=db.prepare("SELECT m.event_id,m.kind,e.summary FROM macos_index m JOIN events e ON e.id=m.event_id
            WHERE m.kind IN ('macos_file_rename','macos_file_unlink','macos_file_rmdir')
            AND EXISTS(SELECT 1 FROM mac_observations o WHERE o.event_id=m.event_id AND o.outcome=0
                AND (o.path GLOB 'Users/*/.Trash/*' OR o.path GLOB 'private/var/root/.Trash/*'
                OR o.path GLOB '.Trashes/*/*' OR o.path GLOB 'Volumes/*/.Trashes/*/*')) LIMIT 26")
            .map_err(|e|e.to_string())?;
        let mut rows=q.query([]).map_err(|e|e.to_string())?;
        let mut shown=0;
        while let Some(r)=rows.next().map_err(|e|e.to_string())? {
            let id:i64=r.get(0).map_err(|e|e.to_string())?;
            let kind:String=r.get(1).map_err(|e|e.to_string())?;
            let Some(review)=crate::mac_recovery::review(db,id,&kind).map_err(|e|e.to_string())? else{continue};
            let Some(action)=review.activity.first() else{continue};
            if shown==0 {html.push_str("<h4>Trash operations in the audit trail</h4>");}
            if shown==25 {html.push_str("<p>Showing 25 operations. Open Event explorer for the remaining records.</p>");break;}
            shown+=1;
            let summary:String=r.get(2).map_err(|e|e.to_string())?;
            html.push_str(&format!("<details><summary>{} &middot; {} &middot; event {id}</summary><code>{}</code>{}</details>",
                timed_text(&action.time),esc(action.label),esc(&summary),render_mac_review(&review)));
        }
    }
    let mut s=db.prepare("SELECT e.id,e.event_type,e.path,substr(e.summary,1,180),e.source_row_id,e.source_database FROM (
        SELECT event_id FROM mac_file_context UNION SELECT event_id FROM mac_log_review WHERE donor IS NOT NULL OR estimate IS NOT NULL OR basis LIKE 'Conflicting%'
        UNION SELECT event_id FROM mac_log_check
        ) c JOIN events e ON e.id=c.event_id ORDER BY CASE WHEN e.event_type='macos_fsevent' THEN 0 ELSE 1 END,e.id LIMIT 21").map_err(|e|e.to_string())?;
    let mut items=s.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(|e|e.to_string())?;
    for (i,row) in items.by_ref().enumerate(){
        if i>=20 {html.push_str("<p>Showing the first 20 checks. Open Event explorer to review all records.</p>");break}
        let (id,kind,path,summary,rowid,database)=row.map_err(|e|e.to_string())?;
        html.push_str(&format!("<details><summary>Event {} &middot; {}</summary>{}<code>{} &middot; row {}</code></details>",
            id,esc(path.as_deref().unwrap_or(&summary)),mac_review_html(db,id,&kind)?,esc(&database),esc(&rowid)));
    }
    html.push_str("</details>");
    Ok(html)
}

fn match_fields(parsed: Option<&crate::match_details::Details>, target: &str) -> String {
    let mut html = String::new();
    // A registry target can repeat the entire record. Keep the exact combined
    // string accessible without preceding the individual fields with it.
    let registry = parsed.is_some_and(|v| v.sections.iter().any(|s| s.title == "Registry entry"));
    if !registry {
        html.push_str(&format!(
            r#"<div class="target"><span>Target</span><code>{}</code></div>"#,
            timed_text(target)
        ));
    }
    if let Some(view) = parsed {
        if !view.reason.is_empty() {
            html.push_str(&format!(
                r#"<p class="reason"><strong>Why it matched</strong> {}</p>"#,
                timed_text(&view.reason)
            ));
        }
        for section in &view.sections {
            html.push_str(&format!(
                "<h4>{}</h4><dl class=\"fields\">",
                esc(&section.title)
            ));
            for (label, value) in &section.fields {
                let content = match value.rsplit_once('\\') {
                    Some((dir, file))
                        if label == "Value data" && file.to_lowercase().ends_with(".exe") =>
                    {
                        format!("{}\\<mark>{}</mark>", esc(dir), esc(file))
                    }
                    _ => timed_text(value),
                };
                html.push_str(&format!(
                    "<div><dt>{}</dt><dd><code>{}</code></dd></div>",
                    esc(label),
                    content
                ));
            }
            html.push_str("</dl>");
        }
        if !view.records.is_empty() {
            html.push_str(if view.records.len() == 1 {
                "<h4>Source record</h4>"
            } else {
                "<h4>Source records</h4>"
            });
            for record in &view.records {
                html.push_str(r#"<dl class="record">"#);
                for (label, value) in [
                    ("Database", &record.database),
                    ("Table", &record.table),
                    ("Row ID", &record.row),
                ] {
                    if !value.is_empty() {
                        html.push_str(&format!(
                            "<div><dt>{label}</dt><dd><code>{}</code></dd></div>",
                            esc(value)
                        ));
                    }
                }
                html.push_str("</dl>");
            }
        }
        if view.more {
            html.push_str("<p>Additional fields are available in the raw source.</p>");
        }
    }
    if registry {
        html.push_str(&format!(
            r#"<details class="raw"><summary>Full target</summary><pre>{}</pre></details>"#,
            timed_text(target)
        ));
    }
    html
}

fn raw_source(raw: &str, parsed: bool) -> String {
    let mut html = String::new();
    if !raw.is_empty() {
        let label = if parsed { "Raw JSON" } else { "Saved source" };
        let open = if !parsed { " open" } else { "" };
        html.push_str(&format!(
            r#"<details class="raw output"{open}><summary>{label}</summary><pre>{}</pre></details>"#,
            esc(raw)
        ));
    } else {
        html.push_str(r#"<p class="muted">No source text was saved for this match.</p>"#);
    }
    html
}

fn has_table(db: &Connection, name: &str) -> Result<bool, String> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

// Keep raw values out of the sorting pass and write one match at a time.
// This also keeps excluded records out of both the search index and the HTML.
fn write_matches(out: &mut impl Write, db: &Connection, ids: &[i64]) -> Result<(), String> {
    if ids.is_empty() {
        return Ok(());
    }
    let has_raw: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('detection_leads') WHERE name='raw')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let source = if has_raw { "coalesce(raw,'')" } else { "''" };
    let sql = format!(
        "SELECT engine, rule_id, title, severity, target, source, created_utc, {source}
                       FROM detection_leads WHERE id=?1"
    );
    let mut statement = db.prepare(&sql).map_err(|e| e.to_string())?;
    let mut links = if has_table(db, "detection_lead_events")? {
        Some(
            db.prepare(
                "SELECT e.timestamp_utc, e.summary,e.source_database,e.source_table,cast(e.source_row_id as text)
            FROM detection_lead_events l JOIN events e ON e.id=l.event_id
            WHERE l.lead_id=?1 ORDER BY vh_ticks(e.timestamp_utc),e.id",
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    for (index, id) in ids.iter().enumerate() {
        let [engine, stored_id, title, severity, target, source, created, raw]: [String; 8] =
            statement
                .query_row([id], |r| {
                    Ok([
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ])
                })
                .map_err(|e| e.to_string())?;
        let rule = crate::detections::folders::display_id(&stored_id);
        let parsed = crate::match_details::parse(&engine, &stored_id, &raw);
        let class = severity_class(&severity);
        let number = index + 1;
        let open = if index == 0 { " open" } else { "" };
        write!(
            out,
            include_str!("report_match.html"),
            id = id,
            class = class,
            open = open,
            number = number,
            severity = esc(&severity),
            title = esc(&title),
            engine = esc(&engine),
            rule = esc(rule),
            source = esc(&source),
            created = report_time(&created),
            fields = match_fields(parsed.as_ref(), &target)
        )
        .map_err(|e| e.to_string())?;
        if let Some(links) = &mut links {
            let mut rows = links.query([id]).map_err(|e| e.to_string())?;
            let mut first = true;
            while let Some(row) = rows.next().map_err(|e| e.to_string())? {
                if first {
                    write!(out, "<h4>Linked events</h4><ol class=\"links\">")
                        .map_err(|e| e.to_string())?;
                    first = false;
                }
                let column = |i: usize| {
                    row.get::<_, Option<String>>(i)
                        .map(|v| v.unwrap_or_default())
                        .map_err(|e| e.to_string())
                };
                write!(
                    out,
                    r#"<li><span>{}</span><strong>{}</strong><code>{} · {} · row {}</code></li>"#,
                    report_time(&column(0)?),
                    timed_text(&column(1)?),
                    esc(&crate::paths::readable(&column(2)?)),
                    esc(&column(3)?),
                    esc(&column(4)?)
                )
                .map_err(|e| e.to_string())?;
            }
            if !first {
                write!(out, "</ol>").map_err(|e| e.to_string())?;
            }
        }
        writeln!(
            out,
            "{}</div></details>",
            raw_source(&raw, parsed.is_some())
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn event_context(host: &str, user: &str, process: &str, path: &str) -> String {
    let mut values = String::new();
    for (label, value) in [
        ("Host", host),
        ("User", user),
        ("Process", process),
        ("Path", path),
    ] {
        if !value.trim().is_empty() {
            values.push_str(&format!(
                "<div class=\"context-item\"><b>{}</b><span>{}</span></div>",
                label,
                esc(value.trim())
            ));
        }
    }
    if values.is_empty() {
        "<span class=\"subtext\">No host, user, process, or path recorded</span>".into()
    } else {
        format!("<div class=\"context-list\">{values}</div>")
    }
}

fn csv_field(value: &str) -> String {
    let protected = if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    format!("\"{}\"", protected.replace('"', "\"\""))
}

fn case_root_and_reports(
    case_path: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let root = Path::new(case_path)
        .canonicalize()
        .map_err(|_| "Open a valid case first.".to_string())?;
    if !root.join("case.json").is_file() {
        return Err("This folder is not a VampHunt case.".into());
    }
    let reports = root
        .join("REPORTS")
        .canonicalize()
        .map_err(|_| "The case reports directory is unavailable.".to_string())?;
    if !reports.starts_with(&root) {
        return Err("The case reports directory points outside this case.".into());
    }
    Ok((root, reports))
}

fn case_database_and_reports(case_path: &str) -> Result<(Connection, std::path::PathBuf), String> {
    let (root, reports) = case_root_and_reports(case_path)?;
    let database_dir = root
        .join("DATABASE")
        .canonicalize()
        .map_err(|_| "The case database directory is unavailable.".to_string())?;
    if !database_dir.starts_with(&root) {
        return Err("The case database directory points outside this case.".into());
    }
    let database = crate::paths::case_database(&root)?
        .canonicalize()
        .map_err(|_| "No normalized evidence exists in this case yet.".to_string())?;
    if !database.starts_with(&database_dir) {
        return Err("The case database points outside this case.".into());
    }
    let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())?;
    crate::event_time::register(&db)?;
    Ok((db, reports))
}

fn validated_report_output(
    case_path: &str,
    report_path: &str,
) -> Result<std::path::PathBuf, String> {
    let (_, reports) = case_root_and_reports(case_path)?;
    let requested = Path::new(report_path.trim());
    let metadata = fs::symlink_metadata(requested)
        .map_err(|_| "The generated report no longer exists.".to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("The selected item is not a regular report file.".into());
    }
    let output = requested
        .canonicalize()
        .map_err(|error| format!("Could not verify the report path: {error}"))?;
    if output.parent() != Some(reports.as_path()) {
        return Err("The selected file is outside this case's REPORTS folder.".into());
    }
    let extension = output
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !extension.eq_ignore_ascii_case("html") && !extension.eq_ignore_ascii_case("csv") {
        return Err(
            "Only generated HTML reports and timeline CSV files can be managed here.".into(),
        );
    }
    Ok(output)
}

pub fn list_generated_reports(case_path: String) -> Result<Vec<GeneratedReport>, String> {
    let (_, reports) = case_root_and_reports(&case_path)?;
    let mut outputs = Vec::new();
    for entry in fs::read_dir(&reports)
        .map_err(|error| format!("Could not read the case reports directory: {error}"))?
    {
        let entry = entry.map_err(|error| format!("Could not read a report entry: {error}"))?;
        let metadata = entry
            .file_type()
            .map_err(|error| format!("Could not inspect a report entry: {error}"))?;
        if !metadata.is_file() || metadata.is_symlink() {
            continue;
        }
        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let kind = if extension.eq_ignore_ascii_case("html") {
            "HTML report"
        } else if extension.eq_ignore_ascii_case("csv") {
            "Timeline CSV"
        } else {
            continue;
        };
        let metadata = entry
            .metadata()
            .map_err(|error| format!("Could not read report metadata: {error}"))?;
        let modified_utc = metadata
            .modified()
            .map(DateTime::<Utc>::from)
            .map(|value| value.to_rfc3339())
            .unwrap_or_else(|_| "Unknown".into());
        outputs.push(GeneratedReport {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: crate::paths::display(&path),
            kind: kind.into(),
            bytes: metadata.len(),
            modified_utc,
        });
    }
    outputs.sort_by(|left, right| {
        right
            .modified_utc
            .cmp(&left.modified_utc)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(outputs)
}

#[cfg(target_os = "windows")]
pub(crate) fn open_with_explorer(path: &Path, reveal: bool) -> Result<(), String> {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = Command::new("explorer.exe");
    if reveal {
        command.arg(format!("/select,{}", path.display()));
    } else {
        command.arg(path);
    }
    command
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| format!("Could not open Windows Explorer: {error}"))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn open_with_explorer(_path: &Path, _reveal: bool) -> Result<(), String> {
    Err("Opening generated reports is currently supported on Windows.".into())
}

#[tauri::command]
pub fn open_generated_report(case_path: String, report_path: String) -> Result<(), String> {
    let report = validated_report_output(&case_path, &report_path)?;
    open_with_explorer(&report, false)
}

#[tauri::command]
pub fn reveal_generated_report(case_path: String, report_path: String) -> Result<(), String> {
    let report = validated_report_output(&case_path, &report_path)?;
    open_with_explorer(&report, true)
}

#[tauri::command]
pub fn delete_generated_report(case_path: String, report_path: String) -> Result<String, String> {
    let report = validated_report_output(&case_path, &report_path)?;
    fs::remove_file(&report).map_err(|error| format!("Could not delete the report: {error}"))?;
    Ok(crate::paths::display(&report))
}

pub fn export_timeline_csv(case_path: String) -> Result<String, String> {
    write_events_csv(case_path, None)
}

pub fn export_filtered_csv(
    case_path: String,
    filter: crate::investigation::EventFilter,
) -> Result<String, String> {
    write_events_csv(case_path, Some(filter))
}
fn write_events_csv(
    case_path: String,
    filter: Option<crate::investigation::EventFilter>,
) -> Result<String, String> {
    let (mut connection, reports) = case_database_and_reports(&case_path)?;
    let db = connection.transaction().map_err(|e| e.to_string())?;
    let label = if filter.is_some() {
        "filtered"
    } else {
        "timeline"
    };
    let (predicate, order, values) = match filter {
        Some(f) => crate::investigation::event_query(&db, &case_path, f, None)?,
        None => (
            String::new(),
            "vh_ticks(timestamp_utc) IS NULL,vh_ticks(timestamp_utc),id".to_owned(),
            vec![],
        ),
    };
    let output = reports.join(format!(
        "{label}-{}.csv",
        Utc::now().format("%Y%m%d-%H%M%S-%6f")
    ));
    let file = tempfile::NamedTempFile::new_in(&reports)
        .map_err(|e| format!("Could not create the timeline export: {e}"))?;
    let mut writer = BufWriter::new(file.as_file());
    writer
        .write_all(b"\xef\xbb\xbftimestamp_utc,artifact_type,event_type,host,user,path,process,summary,parser,source_database,source_table,source_row_id\r\n")
        .map_err(|error| error.to_string())?;
    let mut statement = db
        .prepare(&format!("SELECT coalesce(timestamp_utc,''),artifact_type,event_type,coalesce(host,''),coalesce(user,''),coalesce(path,''),coalesce(process,''),summary,parser,source_database,source_table,source_row_id FROM events{predicate} ORDER BY {order}"))
        .map_err(|error| error.to_string())?;
    let mut rows = statement
        .query(rusqlite::params_from_iter(values.iter()))
        .map_err(|error| error.to_string())?;
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let fields = (0..12)
            .map(|index| {
                row.get::<_, String>(index).map(|value| {
                    let value = if index == 9 {
                        crate::paths::readable(&value)
                    } else {
                        value
                    };
                    csv_field(&value)
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        writer
            .write_all(format!("{}\r\n", fields.join(",")).as_bytes())
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    drop(writer);
    file.persist_noclobber(&output).map_err(|e| e.to_string())?;
    Ok(crate::paths::display(&output))
}

pub fn generate_html_report(
    case_path: String,
    excluded_finding_ids: Vec<i64>,
    excluded_lead_ids: Vec<i64>,
    selected_lead_levels: Option<Vec<String>>,
) -> Result<String, String> {
    let (db, reports) = case_database_and_reports(&case_path)?;
    let case: CaseRecord = serde_json::from_slice(
        &fs::read(Path::new(&case_path).join("case.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    write_report(
        db,
        &reports,
        case,
        excluded_finding_ids,
        excluded_lead_ids,
        selected_lead_levels,
    )
}

pub(crate) fn disk_imports(case: &Path) -> String {
    let mut html = String::new();
    for image in crate::disk_image::summaries(case) {
        html.push_str(&format!(
            "<details class=\"linux-context\" open><summary><strong>Disk image</strong> / {} / {} / {} files</summary>\
             <p><code>{}</code><br>Imported {} &middot; {} bytes across source files<br>\
             Selected file SHA-256 <code>{}</code></p>",
            esc(&image.format), esc(&image.layout), format_count(image.files as i64),
            esc(&image.source), report_time(&image.imported_utc), format_count(image.source_bytes as i64), esc(&image.sha256)
        ));
        if image.artifacts_only {html.push_str(&format!("<p>Compact import &middot; {} files left on the original image.</p>",format_count(image.deferred_files as i64)));}
        if let Some(check) = &image.verification {
            let status = if check.embedded_match == Some(true) { "Acquisition hashes matched" } else { "No acquisition hash stored" };
            html.push_str(&format!("<p>{status}<br>Media SHA-256 <code>{}</code></p>", esc(&check.media_sha256)));
            if check.acquisition_errors > 0 {
                html.push_str(&format!("<p><strong>{} sectors unreadable at acquisition</strong></p>", check.acquisition_errors));
            }
        }
        if image.parts.len() > 1 {
            html.push_str(&format!("<details><summary>{} source files and hashes</summary><ul>", image.parts.len()));
            for part in &image.parts {
                html.push_str(&format!("<li>{} &middot; <code>{}</code> &middot; {} bytes<br>SHA-256 <code>{}</code></li>",
                    esc(&part.role), esc(&part.name), format_count(part.bytes as i64), esc(&part.sha256)));
            }
            html.push_str("</ul></details>");
        }
        html.push_str("<ul>");
        for v in &image.volumes {
            let mut result = v.issue.as_ref().map(|s| esc(s)).unwrap_or_else(|| format!(
                "{} files extracted, {} entries skipped", format_count(v.files as i64), format_count(v.skipped as i64)
            ));
            if let Some(label)=&v.label {
                result=format!("<bdi>{}</bdi> &middot; {}",esc(label),result);
            }
            let coverage=&v.recovery;
            if coverage.requested.deleted {
                result.push_str(&format!("<br>Deleted files recovered &middot; {} &middot; Metadata only &middot; {}", format_count(coverage.deleted_files as i64),format_count(coverage.metadata_only as i64)));
            }
            if coverage.requested.unallocated {
                result.push_str(&format!("<br>Unallocated space &middot; {} bytes in {} scan files &middot; {} files found by signature",format_count(coverage.free_bytes as i64),format_count(coverage.chunks as i64),format_count(coverage.carved as i64)));
            }
            for warning in &coverage.warnings {result.push_str(&format!("<br><strong>{}</strong>",esc(warning)));}
            html.push_str(&format!(
                "<li><code>{}/{}</code> &middot; {} &middot; byte offset {} &middot; {}</li>",
                esc(&image.directory), esc(&v.folder), esc(&v.filesystem), v.offset, result
            ));
        }
        html.push_str("</ul><p>The case audit folder lists file hashes, source locations and skipped entries. Recovered files may be incomplete. The same bytes can appear in a recovered file and in free space.</p></details>");
    }
    html
}

fn write_report(
    mut db: Connection,
    reports: &Path,
    case: CaseRecord,
    excluded_finding_ids: Vec<i64>,
    excluded_lead_ids: Vec<i64>,
    selected_lead_levels: Option<Vec<String>>,
) -> Result<String, String> {
    crate::event_time::register(&db)?;
    let db = db.transaction().map_err(|e| e.to_string())?;
    let mut recovery_notes=reports.parent().map(disk_imports).unwrap_or_default();
    if has_table(&db,"linux_context")?{
        let mut query=db.prepare("SELECT summary,sum(corrected) FROM linux_context GROUP BY digest,summary ORDER BY summary").map_err(|e|e.to_string())?;
        let rows=query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).map_err(|e|e.to_string())?;
        for row in rows{
            let (s,count)=row.map_err(|e|e.to_string())?;
            let info:crate::linux_context::Summary=serde_json::from_str(&s).map_err(|e|e.to_string())?;
            let order=match info.byte_order.as_deref(){Some("big")=>"Big-endian",Some("little")=>"Little-endian",_=>"Unresolved"};
            let folder=if info.root.is_empty(){"Collection root"}else{&info.root};
            recovery_notes.push_str(&format!("<details class=\"linux-context\"><summary><strong>Linux evidence</strong> / {} / {} / {} additional UTC timestamps</summary><p>Time zone or offset &middot; {} ({})<br>Byte order &middot; {} ({})<br>Matching records &middot; {}</p><ul>",
                esc(folder),esc(info.host.as_deref().unwrap_or("Host unknown")),format_count(count),esc(info.timezone.as_deref().unwrap_or("Unresolved")),esc(&info.time_status),order,esc(&info.order_status),info.matches));
            for item in info.time_checks.iter().chain(info.order_checks.iter()).chain(info.warnings.iter()){
                recovery_notes.push_str(&format!("<li>{}</li>",esc(item)));
            }
            recovery_notes.push_str(&format!("</ul><code>Assessment SHA-256 &middot; {}</code></details>",esc(&info.digest)));
        }
    }
    if has_table(&db,"macos_index")?{
        let mut query=db.prepare("SELECT m.scope,group_concat(DISTINCT m.host),
            group_concat(DISTINCT CASE WHEN m.kind='macos_version' THEN e.summary END),
            count(DISTINCT CASE WHEN m.kind='macos_account' THEN m.account END),
            sum(m.kind='macos_session'),sum(m.code>100),sum(m.kind='macos_failed_login')
            FROM macos_index m JOIN events e ON m.event_id=e.id WHERE e.source_table='macos_records' GROUP BY m.scope ORDER BY m.scope")
            .map_err(|e|e.to_string())?;
        let mut rows=query.query([]).map_err(|e|e.to_string())?;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            let scope=r.get::<_,String>(0).map_err(|e|e.to_string())?;
            let host=r.get::<_,Option<String>>(1).map_err(|e|e.to_string())?.unwrap_or_else(||"Host unknown".into());
            let os=r.get::<_,Option<String>>(2).map_err(|e|e.to_string())?.unwrap_or_else(||"Version unknown".into());
            let count=|i|r.get::<_,Option<i64>>(i).map(|n|format_count(n.unwrap_or(0))).map_err(|e|e.to_string());
            recovery_notes.push_str(&format!("<details class=\"linux-context\"><summary><strong>macOS evidence</strong> / {} / {}</summary><p>Local accounts &middot; {}<br>Recorded user sessions &middot; {}<br>Audit records for logins, logouts and authentication &middot; {}<br>Last failed login timestamps in account policies &middot; {}</p><p>Session records show a snapshot. Account policies retain selected timestamps. Login history depends on the audit files collected.</p><code>{}</code></details>",
                esc(&host),esc(&os),count(3)?,count(4)?,count(5)?,count(6)?,esc(&crate::paths::readable(&scope))));
        }
    }
    recovery_notes.push_str(&mac_checks(&db)?);
    recovery_notes.push_str(&mac_startup_html(&db)?);
    recovery_notes.push_str(&mac_access_html(&db)?);
    recovery_notes.push_str(&mac_network_html(&db)?);
    recovery_notes.push_str(&mac_files_html(&db)?);
    recovery_notes.push_str(&app_evidence_html(&db)?);
    recovery_notes.push_str(&mac_web_html(&db)?);
    recovery_notes.push_str(&browser_history_html(&db)?);
    if has_table(&db,"mac_activity_coverage")?{
        let mut query=db.prepare("SELECT scope,parser,count(*),sum(records),sum(undated),sum(unresolved),sum(warnings)
            FROM mac_activity_coverage GROUP BY scope,parser ORDER BY scope,parser").map_err(|e|e.to_string())?;
        let mut rows=query.query([]).map_err(|e|e.to_string())?;
        while let Some(r)=rows.next().map_err(|e|e.to_string())?{
            let scope=r.get::<_,String>(0).map_err(|e|e.to_string())?;
            let parser=r.get::<_,String>(1).map_err(|e|e.to_string())?;
            let count=|i|r.get::<_,i64>(i).map(format_count).map_err(|e|e.to_string());
            let (label,detail)=if parser=="macos-fsevents"{
                ("Mac filesystem activity","FSEvents records changes in sequence. A record alone provides no event time, responsible process or user.".to_owned())
            }else{
                ("Mac Unified Logs",format!("Without UTC &middot; {}<br>Unresolved messages &middot; {}<br>Entries without a reliable clock remain undated.",count(4)?,count(5)?))
            };
            recovery_notes.push_str(&format!("<details class=\"linux-context\"><summary><strong>{label}</strong> / {} records / {} warnings</summary><p>Source files &middot; {}<br>{detail}</p><code>{}</code>",count(3)?,count(6)?,count(2)?,esc(&scope)));
            let mut notes=db.prepare("SELECT source_path,details FROM mac_activity_coverage
                WHERE scope=?1 AND parser=?2 AND warnings>0 ORDER BY source_path LIMIT 20").map_err(|e|e.to_string())?;
            let mut notes=notes.query([&scope,&parser]).map_err(|e|e.to_string())?;
            while let Some(n)=notes.next().map_err(|e|e.to_string())?{
                let file=n.get::<_,String>(0).map_err(|e|e.to_string())?;
                let detail=n.get::<_,String>(1).map_err(|e|e.to_string())?;
                recovery_notes.push_str(&format!("<p><code>{}</code><br>{}</p>",esc(&file),esc(&detail)));
            }
            recovery_notes.push_str("</details>");
        }
    }
    if has_table(&db,"container_recovery")?{
        let mut query=db.prepare("SELECT file,incomplete,skipped,damaged_tail,undated,assembled,unmatched
            FROM container_recovery ORDER BY file").map_err(|e|e.to_string())?;
        let mut rows=query.query([]).map_err(|e|e.to_string())?;
        let mut notes=String::new();
        while let Some(r)=rows.next().map_err(|e|e.to_string())? {
            let file=r.get::<_,String>(0).map_err(|e|e.to_string())?;
            let mut messages=Vec::new();
            for (i,label) in ["incomplete records","skipped records","damaged export tail","unknown timestamps","reassembled messages","unjoined fragments"].iter().enumerate(){
                let n=r.get::<_,i64>(i+1).map_err(|e|e.to_string())?;
                if n>0{messages.push(format!("{label} ({})",format_count(n)));}
            }
            notes.push_str(&format!("<li><code>{}</code><br>{}</li>",esc(&crate::paths::readable(&file)),messages.join(", ")));
        }
        if !notes.is_empty(){recovery_notes.push_str(&format!("<details class=\"linux-context\"><summary><strong>Container recovery</strong></summary><p>View the source records in Event explorer to check the original lines. Unknown times remain blank.</p><ul>{notes}</ul></details>"));}
    }
    if has_table(&db,"journal_recovery")?{
        let mut query=db.prepare("SELECT source_path,recovered,expected FROM journal_recovery ORDER BY source_path").map_err(|e|e.to_string())?;
        let rows=query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?))).map_err(|e|e.to_string())?;
        for row in rows {
            let (name,count,expected)=row.map_err(|e|e.to_string())?;
            recovery_notes.push_str(&format!("<p><strong>Damaged journal</strong> · Recovered {} entries. The header reports {}. Some events may be missing.<br><code>{}</code></p>",
                format_count(count),esc(&expected),esc(&crate::paths::readable(&name))));
        }
    }
    let events: i64 = db
        .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let entities: i64 = db
        .query_row("SELECT count(*) FROM entities", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let excluded_finding_ids = excluded_finding_ids.into_iter().collect::<HashSet<_>>();
    let excluded_lead_ids = excluded_lead_ids.into_iter().collect::<HashSet<_>>();
    let mut finding_body = String::new();
    let mut finding_count = 0_usize;
    let mut finding_severities = [0_usize; 5];
    let mut excluded_finding_count = 0_usize;
    if has_table(&db, "findings")? {
        let mut findings=db.prepare("SELECT id,title,severity,status,notes FROM findings ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC").map_err(|e|e.to_string())?;
        let rows = findings
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (id, title, severity, status, notes) = row.map_err(|e| e.to_string())?;
            if excluded_finding_ids.contains(&id) {
                excluded_finding_count += 1;
                continue;
            }
            finding_count += 1;
            count_severity(&mut finding_severities, &severity);
            let mut evidence=db.prepare("SELECT e.timestamp_utc,e.summary,coalesce(e.host,''),coalesce(e.user,''),coalesce(e.process,''),coalesce(e.path,''),e.source_database,e.source_table,e.source_row_id,e.id,e.event_type FROM events e JOIN finding_events fe ON fe.event_id=e.id WHERE fe.finding_id=?1 ORDER BY vh_ticks(e.timestamp_utc)").map_err(|e|e.to_string())?;
            let items = evidence
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,r.get::<_,i64>(9)?,r.get::<_,String>(10)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut evidence_body = String::new();
            let mut evidence_count = 0_usize;
            for item in items {
                let (time, summary, host, user, process, path, database, table, row,event,kind) =
                    item.map_err(|e| e.to_string())?;
                evidence_count += 1;
                evidence_body.push_str(&format!(
                    "<tr><td>{}</td><td><strong>{}</strong></td><td>{}</td><td><div class=\"source-ref\"><code>{}</code><span>{} · row {}</span></div></td></tr>",
                    report_time(time.as_deref().unwrap_or("No timestamp")),
                    if kind.starts_with("macos_"){format!("{}{}",timed_text(&summary),mac_review_html(&db,event,&kind)?)}else{timed_text(&summary)},
                    event_context(&host, &user, &process, &path),
                    esc(&crate::paths::readable(&database)),
                    esc(&table),
                    esc(&row)
                ));
            }
            if evidence_body.is_empty() {
                evidence_body.push_str("<tr><td colspan=\"4\" class=\"empty-state\">No supporting records are linked to this finding.</td></tr>");
            }
            let notes = if notes.trim().is_empty() {
                "No analyst notes recorded.".to_string()
            } else {
                esc(notes.trim())
            };
            let severity_style = severity_class(&severity);
            finding_body.push_str(&format!(
                "<article class=\"finding-card severity-{severity_style}\" id=\"finding-{id}\"><div class=\"finding-header\"><div><div class=\"finding-identity\"><span class=\"severity-pill {severity_style}\">{}</span><span class=\"record-id\">Finding {id}</span></div><h3>{}</h3></div><span class=\"status-pill\">{}</span></div><div class=\"finding-notes\"><strong>Analyst notes</strong><p>{notes}</p></div><div class=\"evidence-title\">Supporting records · {evidence_count}</div><div class=\"table-wrap\"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Context</th><th>Source record</th></tr></thead><tbody>{evidence_body}</tbody></table></div></article>",
                esc(&severity),
                esc(&title),
                esc(&status),
            ));
        }
    }
    let mut ids = Vec::new();
    let mut excluded_lead_count = 0_usize;
    let mut lead_severities = [0_usize; 5];
    if has_table(&db, "detection_leads")? {
        let mut leads=db.prepare("SELECT id,severity FROM detection_leads ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC,created_utc DESC,id DESC").map_err(|e|e.to_string())?;
        let rows = leads
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (id, severity) = row.map_err(|e| e.to_string())?;
            if excluded_lead_ids.contains(&id)
                || selected_lead_levels
                    .as_ref()
                    .is_some_and(|levels| !levels.contains(&severity))
            {
                excluded_lead_count += 1;
            } else {
                ids.push(id);
                count_severity(&mut lead_severities, &severity);
            }
        }
    }
    let lead_count = ids.len();
    if finding_count == 0 && lead_count == 0 {
        return Err("Everything is excluded. Include at least one finding or rule match.".into());
    }

    let generated = Utc::now();
    let generated_utc = report_time(&generated.to_rfc3339());
    let mut counts = String::new();
    let mut options = String::new();
    for (index, level) in ["Critical", "High", "Medium", "Low", "Unknown"]
        .iter()
        .enumerate()
    {
        let n = lead_severities[index];
        let class = severity_class(level);
        let included = finding_severities[index] + n;
        if included != 0 {
            counts.push_str(&format!(
                r#"<li class="{class}">{level}<b>{included}</b></li>"#
            ));
        }
        if n != 0 {
            options.push_str(&format!(
                r#"<option value="{class}">{level} ({n})</option>"#
            ));
        }
    }
    let mut file = tempfile::NamedTempFile::new_in(reports).map_err(|e| e.to_string())?;
    {
        let mut out = BufWriter::new(file.as_file_mut());
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sha2::{Digest, Sha256};
        let script = include_str!("report.js").replace("\r\n", "\n");
        let script_hash = STANDARD.encode(Sha256::digest(script.as_bytes()));
        let case_id = esc(&case.id);
        write!(
            out,
            include_str!("report_header.html"),
            title = esc(&case.name),
            case_id = case_id,
            examiner = esc(&case.examiner),
            generated = generated_utc,
            created = report_time(case.created_utc.as_deref().unwrap_or("Not recorded")),
            logo = REPORT_LOGO_BASE64,
            css = REPORT_CSS,
            script_hash = script_hash,
            finding_count = finding_count,
            lead_count = lead_count,
            counts = counts,
            events = format_count(events),
            entities = format_count(entities),
            excluded_findings = excluded_finding_count,
            excluded_leads = excluded_lead_count,
            recovery_notes=recovery_notes,
        )
        .map_err(|e| e.to_string())?;
        if finding_count == 0 {
            write!(
                out,
                r#"<p class="empty-state">No analyst findings included.</p>"#
            )
            .map_err(|e| e.to_string())?;
        } else {
            out.write_all(finding_body.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        write!(out,r#"</section><section id="rule-matches"><h2>Rule matches <span>{lead_count}</span></h2>"#).map_err(|e|e.to_string())?;
        if lead_count == 0 {
            write!(
                out,
                r#"<p class="empty-state">No rule matches included.</p>"#
            )
            .map_err(|e| e.to_string())?;
        } else {
            write!(out, include_str!("report_toolbar.html"), options = options)
                .map_err(|e| e.to_string())?;
            write_matches(&mut out, &db, &ids)?;
        }
        write!(
            out,
            include_str!("report_footer.html"),
            case_id = case_id,
            generated = generated_utc,
            script = script
        )
        .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    // Preserve earlier reports even if two exports finish in the same second.
    let stamp = generated.format("%Y%m%d-%H%M%S");
    let mut suffix = String::new();
    for n in 1..=1000 {
        let output = reports.join(format!("investigation-report-{stamp}{suffix}.html"));
        match file.persist_noclobber(&output) {
            Ok(_) => return Ok(crate::paths::display(&output)),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                file = error.file;
                suffix = format!("-{n}");
            }
            Err(error) => return Err(error.error.to_string()),
        }
    }
    Err("Could not reserve a unique report filename.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_show_seconds_with_exact_fractions_on_hover() {
        for (input, expected) in [
            (
                "2026-10-06T09:52:41.146022+00:00",
                "2026-10-06 09:52:41.146022 UTC",
            ),
            (
                "2026-10-06 09:52:41.120000 UTC",
                "2026-10-06 09:52:41.120000 UTC",
            ),
            (
                "2026-10-06T09:52:41.999999999Z",
                "2026-10-06 09:52:41.999999999 UTC",
            ),
            (
                "2026-10-07T00:22:41.1234567+03:30",
                "2026-10-06 20:52:41.1234567 UTC",
            ),
            ("2026-10-05 23:15:10 -0200", "2026-10-06 01:15:10 UTC"),
            ("2026-10-06 09:52:41", "2026-10-06 09:52:41 UTC"),
        ] {
            assert_eq!(
                report_time(input),
                format!(r#"<time title="{expected}">{} UTC</time>"#, &expected[..19])
            );
        }
        for value in [
            "No timestamp",
            "2026-01-01",
            "2026-02-30T12:00:00Z",
            "<script>",
        ] {
            assert_eq!(report_time(value), esc(value));
        }
        let text = timed_text("<a> 2026-10-06T09:52:41.12Z & 2026-10-06 09:55:00.123456 UTC");
        assert!(text.starts_with("&lt;a&gt; <time"));
        assert!(text.contains(" UTC</time> &amp; <time"));
        assert_eq!(text.matches("<time ").count(), 2);
    }
    #[test]
    fn escapes_report_values() {
        assert_eq!(esc("<script>&"), "&lt;script&gt;&amp;");
        assert_eq!(esc("O'Brien"), "O&#39;Brien");
        assert_eq!(csv_field("hello, \"world\""), "\"hello, \"\"world\"\"\"");
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
    }
    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CASE and an empty VAMPHUNT_REPORT_PREVIEW directory"]
    fn preview_saved_matches() {
        let path = std::env::var("VAMPHUNT_TEST_CASE").unwrap();
        let directory = std::path::PathBuf::from(std::env::var("VAMPHUNT_REPORT_PREVIEW").unwrap());
        assert!(fs::read_dir(&directory).unwrap().next().is_none());
        let (db, _) = case_database_and_reports(&path).unwrap();
        let case =
            serde_json::from_slice(&fs::read(Path::new(&path).join("case.json")).unwrap()).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM detection_leads", [], |r| r.get(0))
            .unwrap();
        let output = write_report(db, &directory, case, vec![], vec![], None).unwrap();
        let html = fs::read_to_string(&output).unwrap();
        assert_eq!(
            html.matches("<details class=\"match\"").count(),
            count as usize
        );
        println!("Rendered {count} matches into {output}");
    }

    #[test]
    fn exported_sources_are_inert_and_unrated_matches_stay_unrated() {
        let raw = r#"{"evidence":{"value_data":"</pre><script>bad()</script>","hive":"H","key":"A&B"},"source_records":[{"database":"<db>","table":"<table>","rowid":"<row>"}]}"#;
        let parsed = crate::match_details::parse("VampHunt", "test", raw).unwrap();
        let html = match_fields(Some(&parsed), "<target>") + &raw_source(raw, true);
        for escaped in [
            "&lt;script&gt;",
            "A&amp;B",
            "&lt;db&gt;",
            "&lt;table&gt;",
            "&lt;row&gt;",
            "&lt;target&gt;",
        ] {
            assert!(html.contains(escaped));
        }
        assert!(!html.contains("<script>"));
        assert_eq!(severity_class("Unknown"), "unknown");
        assert!(raw_source("<broken>", false).contains("&lt;broken&gt;"));
    }

    #[test]
    fn builds_an_evidence_backed_report() {
        let root = std::env::temp_dir().join(format!("vamphunt-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("DATABASE")).unwrap();
        fs::create_dir(root.join("REPORTS")).unwrap();
        fs::write(
            root.join("case.json"),
            r#"{"id":"CASE-1","name":"Test Investigation","examiner":"Analyst","created_utc":"2026-10-06T09:52:41.146022+00:00"}"#,
        )
        .unwrap();
        let db = Connection::open(root.join("DATABASE/vamphunt.db")).unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp_utc TEXT,artifact_type TEXT,event_type TEXT,host TEXT,user TEXT,path TEXT,process TEXT,summary TEXT,parser TEXT,source_database TEXT,source_table TEXT,source_row_id TEXT);CREATE TABLE entities(id INTEGER);CREATE TABLE findings(id INTEGER PRIMARY KEY,title TEXT,severity TEXT,status TEXT,notes TEXT);CREATE TABLE finding_events(finding_id INTEGER,event_id INTEGER);CREATE TABLE detection_leads(id INTEGER PRIMARY KEY,engine TEXT,rule_id TEXT,title TEXT,severity TEXT,target TEXT,source TEXT,created_utc TEXT,raw TEXT);CREATE TABLE detection_lead_events(lead_id INTEGER,event_id INTEGER);INSERT INTO events VALUES(1,'2026-09-02T10:00:00Z','evtx','windows_event','WS-42','alice',NULL,NULL,'=Remote logon','evtx','evtx.db','evtx_events','Security.evtx:42');INSERT INTO entities VALUES(1);INSERT INTO findings VALUES(1,'Possible lateral movement','High','Confirmed','Reviewed by analyst');INSERT INTO finding_events VALUES(1,1);INSERT INTO detection_leads VALUES(7,'Hayabusa/Sigma','RULE-7','Remote execution','High','WS-42 | Security event 4624','SigmaHQ','2026-09-02T10:05:00Z','{}');INSERT INTO detection_lead_events VALUES(7,1);").unwrap();
        db.execute_batch("UPDATE events SET timestamp_utc='2026-09-02T13:00:00.123400+03:00';
            UPDATE detection_leads SET target='WS-42 | Security event 4624 | 2026-09-02T10:05:00.9876543Z';").unwrap();
        db.execute(
            "UPDATE detection_leads SET raw=?1",
            [r#"{"Details":{"TargetUserName":"hidden_for_low"},"RecordID":119}"#],
        )
        .unwrap();
        drop(db);
        let report =
            generate_html_report(root.display().to_string(), vec![], vec![], None).unwrap();
        let html = fs::read_to_string(&report).unwrap();
        assert!(html
            .contains(r#"title="2026-10-06 09:52:41.146022 UTC">2026-10-06 09:52:41 UTC</time>"#));
        assert!(html
            .contains(r#"title="2026-09-02 10:00:00.123400 UTC">2026-09-02 10:00:00 UTC</time>"#));
        assert!(html
            .contains(r#"title="2026-09-02 10:05:00.9876543 UTC">2026-09-02 10:05:00 UTC</time>"#));
        assert!(html.contains(r#"title="2026-09-02 10:05:00 UTC">2026-09-02 10:05:00 UTC</time>"#));
        assert_eq!(html.matches("<time title=").count(), 7);
        assert!(!html.contains("+00:00"));
        assert!(html.contains("Possible lateral movement"));
        assert!(html.contains("Security.evtx:42"));
        assert!(html.contains("Test Investigation"));
        assert!(html.contains("Remote execution"));
        assert!(html.contains("RULE-7"));
        assert!(html.contains("data:image/svg+xml;base64,"));
        assert!(html.contains(REPORT_LOGO_BASE64));
        assert!(html.contains("--accent: #8b84f7"));
        assert!(html.contains("id=\"case-summary\""));
        assert!(html.contains("id=\"analyst-findings\""));
        assert!(html.contains("id=\"rule-matches\""));
        assert!(html.contains("How to verify a record"));
        assert!(html.contains("hidden_for_low"));
        assert!(html.contains("Target User Name"));
        assert!(html.contains("Raw JSON"));
        assert!(html.contains("Linked events"));
        let csv = export_timeline_csv(root.display().to_string()).unwrap();
        let csv_contents = fs::read_to_string(&csv).unwrap();
        assert!(csv_contents.contains("2026-09-02T13:00:00.123400+03:00"));
        assert!(csv_contents.contains("\"'=Remote logon\""));
        assert!(csv_contents.contains("\"Security.evtx:42\""));

        let generated = list_generated_reports(root.display().to_string()).unwrap();
        assert_eq!(generated.len(), 2);
        assert!(generated
            .iter()
            .any(|item| item.path == report && item.kind == "HTML report"));
        assert!(generated
            .iter()
            .any(|item| item.path == csv && item.kind == "Timeline CSV"));

        let filter = serde_json::from_value(serde_json::json!({
            "search":"", "artifact_type":[], "event_type":[], "host":[], "user":[],
            "from_utc":"", "to_utc":"", "page":999, "page_size":1,
            "cells":[{"column":"summary","value":"=Remote logon","exclude":false}]
        }))
        .unwrap();
        let subset = export_filtered_csv(root.display().to_string(), filter).unwrap();
        let contents = fs::read_to_string(&subset).unwrap();
        assert_eq!(contents.lines().count(), 2);
        assert!(contents.contains("2026-09-02T13:00:00.123400+03:00"));
        delete_generated_report(root.display().to_string(), subset).unwrap();
        let outside = root.join("outside.html");
        fs::write(&outside, "not a managed report").unwrap();
        let error =
            delete_generated_report(root.display().to_string(), outside.display().to_string())
                .unwrap_err();
        assert!(error.contains("outside this case's REPORTS folder"));
        delete_generated_report(root.display().to_string(), csv.clone()).unwrap();
        assert!(!Path::new(&csv).exists());
        let filtered = generate_html_report(
            root.display().to_string(),
            vec![],
            vec![],
            Some(vec!["Low".into()]),
        )
        .unwrap();
        let html = fs::read_to_string(&filtered).unwrap();
        assert!(html.contains("Possible lateral movement"));
        assert!(!html.contains("RULE-7"));
        assert!(!html.contains("hidden_for_low"));
        assert_ne!(filtered, report);
        assert!(fs::read_to_string(&report)
            .unwrap()
            .contains("hidden_for_low"));
        let only_leads = generate_html_report(
            root.display().to_string(),
            vec![1],
            vec![],
            Some(vec!["High".into()]),
        )
        .unwrap();
        let html = fs::read_to_string(only_leads).unwrap();
        assert!(html.contains("RULE-7"));
        assert!(!html.contains("Possible lateral movement"));
        assert!(
            generate_html_report(root.display().to_string(), vec![1], vec![], Some(vec![]))
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
