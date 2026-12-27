//! Keep the Windows message pump and Tokio workers free while SQLite, disk
//! access and external tools run. The synchronous implementations remain
//! usable by other background jobs and by the case regression tests.
use crate::{cases, detections, findings, investigation, jobs, leads, picker, reports};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|e| format!("Background operation stopped unexpectedly: {e}"))?
}

macro_rules! command {
    ($module:ident::$name:ident($($arg:ident: $ty:ty),*) -> $out:ty) => {
        #[tauri::command]
        pub async fn $name($($arg: $ty),*) -> Result<$out, String> {
            blocking(move || $module::$name($($arg),*)).await
        }
    };
}

command!(picker::picker_locations(app: tauri::AppHandle) -> Vec<picker::Location>);
command!(picker::picker_list(request: picker::Request) -> picker::Listing);
command!(cases::open_case(case_path: String) -> cases::CaseSummary);
command!(cases::create_case(base_path: String, name: String, examiner: String) -> cases::CaseSummary);
command!(jobs::list_parser_jobs(case_path: String) -> Vec<jobs::ParserJobRecord>);
command!(jobs::cancel_parser(case_path: String, job_id: String) -> ());
command!(investigation::investigation_overview(case_path: String) -> investigation::InvestigationOverview);
command!(investigation::timeline_events(case_path: String, search: String, limit: usize) -> Vec<investigation::TimelineEvent>);
command!(investigation::relationship_edges(case_path: String, limit: usize) -> Vec<investigation::Relationship>);
command!(investigation::event_filter_options(case_path: String) -> investigation::EventFilterOptions);
command!(investigation::event_source_record(case_path: String, event_id: i64) -> investigation::SourceRecord);
command!(detections::detection_status(app: tauri::AppHandle) -> detections::DetectionStatus);
command!(detections::open_rule_directory(app: tauri::AppHandle) -> ());
command!(detections::evidence_profile(case_path: String, evidence_path: String) -> crate::platform::EvidenceProfile);
command!(detections::list_detection_leads(case_path: String) -> Vec<detections::DetectionLead>);
command!(leads::detection_counts(case_path: String) -> leads::Counts);
command!(leads::detection_source(case_path: String, lead_id: i64, part: usize) -> leads::Source);
command!(findings::list_findings(case_path: String) -> Vec<findings::Finding>);
command!(findings::create_finding(case_path: String, title: String, severity: String, notes: String, event_ids: Vec<i64>) -> i64);
command!(findings::update_finding_status(case_path: String, id: i64, status: String) -> ());
command!(reports::generate_html_report(case_path: String, excluded_finding_ids: Vec<i64>, excluded_lead_ids: Vec<i64>, lead_severities: Option<Vec<String>>) -> String);
command!(reports::export_filtered_csv(case_path: String,filter:investigation::EventFilter) -> String);
command!(leads::review_lead(case_path: String,lead_id:i64,status:String) -> ());
command!(leads::linked_events(case_path:String,lead_id:i64) -> Vec<i64>);
command!(reports::export_timeline_csv(case_path: String) -> String);
command!(reports::list_generated_reports(case_path: String) -> Vec<reports::GeneratedReport>);

// Separate read connections and cancellation flags for each tool. Stopping a
// search cannot interrupt the scan, parser, or the other tool's query.
#[derive(Default)]
struct Search(Mutex<Option<(String, Arc<AtomicBool>)>>);

impl Search {
    fn start(&self, id: String) -> Result<Arc<AtomicBool>, String> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut active = self.0.lock().map_err(|e| e.to_string())?;
        if let Some((_, previous)) = active.replace((id, cancelled.clone())) {
            previous.store(true, Ordering::Relaxed);
        }
        Ok(cancelled)
    }

    fn cancel(&self, request_id: &str) {
        if let Ok(mut active) = self.0.lock() {
            if let Some((_, cancelled)) = active.take_if(|(id, _)| id == request_id) {
                cancelled.store(true, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Default)]
pub struct EventSearch(Search);
#[derive(Default)]
pub struct LeadSearch(Search);

#[tauri::command]
pub async fn explore_events(
    state: tauri::State<'_, EventSearch>,
    case_path: String,
    filter: investigation::EventFilter,
    request_id: Option<String>,
) -> Result<investigation::EventPage, String> {
    let cancelled = match request_id {
        Some(id) => state.0.start(id)?,
        None => Arc::new(AtomicBool::new(false)),
    };
    blocking(move || investigation::explore_events(case_path, filter, cancelled)).await
}

#[tauri::command]
pub fn cancel_event_search(state: tauri::State<'_, EventSearch>, request_id: String) {
    state.0.cancel(&request_id);
}

#[tauri::command]
pub async fn detection_page(
    app: tauri::AppHandle,
    state: tauri::State<'_, LeadSearch>,
    case_path: String,
    filter: leads::Filter,
    request_id: String,
) -> Result<leads::Page, String> {
    let cancelled = state.0.start(request_id)?;
    blocking(move || {
        let mut page = leads::detection_page(case_path, filter, cancelled)?;
        page.enrich(&detections::rules_root(Some(&app)));
        Ok(page)
    })
    .await
}

#[tauri::command]
pub fn cancel_detection_search(state: tauri::State<'_, LeadSearch>, request_id: String) {
    state.0.cancel(&request_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superseding_or_leaving_matches_only_cancels_its_own_query() {
        let leads = LeadSearch::default();
        let events = EventSearch::default();
        let explorer = events.0.start("one".into()).unwrap();
        let old = leads.0.start("one".into()).unwrap();
        let current = leads.0.start("two".into()).unwrap();
        leads.0.cancel("one");
        assert!(old.load(Ordering::Relaxed));
        assert!(!current.load(Ordering::Relaxed));
        leads.0.cancel("two");
        assert!(current.load(Ordering::Relaxed));
        assert!(!explorer.load(Ordering::Relaxed));
    }
}
