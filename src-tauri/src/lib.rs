mod archive;
mod background;
mod cases;
mod detections;
mod disk_image;
use disk_image::browser::lab;
mod evidence;
mod event_time;
mod event_search;
mod findings;
mod investigation;
mod jobs;
mod leads;
mod linux_context;
mod container_evidence;
#[cfg(test)]
mod linux_workflow;
#[cfg(test)]
mod macos_workflow;
mod mac_recovery;
mod mac_startup;
mod mac_apps;
mod mac_access;
mod mac_network;
mod mac_files;
mod mac_web;
mod match_details;
mod native_picker;
mod normalize;
mod parsers;
mod paths;
mod picker;
mod platform;
mod reports;
mod updates;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if lab::worker_requested()
        || native_picker::worker_requested()
        || disk_image::browser::worker_requested()
        || disk_image::worker_requested()
        || updates::portable::apply_if_requested()
    {
        return;
    }
    tauri::Builder::default()
        .manage(disk_image::browser::Sessions::default())
        .manage(lab::Running::default())
        .manage(lab::Console::default())
        .manage(background::EventSearch::default())
        .manage(background::LeadSearch::default())
        .invoke_handler(tauri::generate_handler![
            updates::update_inventory,
            updates::check_updates,
            updates::install_update,
            updates::show_release,
            updates::portable::restart_update,
            updates::portable::resume_update,
            updates::portable::update_ready,
            updates::kev::kev_overview,
            evidence::inventory_evidence,
            evidence::restore_evidence,
            evidence::import_evidence,
            lab::runtime::lab_runtime,
            lab::run_lab,
            lab::lab_layout,
            lab::close_terminal,
            lab::stop_lab,
            lab::history::lab_history,
            lab::history::lab_open,
            lab::history::lab_export,
            disk_image::cancel_image_import,
            disk_image::browser::browse_image,
            disk_image::browser::tools::save_image_file,
            disk_image::browser::close_image_browser,
            native_picker::pick_native,
            background::picker_locations,
            background::picker_list,
            background::create_case,
            background::open_case,
            cases::delete_case,
            background::detection_status,
            background::open_rule_directory,
            background::evidence_profile,
            detections::run_yara_scan,
            detections::run_detection_scan,
            background::list_detection_leads,
            background::detection_counts,
            background::detection_page,
            background::cancel_detection_search,
            background::detection_source,
            archive::export_case,
            archive::import_case,
            jobs::run_parser,
            background::cancel_parser,
            background::list_parser_jobs,
            parsers::parser_capabilities,
            parsers::locate_vamparser,
            parsers::vamparser_status,
            parsers::install_vamparser,
            background::investigation_overview,
            background::timeline_events,
            background::explore_events,
            background::cancel_event_search,
            background::event_filter_options,
            background::relationship_edges,
            background::event_source_record,
            background::create_finding,
            background::list_findings,
            background::update_finding_status,
            background::generate_html_report,
            background::export_timeline_csv,
            background::export_filtered_csv,
            background::review_lead,
            background::linked_events,
            background::list_generated_reports,
            reports::open_generated_report,
            reports::reveal_generated_report,
            reports::delete_generated_report
        ])
        .run(tauri::generate_context!())
        .expect("failed to run VampHunt");
}

#[cfg(test)]
mod windows_workflow;
#[cfg(test)]
mod workflow_tests {
    use super::*;
    use std::{collections::BTreeMap, env, fs, path::Path};

    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CORPUS and VAMPHUNT_TEST_VAMPARSER"]
    fn real_collection_runs_every_discovered_parser() {
        let corpus = env::var("VAMPHUNT_TEST_CORPUS")
            .expect("set VAMPHUNT_TEST_CORPUS to a copied forensic collection");
        let parser = env::var("VAMPHUNT_TEST_VAMPARSER")
            .expect("set VAMPHUNT_TEST_VAMPARSER to the reviewed release executable");
        let base = env::temp_dir().join(format!("vamphunt-parser-coverage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir(&base).unwrap();
        let case = cases::create_case(
            base.display().to_string(),
            "Parser coverage".into(),
            "Automated test".into(),
        )
        .unwrap();
        let inventory = evidence::inventory_evidence_blocking(corpus.clone()).unwrap();
        let directory_parsers = ["evtx", "prefetch", "lnk", "jump-lists", "recycle-bin","scheduled-tasks"];
        let mut inputs = BTreeMap::new();
        for artifact in inventory
            .artifacts
            .iter()
            .filter(|artifact| artifact.confidence == "verified" && !artifact.parser.is_empty())
        {
            inputs.entry(artifact.parser.clone()).or_insert_with(|| {
                if directory_parsers.contains(&artifact.parser.as_str()) {
                    corpus.clone()
                } else {
                    artifact.path.clone()
                }
            });
        }
        assert!(
            inputs.len() >= 5,
            "the corpus should cover several parser types"
        );
        let mut completed = Vec::new();
        for (parser_id, input) in inputs {
            let result = jobs::run_parser_blocking(
                case.path.clone(),
                corpus.clone(),
                input,
                parser.clone(),
                parser_id.clone(),
            )
            .unwrap_or_else(|error| panic!("{parser_id} failed: {error}"));
            assert_eq!(result.status, "completed", "{parser_id} did not complete");
            completed.push(parser_id);
        }
        assert!(completed.contains(&"evtx".to_string()));
        assert!(completed.contains(&"prefetch".to_string()));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    #[ignore = "requires VAMPHUNT_TEST_CORPUS and VAMPHUNT_TEST_VAMPARSER"]
    fn real_collection_reaches_an_evidence_backed_report() {
        let corpus = env::var("VAMPHUNT_TEST_CORPUS")
            .expect("set VAMPHUNT_TEST_CORPUS to a copied forensic collection");
        let parser = env::var("VAMPHUNT_TEST_VAMPARSER")
            .expect("set VAMPHUNT_TEST_VAMPARSER to the reviewed release executable");
        let base = env::temp_dir().join(format!("vamphunt-workflow-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir(&base).unwrap();

        let case = cases::create_case(
            base.display().to_string(),
            "Workflow verification".into(),
            "Automated test".into(),
        )
        .unwrap();
        let inventory = evidence::inventory_evidence_blocking(corpus.clone()).unwrap();
        let artifact = inventory
            .artifacts
            .iter()
            .find(|item| item.parser == "prefetch" && item.confidence == "verified")
            .expect("the validation corpus must contain a valid Prefetch file");

        let job = jobs::run_parser_blocking(
            case.path.clone(),
            corpus.clone(),
            corpus,
            parser,
            artifact.parser.clone(),
        )
        .unwrap();
        assert_eq!(job.status, "completed");
        assert!(job.normalized > 0);
        assert!(Path::new(&job.output).is_file());
        assert!(Path::new(&job.audit).is_file());
        let audit: serde_json::Value =
            serde_json::from_slice(&fs::read(&job.audit).unwrap()).unwrap();
        assert!(audit["input_files"].as_u64().unwrap() > 1);
        assert!(Path::new(audit["input_manifest"].as_str().unwrap()).is_file());
        assert_eq!(audit["input_manifest_sha256"].as_str().unwrap().len(), 64);

        let overview = investigation::investigation_overview(case.path.clone()).unwrap();
        assert!(overview.events > 0);
        assert!(overview.entities > 0);
        assert!(overview.relationships > 0);
        let relationships = investigation::relationship_edges(case.path.clone(), 10).unwrap();
        assert!(!relationships.is_empty());

        let events = investigation::timeline_events(case.path.clone(), String::new(), 10).unwrap();
        let event = events.first().expect("normalization must create an event");
        let source = investigation::event_source_record(case.path.clone(), event.id).unwrap();
        assert_eq!(source.table, "prefetch_data");
        assert!(!source.fields.is_empty());

        let finding = findings::create_finding(
            case.path.clone(),
            "Verified program execution".into(),
            "Medium".into(),
            "Created by the workflow regression test.".into(),
            vec![event.id],
        )
        .unwrap();
        findings::update_finding_status(case.path.clone(), finding, "Confirmed".into()).unwrap();
        let report =
            reports::generate_html_report(case.path.clone(), vec![], vec![], None).unwrap();
        let html = fs::read_to_string(report).unwrap();
        assert!(html.contains("Verified program execution"));
        assert!(html.contains("prefetch_data"));

        fs::remove_dir_all(base).unwrap();
    }
}
