// A title and a short, ordered set of identifying fields for every source
// that Event Explorer can inspect. Fields outside the list are still shown.
export type Fields = Record<string, unknown>;
type Profile = [string, string, string?];

export const profiles: Record<string, Profile> = {
  evtx_events: ["Windows event", "EventID Computer Provider Channel RecordID Level"],
  prefetch_data: ["Prefetch", "executable_name run_count last_executed hash", "Windows keeps a limited history of run times. The counter can be higher than the number of dates listed."],
  journal_events: ["USN journal", "reason reconstructed_path filename path_status volume_letter usn frn parent_frn"],
  journal_extents: ["USN changed range", "reason volume_letter frn parent_frn file_offset byte_length remaining_extents"],
  ntfs_log_records: ["NTFS transaction", "record_type redo undo mft_record file_names lsn transaction_id"],
  registry_values: ["Registry value", "ValueName ValueData ValueType Hive KeyPath CellState"],
  registry_activity: ["Program activity", "artifact program subject raw_run_count focus_count focus_ms"],
  registry_history: ["Registry history", "artifact target application profile mru_rank decode_status"],
  registry_services: ["Windows service", "display_name service_name start_mode account binary_path image_path service_dll current_set"],
  registry_usb: ["USB device", "device_name property manufacturer bus device_id instance_id service current_set"],
  registry_networks: ["Network profile", "profile_name description category profile_guid"],
  registry_signatures: ["Network signature", "first_network dns_suffix gateway_mac management profile_guid"],
  amcache_inventory: ["Amcache value", "InventoryType EntryID ValueName ValueData ValueType KeyPath"],
  amcache_entries: ["Amcache inventory", "name kind file_path program_name publisher version size_bytes file_sha1", "Amcache records software inventory. Use a process event or Prefetch to check for execution."],
  shimcache_entries: ["Shimcache", "filename path last_modified", "The date belongs to the file. This entry alone cannot confirm execution."],
  srum_records: ["Resource usage", "AppName UserSid BytesSent BytesRecvd InterfaceLuid ConnectedTime"],
  LNK_Files: ["Windows shortcut", "Source_Name Local_Path Network_Share_Name Relative_Path Command_Line_Arguments Working_Directory", "The shortcut header describes the target. Its access time cannot establish when someone opened the shortcut."],
  Automatic_JumpLists: ["Automatic Jump List", "DestList_Path Local_Path Network_Share_Name AppID Recent_Position Access_Count Pin_Status Link_Status"],
  Custom_JumpLists: ["Custom Jump List", "Local_Path Network_Share_Name AppID Command_Line_Arguments Working_Directory"],
  recycle_bin_entries: ["Recycle Bin", "original_filename original_path user_sid size_bytes formatted_file_size recovery_status file_signature"],
  scheduled_tasks: ["Scheduled task", "uri action_type command arguments principal enabled hidden", "A task definition shows what was configured. Check the task log to confirm a run."],
  powershell_history: ["PowerShell history", "command profile complete", "Saved history can include commands that failed or never finished."],
  wmi_subscriptions: ["WMI subscription", "name kind namespace class_name filter_ref consumer_ref query action"],
  defender_history: ["Microsoft Defender", "threat_name resource resource_kind reported_sha256 detection_id"],
  search_items: ["Windows Search", "file_name path url title owner computer kind size"],
  search_gathered: ["Search indexing", "file_name path indexed folder document_id"],
  timeline_activity: ["Windows Timeline", "display_text app_name file_path content_uri activity_type description"],
  pca_records: ["Program Compatibility Assistant", "program run_status vendor description version exit_code"],
  wer_reports: ["Windows error report", "friendly_name app_name app_path event_type report_id"],
  browser_visits: ["Browser visit", "title url browser profile transition duration_us"],
  browser_items: ["Saved browser item", "label url browser profile kind"],
  browser_downloads: ["Browser download", "target_path final_url referrer browser profile opened received_bytes total_bytes"],
  browser_context: ["Browser evidence", "kind domain url origin confidence detail"],
  linux_access: ["Access configuration", "account kind host_scope run_as password_tag program key_type fingerprint"],
  linux_system: ["Linux system", "kind hostname distribution version account group_name home shell"],
  linux_auth: ["Authentication", "kind account target_account host method remote_ip remote_port program"],
  linux_audit: ["Linux audit event", "kind result executable process account host path audit_key"],
  linux_journal: ["System journal", "message unit host process pid priority kind account"],
  linux_journal_containers: ["Container journal", "container_name image container_id host"],
  linux_packages: ["Package history", "package action old_version new_version manager architecture state"],
  linux_network: ["Network activity", "kind host protocol state name"],
  linux_sessions: ["Login session", "kind account terminal remote_host remote_ip duration_seconds"],
  linux_processes: ["Running process", "process pid executable state parent_name parent_pid"],
  linux_sockets: ["Process socket", "process pid protocol state executable"],
  linux_cgroups: ["Container membership", "process pid runtime container_id"],
  linux_container_logs: ["Container log", "container pod namespace stream assembled_message message"],
  linux_containers: ["Container", "name image running run_as privileged network_mode"],
  linux_mounts: ["Container mount", "host_path destination writable origin"],
  linux_persistence: ["Startup configuration", "display_name kind target hidden gnome_enabled"],
  linux_files: ["File activity", "path kind account application mime_type"],
  linux_activity: ["Commands and schedules", "kind account command program schedule unit_name directive"],
  macos_files: ["macOS file activity", "kind label target_path original_path application in_trash account"],
  macos_access: ["macOS access", "kind account target_user command program peer method"],
  macos_startup: ["macOS startup", "label kind program arguments configuration run_as disabled"],
  macos_activity: ["macOS activity", "kind message path process subsystem category security_type access_kind network_kind"],
  macos_records: ["macOS system record", "kind account host full_name group_name product version file_path status"],
  macos_network: ["Network and devices", "kind ssid interface ip router label disk mount_path"],
  macos_apps: ["Application evidence", "kind package_id bundle_id file_path service target status account"],
  macos_web: ["macOS web activity", "kind title url target_path browser profile account"],
};

const abbreviations = new Set("id pid ppid sid guid uuid mft usn ip tcp udp dns usb sha1 sha256 utc url uri mac ntfs lsn vcn pca wer rdp wmi http https ssid bssid cpu uid gid auid luid mime os xml json".split(" "));
const eventNames: Record<string,string> = {
  shortcut_accessed: "Shortcut target access", shortcut_target_access: "Shortcut target access",
  lnk: "Windows shortcut", evtx: "Windows event log", windows_event: "Windows event",
  explicit_credentials: "Explicit credentials", script_block: "PowerShell script block",
  prefetch: "Prefetch", program_execution: "Program execution", mft: "MFT",
  linux_auth: "Linux authentication", userassist: "UserAssist", shimcache: "Shimcache", srum: "SRUM",
};
export function plainLabel(key:string) {
  const words = key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z])([A-Z][a-z])/g,"$1 $2")
    .split(/[_\s]+/).filter(Boolean).map(w=>abbreviations.has(w.toLowerCase())?w.toUpperCase():w.toLowerCase()).join(" ");
  return words.startsWith("macos ") ? "macOS " + words.slice(6) : words.charAt(0).toUpperCase()+words.slice(1);
}
export const eventLabel = (key:string) => Object.hasOwn(eventNames,key) ? eventNames[key] : plainLabel(key);

const common: Record<string,string>={
  EventID:"Event ID", EventTimestampUTC:"Log time", UtcTime:"Activity time", CreationUtcTime:"File created", RecordID:"Record number", UserID:"User SID",
  SourceFile:"Log file", Provider:"Event provider", Computer:"Computer", ProcessGuid:"Process GUID",
  ParentProcessGuid:"Parent process GUID", ParentImage:"Parent program", Image:"Program path", ImageLoaded:"Loaded module",
  TargetFilename:"Target file", SourceIp:"Source IP", DestinationIp:"Destination IP", ScriptBlockText:"Script text",
  Time_Access:"Target accessed", Time_Creation:"Target created", Time_Modification:"Target modified",
  Target_Created:"Target created", Target_Accessed:"Target accessed", Target_Modified:"Target modified",
  Local_Path:"Local target", Source_Name:"File name", Source_Path:"Source file", AppID:"Application ID",
  Tracker_NetBIOS:"Tracker computer", DestList_Path:"Recorded destination", DestList_Host:"Destination computer",
  Recent_Position:"Recent position", Pin_Status:"Pin status", Access_Count:"Interaction count",
  raw_run_count:"Recorded run count", focus_ms:"Focus time (ms)", raw_filetime:"Original FILETIME",
  program:"Program", run_count:"Run count", last_executed:"Last run", run_times:"Saved run times",
  created_on:"Collected file created", modified_on:"Collected file modified", accessed_on:"Collected file accessed",
  frn:"File reference", parent_frn:"Parent file reference", filename:"File name", mft_record:"MFT record",
  key_written_utc:"Registry key updated", DataSHA256:"Value SHA-256", data_sha256:"Value SHA-256",
  file_sha1:"Recorded SHA-1", reported_sha256:"Reported SHA-256", cache_entry_position:"Byte offset",
  original_filename:"Original file name", original_path:"Original path", formatted_file_size:"Reported size",
  user_sid:"User SID", observed_utc:"Observed", last_modified:"File modified", source_path:"Source file",
  source_locator:"Source location", time_utc:"Recorded time", size_bytes:"Size (bytes)", line:"Line number",
  time_basis:"How time was determined", status:"Status", source_offset:"Byte offset", ppid:"Parent process ID",
  pid:"Process ID", uid:"User ID", gid:"Group ID", auid:"Audit user ID", cwd:"Working folder", seqnum:"Sequence number",
  current_set:"Current control set", usn:"USN", record_types:"Record types", subject:"User SID", mru_rank:"Recent position",
  src_address:"Source address",dst_address:"Destination address",src_port:"Source port",dst_port:"Destination port",
  AppName:"Application",UserSid:"User SID",BytesRecvd:"Bytes received",ConnectedTime:"Connected time (seconds)",
  AutoIncId:"Record ID", InterfaceLuid:"Network interface ID", TimeStampUTC:"Recorded time",ConnectStartUTC:"Connection started", TableName:"SRUM table",
  deletion_time:"Moved to Recycle Bin", address_interpretations:"Socket addresses", records:"Source lines",
  registered_utc:"Task registered", registration_date:"Original registration date", action_number:"Action number",
  visited_utc:"Visited", started_utc:"Started", ended_utc:"Finished", original_time:"Original timestamp",
  timestamp:"Change time", kind:"Record type", review:"Review", key_path:"Registry key", artifact:"Source",
  parsed_at:"Parsed at", source_table:"Source table", last_connected_local:"Last connection (local)", created_local:"Created (local)",
  LSN:"Log sequence number",lsn:"Log sequence number",redo_times:"After change",undo_times:"Before change",
  redo_names:"Names after change",undo_names:"Names before change", tracking_start_utc:"Tracking began",
};

const webFields: Record<string, string> = {
  domain: "Site", confidence: "Evidence status", detail: "Source details", originator_guid: "Originating client ID",
  source_locator: "Source record", url: "URL", url_chain: "Download redirects", referrer: "Referrer or origin URL",
  tab_url: "Tab URL", url_id: "History item ID", browser: "Browser", profile: "Profile folder",
  time_utc: "Start or visit (UTC)", end_utc: "Finish (UTC)", original_end: "Original finish time",
  annotation_utc: "Destination recorded (UTC)", bundle_id: "App bundle ID", device_id: "Source device ID",
  stream: "KnowledgeC stream", opened: "Browser marked as opened", state: "Browser state code",
  target_path: "Local destination", recorded_path: "Recorded destination", post_path: "Post-download path",
  received_bytes: "Bytes received", total_bytes: "Expected bytes", mime_type: "MIME type",
  visit_source: "Visit source code", transition: "Visit type (raw)", duration_us: "Visit duration (microseconds)",
  load_successful: "Page loaded", http_non_get: "Non-GET request", quarantine_type: "Quarantine type code",
  from_visit: "Previous visit ID", redirect_source: "Redirect from visit", redirect_destination: "Redirect to visit",
  agent: "Quarantine agent", identifier: "Record identifier", metadata_id: "Metadata annotation ID",
  interrupt_reason: "Interruption code", keyword_or_parent_id: "Keyword or parent ID",
};
const startupFields: Record<string, string> = {
  container: "Parent identifier", recorded_url: "Original URL",
  program: "Configured target", label: "Name or job label", disabled: "Disabled in this record",
  member_uuid: "Account UUID", arguments: "Program arguments", run_as: "Run as",
  working_directory: "Working directory", hidden: "Hidden item", team_id: "Team ID",
  configuration: "Job file", original_path: "Path on Mac", triggers: "Launch conditions",
  disposition: "Disposition flags", allowed: "Allowed", developer: "Developer name",
};

const macFields: Record<string, string> = {
  job_label: "Launch job", domain_uid: "Domain user ID", domain: "Launch domain",
  child_pid: "Child process ID", launch_state: "Launch state", child_name: "Reported program", launch_reason: "Launch reason",
  thread_id: "Thread ID", boot_uuid: "Boot UUID", continuous_time: "Mach clock ticks",
  activity_id: "Activity ID", process_uuid: "Process UUID", missing: "Unresolved message data",
  event_id: "FSEvents sequence number", file_id: "File ID", flags: "Raw flags",
  actions: "Recorded changes", item_type: "Item type", format_version: "Journal format",
  extra_value: "Additional v3 value", path_hex: "Original path bytes (hex)",
  scope: "Collection root", source_path: "Source file", source_locator: "Property or offset",
  kind: "Record type", time_utc: "Time (UTC)", original_time: "Original timestamp",
  host: "Host", account: "Account", uid: "User ID", gid: "Group ID", uuid: "Directory UUID",
  full_name: "Full name", home: "Home folder", shell: "Login shell", hidden: "Hidden account",
  group_name: "Group", member_uuid: "Member UUID", computer_name: "Computer name",
  local_hostname: "Local host name", hostname: "Host name", failure_count: "Failed login count",
  remote_host: "Remote host", pid: "Process ID", session_id: "Audit session ID",
  event_code: "Record code", status: "Audit return status", terminal_id: "Terminal ID",
  effective_uid: "Effective user ID", file_path: "Recorded path", other_file_path: "Additional path",
  estimated_utc: "Estimated UTC", time_basis: "Time source", clock_sources: "Clock files",
  message_source: "Message data file",
};

const containerFields: Record<string, string> = {
  container_id: "Container ID", pod_uid: "Pod UID", image_id: "Image ID",
  pid: "Process ID", pid_mode: "PID namespace", scope: "Collection folder",
  identity_basis: "ID source", identity_confidence: "Container identity", identity_checks: "Evidence checked",
  inferred_id: "Inferred container ID", assembled_message: "Reassembled message", source_lines: "Joined source lines",
  expanded_offset: "Byte offset after decompression", partial_id: "Partial message ID",
  incomplete: "Missing fields", fragment: "CRI marker", record: "JSON record", line: "Source line",
  gnome_enabled: "Enabled in GNOME", try_exec: "Required executable",
  original_time: "Original time", time_utc: "Time (UTC)",
};


function contextLabels(table:string, f: Fields):Record<string,string> {
  const type=f.access_kind ?? f.kind;
  const kind=f.kind;
  if(table==="macos_files") return {scope: "Collection", source_path: "Source", source_locator: "Source record", kind: "Record type",
      target_path: "Recorded path", label: "Name", original_path: "Put Back destination",
      put_back_folder: "Original folder as stored", put_back_name: "Original name as stored",
      in_trash: "File present in captured Trash", search_text: "Search text", time_basis: "Time source",
      file_id: "File ID", parent_id: "Parent ID", size_bytes: "Size in bytes", time_utc: "Recorded time (UTC)",
      download_origin: "Download origin", original_time: "Original time", content_type: "Content type",};
  if(table==="macos_network" || f.network_kind) return {scope: "Collection", source_path: "Source file", source_locator: "Source record",
      kind: "Record type", network_kind: "Device record", ssid: "Wi-Fi network", ssid_hex: "SSID bytes (hex)",
      bssid: "Access point (BSSID)", security: "Wi-Fi security", ip: "IP address", router: "Router address",
      hardware_address: "Hardware address", router_hardware: "Router hardware address", lease_seconds: "Lease (seconds)",
      program: "Process name", transport: "Connection type", label: "Name", disk: "Disk identifier",
      mount_path: "Mount point", volume_uuid: "Volume UUID", filesystem: "File system", serial: "Serial number",
      vendor_id: "Vendor ID", product_id: "Product ID", boot_uuid: "Boot UUID", original_time: "Original time",
      time_utc: "Recorded time (UTC)", first_utc: "First seen (UTC)", counters_since_utc: "Counter start (UTC)",
      bytes_in: "Bytes received", bytes_out: "Bytes sent",};
  if(table==="macos_access" || f.access_kind) return {scope: "Collection", source_path: "Source file", source_locator: "Source record",
      kind: "Record type", access_kind: "Access record", account: "Account", target_user: "Target account",
      peer: type === "macos_access_grant" ? "Host restriction" : "Remote host",
      method: type === "macos_access_key" || type === "macos_access_host" ? "Key type" : "Authentication method",
      fingerprint: "Public key fingerprint", program: "Program", session: "Terminal session",
      command: "Saved command", setting: type === "macos_access_history" ? "Command detail" : "Setting",
      time_utc: "Recorded time (UTC)", original_time: "Original time", duration_seconds: "Duration (seconds)",
      uid: "Process user ID", pid: "Process ID",};
  if(table==="macos_apps") return {kind: "Record type", scope: "Collection", source_path: "Source file", source_locator: "Source record",
      account: "Account", original_time: "Original time", time_utc: kind === "macos_app_permission" ? "Last modified (UTC)" : "Recorded time (UTC)",
      package_id: "Package ID", package_ids: "Package IDs", package_filename: "Package file", bundle_id: "Bundle ID",
      file_path: kind === "macos_app_receipt" ? "Install prefix" : "Path", status: kind === "macos_app_permission" ? "Recorded permission" : "Status",
      agent: kind === "macos_app_assessment" || kind === "macos_app_provenance" || kind === "macos_app_xprotect_behavior" ? "Signing ID" : "Source application",
      service: kind === "macos_app_permission" ? "Privacy service" : "Signature or rule",
      status_code: kind === "macos_app_permission" ? "Recorded value" : kind === "macos_app_xprotect_behavior" ? "Reported flag" : "Policy match code",
      target: kind === "macos_app_bundle" ? "Declared executable" : kind === "macos_app_permission" ? "Target application" : kind === "macos_app_xprotect_behavior" ? "Responsible process" : "Source",
      transaction_id: "Installer session", team_id: "Team ID", code_hash: "Code directory hash", auth_reason: "Authorization reason code",};
  if(table==="macos_startup")return startupFields;
  if(table==="macos_web"||table.startsWith("browser_"))return {...webFields,
    ...(table==="browser_context"?{origin:"Recorded device origin",time_utc:"Recorded time (UTC)"}:{}),
    ...(kind==="macos_web_visit"?{device_id:"Originating browser client"}:{})};
  if(table==="macos_records" || table==="macos_activity") return {
    security_type:"Security record",security_code:"Recorded result code",security_status:"Recorded result",
    security_path:"Assessed path",uid:table==="macos_activity"?"Recorded user ID":Number(f.event_code)>100?"Audit user ID":"User ID",
    original_time: f.continuous_time && /^-?\d+$/.test(String(f.original_time))?"Unix time (ns)":"Original timestamp"
  };
  if(table.startsWith("linux_")) return {
    ...containerFields,
    ...(kind==="docker_local_log"?{line:"Frame number",fragment:"Partial record marker",original_time:"Unix time (ns)"}:{}),
    ...(table==="linux_sockets"?{src_address:"Local address",dst_address:"Peer address",src_port:"Local port",dst_port:"Peer port"}:{})
  };
  if(table==="Automatic_JumpLists") return {Time_Access:"Destination last modified"};
  if(table==="prefetch_data") return {hash:"Prefetch hash",filename:"Prefetch file"};
  if(table==="registry_activity" && f.artifact==="userassist")return {observed_utc:"Last recorded run"};
  return {};
}

export type Group = "identity"|"times"|"connection"|"process"|"account"|"files"|"details"|"origin";
export type Item = { key:string; label:string; value:unknown; group:Group; nested?:boolean };

const originKeys=/^(?:source_path|SourceFile|Source_Path|scope|source_locator|source_offset|source_table|source_row|entry_no|line|line_start|line_end|source_lines|snapshot|parsed_at|source_database|source_file|source_record|record_index|process_source|descriptor_source|executable_source|stat_source|TableName|RecordIndex|raw_filetime|raw_start|raw_end|raw_time|path_hex|original_time|original_end|raw_flags)$/;
const flags=new Set("privileged writable running hidden gnome_enabled opened load_successful http_non_get synthesized allowed disabled enabled current_set in_trash local_only indexed spans_files invalid_user complete recovered automatic".split(" "));
const clocks=/(_utc$|_local$|_time$|^redo_times$|^undo_times$|^Time_|_on$|^last_executed$|^Target_(?:Created|Accessed|Modified)$|^timestamp$|^run_times$|^TimeStampUTC$|^ConnectStartUTC$|^EventTimestampUTC$|^UtcTime$|^CreationUtcTime$|^last_modified$|^started$|^finished$|^created$|^modified$|^visited$|^added$|^index_dates$|^time_basis$)/;
const connect=/^(?:sourceip|destinationip|sourceport|destinationport|sourcehostname|destinationhostname|ipaddress|ipport|protocol|initiated|sourceaddress|destaddress|destport|remote_ip|remote_port|remote_host|[sd][rs][ct]_(address|port)|address_interpretations|byte_order|queryname|queryresults|ssid|bssid|router|interface|peer)$/i;
const process=/^(?:image|imageloaded|process.*|parent.*(?:id|image|name|line)|commandline|command_line_arguments|currentdirectory|pid|ppid|executable|arguments|command|working_directory|scriptblock.*|messagenumber|messagetotal|newprocess.*)$/i;
const account=/^(?:account|user|uid|gid|auid|.*user(name|sid|id)|.*logon(id|type|guid)|.*domainname|subject|profile|effective_uid|run_as|group_name|auth.*|principal|target_account)$/i;
const file=/path|folder|filename|volume_|^hash|^file_|^directory|^directories$|^resources$|^hive$|^size_bytes$|^key_path$|^targetobject/i;
function group(key:string): Group {
  return originKeys.test(key)?"origin":clocks.test(key)?"times":connect.test(key)?"connection":
    account.test(key)?"account":process.test(key)?"process":file.test(key)?"files":"details";
}

const eventHeadings: Record<string, Record<string, string>> = {
  "microsoft-windows-sysmon": {
    1: "Process created", 3: "Network connection", 5: "Process ended", 7: "Module loaded",
    11: "File created", 12: "Registry object created or deleted", 13: "Registry value set",
    14: "Registry object renamed", 22: "DNS query", 23: "File deleted and archived", 26: "File deleted",
  },
  "microsoft-windows-security-auditing": {
    4624: "Successful sign-in", 4625: "Failed sign-in", 4634: "Sign-out", 4648: "Explicit credentials used",
    4688: "Process created", 4689: "Process ended", 4698: "Scheduled task created",
    5154: "Listening port allowed", 5156: "Connection allowed", 5157: "Connection blocked",
  },
  "microsoft-windows-powershell": { 4103: "PowerShell module log", 4104: "PowerShell script block" },
};
const usageHeadings: Record<string,string> = {
  "{973F5D5C-1D90-4944-BE8E-24B94231A174}": "Network usage",
  "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "Application usage",
  "{DD6636C4-8929-4683-974E-22C046A43763}": "Network connectivity",
};

export function heading(table:string, fields:Fields) {
  if (table==="evtx_events" && fields.EventID != null) {
    const id = String(fields.EventID);
    const provider = String(fields.Provider).toLowerCase();
    const names = Object.hasOwn(eventHeadings,provider) ? eventHeadings[provider] : undefined;
    return names && Object.hasOwn(names,id) ? names[id] : "Windows event " + id;
  }
  if (table==="srum_records") {
    const code = String(fields.TableName).toUpperCase();
    if(Object.hasOwn(usageHeadings,code)) return usageHeadings[code] + " (SRUM)";
  }
  if (table==="registry_activity") return fields.artifact==="userassist"?"UserAssist":String(fields.artifact??"Program activity").toUpperCase();
  return Object.hasOwn(profiles,table)?profiles[table][0]:plainLabel(table);
}

// Evidence IDs can exceed the JS integer range. In that case preserve number
// tokens as text in the structured view and retain the full original below.
export function structured(value:unknown): unknown {
  if(typeof value!=="string" || value.length>2_000_000 || !/^\s*[[{]/.test(value))return value;
  try {
    const safe=value.replace(/"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?/g,
      t=>t.startsWith('"')||Number.isSafeInteger(Number(t))&&String(Number(t))===t?t:'"'+t+'"');
    return JSON.parse(safe);
  } catch {return value;}
}

function present(value:unknown){
  return value!==null && value!==undefined && value!=="";
}

export function displayValue(table:string,key:string,value:unknown,fields:Fields):unknown {
  if(table==="ntfs_log_records" && (key==="redo"||key==="undo") && typeof value==="string")return value==="Noop"?"No operation":plainLabel(value);
  if(table==="evtx_events"){
    if(key==="Level" && /^[0-5]$/.test(String(value))){
      const level=["Always logged","Critical","Error","Warning","Information","Verbose"][Number(value)];
      return level+" ("+value+")";
    }
    if(key==="Initiated" && /^(?:true|false)$/i.test(String(value)))return String(value).toLowerCase()==="true"?"Yes":"No";
    if(key==="Protocol" && /^(?:tcp|udp|icmp)$/i.test(String(value)))return String(value).toUpperCase();
  }
  if(flags.has(key) && (value===1||value===0))return value?"Yes":"No";
  if(key==="kind" || key==="access_kind" || key==="network_kind")
    return eventLabel(String(value).replace(/^macos_(?:app_|net_|files_|access_|web_)?/,""));
  if(key==="artifact" && typeof value==="string")return value==="bam"||value==="dam"?value.toUpperCase():eventLabel(value);
  if(key==="status" && table==="macos_records" && typeof value==="number")return value===0?"Success (0)":"Failed ("+value+")";
  if(key==="fragment" && fields.kind!=="docker_local_log" && (value==="P"||value==="F"))return value==="P"?"P (partial)":"F (full or final)";
  if(key==="ValueData"&& typeof value==="string"){
    if(value.startsWith('String("')&&value.endsWith('")')){
      try{return JSON.parse(value.slice(7,-1)) || '""'}catch{ return value;}
    }
    const n=/^(?:Dword|Qword)\((\d+)\)$/.exec(value);
    if(n)return n[1];
    if(value.startsWith("MultiString(["))return structured(value.slice(12,-1));
  }
  if(key==="reason" && table==="journal_events" && typeof value==="string")return value.split(" | ").map(plainLabel).join(" · ");
  if(["source_path","scope","process_source","snapshot","Source_Path"].includes(key)&&typeof value==="string"){
    return value.replace(/^\\\\\?\\UNC\\/,"\\\\").replace(/^\\\\\?\\/,"");
  }
  if(["run_times","properties","volumes","directories","resources","url_chain","arguments","package_ids","index_dates","modules",
    "redo_names","undo_names","redo_times","undo_times","signature","dynamic_signature","triggers","clipboard_items","metadata"].includes(key))return structured(value);
  return value;
}

export function organize(table:string,fields:Fields){
  const spec=Object.hasOwn(profiles,table)?profiles[table]:undefined;
  const priority=spec?.[1].split(" ")??[];
  const labels:Record<string,string>={...common,...(table.startsWith("macos_")?macFields:{}),...contextLabels(table,fields)};
  const items:Item[]=[];
  function add(key:string,value:unknown,nested=false){
    if(!present(value))return;
    if(!nested && (key==="RawJSON" || key==="last_modified_readable"&&value===fields.last_modified ||
        key==="formatted_file_size" && fields.size_bytes!=null || key==="recorded_path"&&value===fields.target_path))return;
    const g=priority.includes(key)?"identity":group(key);
    const label=Object.hasOwn(labels,key)?labels[key]:plainLabel(key);
    const displayed=displayValue(table,key,value,fields);
    if(Array.isArray(displayed)&&displayed.length===0)return;
    items.push({key,value:displayed,group:g,label,nested});
  }
  for(const [key,value] of Object.entries(fields)){
    if((key==="EventData"||key==="RecordJSON")&&typeof value==="string"){
      const payload=structured(value);
      if(payload&&typeof payload==="object"&&!Array.isArray(payload)){
        for(const [name,v] of Object.entries(payload)){
          if(table==="srum_records"){
            if(v==="NULL")continue;
            if(name==="TimeStamp" && Object.hasOwn(payload,"TimeStampUTC") && present((payload as Fields).TimeStampUTC)
              && (payload as Fields).TimeStampUTC!=="NULL")continue;
          }
          add(name,v,true);
        }
        continue;
      }
    }
    add(key,value);
  }
  const order=["identity","times","connection","process","account","files","details","origin"];
  items.sort((a,b)=>order.indexOf(a.group)-order.indexOf(b.group) || priority.indexOf(a.key)-priority.indexOf(b.key));
  return {items,note:spec?.[2]};
}

