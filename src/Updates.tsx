import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { pickPath } from "./PathPicker";
import {
  CheckCircle2,
  ChevronRight,
  Clock3,
  Download,
  ExternalLink,
  FolderOpen,
  LoaderCircle,
  RefreshCw,
  RotateCw,
  Search,
  X,
} from "lucide-react";
import "./updates.css";
import { UtcTime } from "./UtcTime";
import { version } from "../package.json";
import {
  autoCheckAt,
  countdown,
  releaseText,
  type CheckSchedule,
} from "./release";

type ParserStatus = {
  state: "ready" | "missing" | "invalid";
  version: string;
  path: string;
  used_fallback: boolean;
};
type Method = "local" | "download" | "bundled";

type Item = {
  id: string;
  name: string;
  repo: string;
  group: string;
  installed: string;
  latest: string;
  status:
    | "current"
    | "update"
    | "missing"
    | "unpublished"
    | "error"
    | "unchecked";
  notes?: string;
  error?: string;
  date?: string;
  optional: boolean;
  available: boolean;
  note?: string;
};
type Entry = { id: string; name: string; date: string; referenced: boolean };
type Overview = { version: string; rows: Entry[] };
type Cached = {
  when: number;
  items: Item[];
  schedule: CheckSchedule;
  checkedVersion?: string;
};
type Inventory = Pick<Cached, "items" | "schedule">;
const initial: CheckSchedule = { checkedAt: 0, nextCheck: 0, limits: 0 };
const key = "vamphunt:updates:v1";
function cached(): Cached {
  try {
    const data = JSON.parse(localStorage.getItem(key) || "null");
    if (
      Array.isArray(data?.items) &&
      Number.isFinite(data.when) &&
      Number.isFinite(new Date(data.when).getTime())
    ) {
      // Earlier builds saved a shared rate limit as a failure on every row.
      if (
        !data.schedule &&
        data.items.some((i: Item) =>
          i.error?.startsWith("GitHub request limit or access denied."),
        )
      ) {
        const items = data.items.map((i: Item) =>
          i.error?.startsWith("GitHub request limit or access denied.")
            ? { ...i, status: "unchecked", error: undefined, available: false }
            : i,
        );
        return { items, when: 0, schedule: initial };
      }
      return {
        ...data,
        checkedVersion:
          data.checkedVersion ??
          data.items.find((i: Item) => i.id === "vamphunt")?.installed,
        schedule:
          data.schedule &&
          Number.isFinite(data.schedule.nextCheck) &&
          Number.isFinite(data.schedule.checkedAt) &&
          Number.isFinite(data.schedule.limits)
            ? data.schedule
            : { ...initial, checkedAt: data.when },
      };
    }
  } catch {
    /* A read-only WebView can still check manually. */
  }
  return { when: 0, items: [], schedule: initial };
}
function mergeInventory(fresh: Inventory, previous: Cached): Cached {
  const schedule =
    fresh.schedule.nextCheck >= previous.schedule.nextCheck ||
    previous.schedule.nextCheck <= Date.now()
      ? fresh.schedule
      : previous.schedule;
  const items = fresh.items.map((row) => {
    const prior = previous.items.find((old) => old.id === row.id);
    if (!prior) return row;
    // Cached display fields cannot authorize a download in a new process.
    if (row.status === "unchecked" && row.installed === prior.installed) {
      if (schedule.limits && prior.status === "error")
        return {
          ...row,
          latest: prior.latest,
          date: prior.date,
          notes: prior.notes,
        };
      return { ...prior, available: false, note: row.note };
    }
    if (row.status === "error" && prior.latest)
      return {
        ...row,
        latest: prior.latest,
        date: prior.date,
        notes: prior.notes,
      };
    return row;
  });
  const checkedVersion =
    fresh.items.some((i) => i.status !== "unchecked") && !schedule.limits
      ? version
      : previous.checkedVersion;
  return {
    items,
    when: checkedVersion ? schedule.checkedAt || previous.when : previous.when,
    schedule,
    checkedVersion,
  };
}

function persist(value: Cached) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* The in-memory catalog still works. */
  }
}
const short = (value: string) =>
  value?.length === 40 ? value.slice(0, 9) : value;
const hasUpdate = (item: Item) =>
  item.status === "update" || item.status === "missing";
const managed = (item: Item) =>
  hasUpdate(item) && (!item.optional || !!item.installed);
const states: Record<Item["status"], string> = {
  current: "Up to date",
  update: "Update available",
  missing: "Not installed",
  unpublished: "No release yet",
  error: "Check failed",
  unchecked: "Not checked",
};
export function useUpdates() {
  const [data, setData] = useState<Cached>(cached);
  const [loaded, setLoaded] = useState(false);
  const current = useRef(data);
  const [task, setTask] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState("");
  const [checkError, setCheckError] = useState("");
  const [staged, setStaged] = useState("");
  const [revision, setRevision] = useState(0);
  const [enabled, setEnabled] = useState(
    () => localStorage.getItem("vamphunt:update-checks") !== "off",
  );
  const checkingNow = useRef(false);
  const [parser, setParser] = useState<ParserStatus>();
  const [parserMessage, setParserMessage] = useState("");
  const [parserError, setParserError] = useState("");
  const parserRequest = useRef(0);
  const refreshParser = useCallback(async () => {
    const request = ++parserRequest.current;
    try {
      const status = await invoke<ParserStatus>("vamparser_status");
      if (request === parserRequest.current) {
        setParser(status);
        setParserError("");
        setParserMessage("");
      }
      return status.state === "ready";
    } catch (error) {
      if (request === parserRequest.current) {
        setParser(undefined);
        setParserError(String(error));
      }
      return false;
    }
  }, []);
  useEffect(() => {
    const refresh = () => {
      if (!checkingNow.current) void refreshParser();
    };
    refresh();
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [refreshParser]);
  const installParser = async (method: Method) => {
    if (checkingNow.current) return;
    checkingNow.current = true;
    ++parserRequest.current;
    setTask("vamparser");
    setParserError("");
    setParserMessage("");
    try {
      const source =
        method === "local"
          ? await pickPath({
              title: "Choose Vamparser executable",
              extensions: ["exe"],
            })
          : null;
      if (method === "local" && !source) return;
      const result = await invoke<ParserStatus>("install_vamparser", {
        method,
        source,
      });
      setParser(result);
      setParserMessage(
        result.used_fallback
          ? "The GitHub release was unavailable. Installed and verified the bundled copy."
          : "Vamparser is verified and ready to use. No restart required.",
      );
    } catch (e) {
      await refreshParser();
      setParserError(String(e));
    } finally {
      checkingNow.current = false;
      setTask("");
    }
  };
  const save = useCallback((value: Cached) => {
    current.current = value;
    setData(value);
    persist(value);
  }, []);
  const refreshCatalog = useCallback(async () => {
    if (Date.now() < current.current.schedule.nextCheck) return current.current;
    const result = await invoke<Inventory>("check_updates");
    const value = mergeInventory(result, current.current);
    save(value);
    return value;
  }, [save]);
  const check = useCallback(async () => {
    if (checkingNow.current || Date.now() < current.current.schedule.nextCheck)
      return;
    checkingNow.current = true;
    setTask("check");
    void refreshParser();
    setCheckError("");
    setNotice("");
    setErrors({});
    try {
      await refreshCatalog();
    } catch (e) {
      setCheckError(String(e));
    } finally {
      checkingNow.current = false;
      setTask("");
    }
  }, [refreshCatalog, refreshParser]);
  useEffect(() => {
    let alive = true;
    void invoke<Inventory>("update_inventory")
      .then((result) => {
        if (!alive || checkingNow.current) return;
        const value = mergeInventory(result, current.current);
        current.current = value;
        setData(value);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, []);
  useEffect(() => {
    if (!enabled || !loaded || task || checkError) return;
    const due = autoCheckAt(data.schedule, data.checkedVersion, version);
    if (due === undefined) return;
    // A sleeping computer may wake after the deadline.
    const refresh = () => {
      if (Date.now() >= due) void check();
    };
    const timer = window.setTimeout(
      refresh,
      Math.max(4000, due - Date.now() + 250),
    );
    window.addEventListener("focus", refresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [
    check,
    enabled,
    loaded,
    task,
    checkError,
    data.schedule,
    data.checkedVersion,
  ]);
  const install = async (list: Item[]) => {
    if (checkingNow.current) return;
    checkingNow.current = true;
    let items = data.items;
    const failed: Record<string, string> = {};
    setErrors({});
    setNotice("");
    let successes = 0;
    try {
      if (list.some((item) => item.id === "vamparser")) {
        setTask("vamparser");
        ++parserRequest.current;
        try {
          const result = await invoke<ParserStatus>("install_vamparser", {
            method: "bundled",
            source: null,
          });
          setParser(result);
          setParserError("");
          setParserMessage("Vamparser restored and verified.");
          successes++;
        } catch (e) {
          failed.vamparser = String(e);
          setParserError(String(e));
        }
        list = list.filter((item) => item.id !== "vamparser");
      }
      if (list.some((i) => !i.available)) {
        setTask("check");
        setCheckError("");
        const fresh = await refreshCatalog();
        if (fresh.schedule.limits) return;
        items = fresh.items;
      }
      for (const item of list) {
        const row = items.find((x) => x.id === item.id);
        if (
          !row ||
          !hasUpdate(row) ||
          row.latest !== item.latest ||
          !row.available
        ) {
          failed[item.id] =
            row?.error ||
            "Release changed or a verified package is unavailable. Check the release details.";
          continue;
        }
        setTask(row.id);
        try {
          const note = await invoke<string>("install_update", {
            id: row.id,
            expected: row.latest,
          });
          if (row.id === "vamphunt") setStaged(row.latest);
          else {
            items = items.map((x) =>
              x.id === row.id
                ? { ...x, installed: row.latest, status: "current", note }
                : x,
            );
            save({ ...current.current, items });
            setRevision((v) => v + 1);
          }
          successes++;
        } catch (e) {
          failed[row.id] = String(e);
        }
      }
      setErrors(failed);
      setNotice(
        Object.keys(failed).length
          ? "Some updates need attention. See the affected sources below."
          : successes && !list.some((item) => item.id === "vamphunt")
            ? "Verified downloads complete."
            : "",
      );
    } catch (e) {
      setNotice(String(e));
    } finally {
      checkingNow.current = false;
      setTask("");
    }
  };
  const toggle = () => {
    localStorage.setItem("vamphunt:update-checks", enabled ? "off" : "on");
    setEnabled(!enabled);
  };
  return {
    ...data,
    loaded,
    parser,
    parserError,
    parserMessage,
    installParser,
    refreshParser,
    task,
    errors,
    checkError,
    notice,
    setNotice,
    staged,
    revision,
    check,
    install,
    enabled,
    toggle,
    count:
      data.items.filter(managed).length +
      (parser && parser.state !== "ready" ? 1 : 0),
  };
}
function KevPanel({ revision }: { revision: number }) {
  const [info, setInfo] = useState<Overview>();
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const searchInput = useRef<HTMLInputElement>(null);
  const [scope, setScope] = useState("all");
  const [page, setPage] = useState(0);
  useEffect(() => {
    let alive = true;
    setError("");
    setInfo(undefined);
    invoke<Overview>("kev_overview")
      .then((value) => {
        if (alive) setInfo(value);
      })
      .catch((e) => {
        if (alive) setError(String(e));
      });
    return () => {
      alive = false;
    };
  }, [revision]);
  if (!info) return <p>{error || "Checking local rule references…"}</p>;
  const count = info.rows.filter((v) => v.referenced).length;
  const rows = info.rows.filter(
    (v) =>
      (scope === "all" || (scope === "found") === v.referenced) &&
      (v.id + " " + v.name).toLowerCase().includes(query.toLowerCase()),
  );
  return (
    <div className="kev-catalog">
      <p>
        {info.rows.length.toLocaleString()} known exploited vulnerabilities ·{" "}
        {count} referenced in local rule files · {info.rows.length - count}{" "}
        without an explicit reference
      </p>
      <p>
        References can include comments. They do not guarantee detection or
        establish that this host is vulnerable.
      </p>
      <div className="kev-toolbar">
        <div className="kev-search">
          <Search size={16} aria-hidden="true" />
          <input
            ref={searchInput}
            type="search"
            value={query}
            aria-label="Search KEV"
            placeholder="Search by CVE or product"
            spellCheck={false}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(0);
            }}
          />
          {query && (
            <button
              type="button"
              aria-label="Clear KEV search"
              onClick={() => {
                setQuery("");
                setPage(0);
                searchInput.current?.focus();
              }}
            >
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </div>
        <div
          className="kev-scope"
          role="group"
          aria-label="Local rule references"
        >
          {(["all", "found", "missing"] as const).map((value, i) => (
            <button
              key={value}
              aria-pressed={scope === value}
              onClick={() => {
                setScope(value);
                setPage(0);
              }}
            >
              {["All", "Referenced", "No reference"][i]}
            </button>
          ))}
        </div>
      </div>
      {rows.slice(page * 8, page * 8 + 8).map((v) => (
        <div className="kev-line" key={v.id}>
          <b>{v.id}</b>
          <span>{v.name}</span>
          <span>{v.date}</span>
          <span>{v.referenced ? "Referenced" : "No reference"}</span>
        </div>
      ))}
      <div className="kev-filter">
        {rows.length} entries · Newest first{" "}
        <button disabled={!page} onClick={() => setPage(page - 1)}>
          Previous
        </button>
        <button
          disabled={(page + 1) * 8 >= rows.length}
          onClick={() => setPage(page + 1)}
        >
          Next
        </button>
      </div>
    </div>
  );
}
type LabStatus = {ready:boolean; installed:boolean; bundled:boolean; version:string; message?:string};
function LabSetup({blocked}:{blocked:boolean}){
  const [info,setInfo]=useState<LabStatus>();
  const [working,setWorking]=useState(false);
  const [error,setError]=useState("");
  const [expanded,setExpanded]=useState(false);
  async function check(install=false){
    setWorking(true);setError("");
    try {
      const pack = install ? await pickPath({title:"Select ScriptLab-x64.zip",extensions:["zip"]}) : null;
      if(install&&!pack)return;
      const status=await invoke<LabStatus>("lab_runtime",{pack});
      setInfo(status);
      if(install || status.ready)window.dispatchEvent(new Event("lab-runtime"));
    }catch(e){setError(String(e))}
    finally{setWorking(false)}
  }
  useEffect(()=>{void check()},[]);
  return <section className="up-group parser-setup" aria-label="Script Lab runtime">
    <div className="up-grid up-head"><h2>Script Lab</h2><span>Installed</span><span>Required</span><span>Status</span><span/></div>
    <div className="up-entry"><div className="up-grid">
      <button className="up-name" aria-expanded={expanded} onClick={()=>setExpanded(!expanded)}><ChevronRight size={13}/><span>Isolated runtime</span></button>
      <code>{info?.installed?info.version:"—"}</code><code>{info?.version ?? "—"}</code>
      <span className={"up-state "+(info?.ready?"state-current":"state-update")}>{working?"Verifying":info?.ready?<><CheckCircle2 size={13}/>Verified</>:info?.installed?"Setup required":"Not installed"}</span>
      <button className="up-check" disabled={blocked||working} onClick={()=>void check()}>{info?.ready?"Recheck":"Retry"}</button>
    </div>
    {(expanded||info?.message||error)&&<div className="up-details">
      <p>{error||info?.message||"PowerShell 7.7 · Bash 5.3 · Zsh 5.9 · Python 3.14 · Windows Hypervisor Platform"}</p>
      {info?.bundled ? <p>Included with VampHunt. The offline VM is verified before each run.</p> :
        info && <button className="up-check" disabled={blocked||working} onClick={()=>void check(true)}>Select pack</button>}
    </div>}
    </div>
  </section>
}
export function Updates({
  model,
  blocked,
  onRestart,
  onClose,
}: {
  model: ReturnType<typeof useUpdates>;
  blocked: boolean;
  onRestart: () => void;
  onClose: () => void;
}) {
  const { items, task, staged, errors, notice, enabled, when } = model;
  const { nextCheck, limits } = model.schedule;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    setNow(Date.now());
    if (nextCheck <= Date.now()) return;
    const timer = window.setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= nextCheck) window.clearInterval(timer);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [nextCheck]);
  const wait = countdown(nextCheck, Math.max(now, Date.now()));
  const limited = limits > 0 && !!wait;
  const retry = enabled && limits > 0 && limits <= 3;
  const needsCheck = (item: Item) => !!wait && !item.available;
  const { parser, parserError, parserMessage } = model;
  const needsParser = parser && parser.state !== "ready";
  const [parserExpanded, setParserExpanded] = useState(false);
  const showParserDetails = !!needsParser || parserExpanded || !!parserError;
  const [expanded, setExpanded] = useState("");
  const [filter, setFilter] = useState("All");
  const pending = items.filter(
    (x) => managed(x) && !(staged && x.id === "vamphunt"),
  );
  if (needsParser)
    pending.unshift({
      id: "vamparser",
      name: "Vamparser",
      repo: "nullvamp/Vamparser",
      group: "Application",
      installed: "",
      latest: parser.version,
      status: "missing",
      available: true,
      optional: false,
    });
  const failed = items.filter((i) => i.status === "error").length;
  const disabled = !!task || blocked;
  const groups = Array.from(new Set(items.map((item) => item.group)));
  const summary = () => {
    if (task) {
      const label =
        task === "check"
          ? "Checking…"
          : task === "vamparser"
            ? "Verifying Vamparser…"
            : "Updating…";
      return { tone: "active", label };
    }
    if (model.checkError) return { tone: "error", label: "Check failed" };
    if (limited) return { tone: "update", label: "GitHub rate limit" };
    if (limits)
      return {
        tone: "unchecked",
        label: retry ? "Retry pending" : "Ready to check",
      };
    if (failed)
      return {
        tone: "error",
        label: failed === 1 ? "1 check failed" : failed + " checks failed",
      };
    if (Object.keys(errors).length)
      return { tone: "error", label: "Update failed" };
    if (staged) return { tone: "active", label: "Ready to restart" };
    if (pending.length)
      return {
        tone: "update",
        label:
          pending.length +
          (pending.length === 1 ? " update available" : " updates available"),
      };
    if (parserError) return { tone: "error", label: "Parser check failed" };
    if (!items.length || items.some((i) => i.status === "unchecked"))
      return { tone: "unchecked", label: "Not checked" };
    if (items.some((i) => i.status === "unpublished"))
      return { tone: "unchecked", label: "No pending updates" };
    return { tone: "current", label: "Up to date" };
  };
  const { tone, label } = summary();
  let message = model.checkError || notice;
  if (!message && limited) {
    const saved = items.some((i) => i.latest);
    message =
      (saved ? "Showing saved versions. " : "Installed versions are shown. ") +
      (retry
        ? "VampHunt will retry when the timer ends."
        : "Check again when the timer ends.");
  }
  if (!message && failed)
    message = "Showing last known versions where available. Retry later.";
  if (task) {
    const source = items.find((item) => item.id === task);
    message = source ? "Downloading and verifying " + source.name + "…" : "";
  }
  if (blocked)
    message = "Finish the active job before installing updates or restarting.";
  return (
    <div className="update-view">
      <div className="update-top">
        <div>
          <div className="up-title">
            <h1>Updates</h1>
            <span className={"up-result state-" + tone} role="status">
              {label}
            </span>
          </div>
          <p>
            {when ? (
              <>
                Last checked <UtcTime value={new Date(when).toISOString()} />
              </>
            ) : (
              "Check GitHub for new releases and rule revisions."
            )}
          </p>
        </div>
        <button
          className="up-check"
          disabled={!!task || !model.loaded || !!wait}
          title={
            wait
              ? limited
                ? "GitHub temporarily limited requests from this network."
                : "Saved results are shown. Full checks are available every 15 minutes."
              : "Check for updates"
          }
          onClick={() => void model.check()}
        >
          {wait && task !== "check" ? (
            <>
              <Clock3 size={14} />
              {limited && retry ? "Retry in " : "Check in "}
              {wait}
            </>
          ) : (
            <>
              <RefreshCw
                size={14}
                className={task === "check" ? "scan-spinner" : ""}
              />
              Check for updates
            </>
          )}
        </button>
        <button
          className="up-primary"
          disabled={
            disabled ||
            !model.loaded ||
            !pending.length ||
            pending.some(needsCheck)
          }
          title={
            pending.some(needsCheck)
              ? "Check again after the timer ends to verify these downloads."
              : undefined
          }
          onClick={() => void model.install(pending)}
        >
          <Download size={14} />
          Update all{pending.length ? " (" + pending.length + ")" : ""}
        </button>
        <button
          className="up-close"
          aria-label="Return to workspace"
          title="Return to workspace"
          onClick={onClose}
        >
          <X size={17} />
        </button>
      </div>
      {message && (
        <p className="up-notice" role="status">
          {message}
        </p>
      )}
      {staged && (
        <div className="up-restart">
          <p>Restart to resume your workspace in VampHunt {staged}.</p>
          <button
            className="up-primary"
            disabled={disabled}
            onClick={onRestart}
          >
            <RotateCw size={15} />
            Restart and update
          </button>
        </div>
      )}
      <div className="up-filter">
        {["All", "Updates", "Optional"].map((name) => (
          <button
            key={name}
            aria-pressed={filter === name}
            onClick={() => setFilter(name)}
          >
            {name}
            {name === "Updates" && pending.length > 0 && (
              <span>{pending.length}</span>
            )}
          </button>
        ))}
        <button
          type="button"
          className="up-auto"
          role="switch"
          aria-checked={enabled}
          title="Check for updates every 24 hours while VampHunt is open"
          onClick={model.toggle}
        >
          Auto check
          <span aria-hidden="true" />
        </button>
      </div>
      {filter !== "Updates" && <LabSetup blocked={blocked||!!task}/>}
      {(filter === "All" || (filter === "Updates" && needsParser)) && (
        <section className="up-group parser-setup" aria-label="Vamparser setup">
          <div className="up-grid up-head">
            <h2>Evidence parser</h2>
            <span>Installed</span>
            <span>Required</span>
            <span>Status</span>
            <span />
          </div>
          <div className="up-entry">
            <div className="up-grid">
              <button
                className="up-name"
                aria-expanded={showParserDetails}
                onClick={() => setParserExpanded(!parserExpanded)}
              >
                <ChevronRight size={13} />
                <span>Vamparser</span>
              </button>
              <code>{parser?.state === "ready" ? parser.version : "—"}</code>
              <code>{parser?.version || "—"}</code>
              <span
                className={
                  "up-state " +
                  (needsParser ? "state-update" : parser ? "state-current" : "")
                }
              >
                {task === "vamparser" ? (
                  <>
                    <LoaderCircle size={13} className="scan-spinner" />
                    Verifying
                  </>
                ) : parser?.state === "ready" ? (
                  <>
                    <CheckCircle2 size={13} />
                    Verified
                  </>
                ) : parser?.state === "invalid" ? (
                  "Repair needed"
                ) : parser?.state === "missing" ? (
                  "Not installed"
                ) : parserError ? (
                  "Unavailable"
                ) : (
                  "Checking…"
                )}
              </span>
              {needsParser ? (
                <button
                  className="up-action"
                  disabled={disabled}
                  onClick={() => void model.installParser("bundled")}
                >
                  {parser.state === "invalid" ? "Repair" : "Restore"}
                </button>
              ) : (
                <button
                  className="up-action"
                  disabled={!!task}
                  onClick={() => void model.refreshParser()}
                >
                  Recheck
                </button>
              )}
            </div>
            {showParserDetails && (
              <div className="up-details">
                <p>
                  VampHunt verifies and copies the approved EXE beside
                  VampHunt.exe. Restore works offline. If the GitHub release is
                  missing, Download uses the same bundled copy.
                </p>
                {parser?.path && (
                  <code className="parser-target">{parser.path}</code>
                )}
                <div className="parser-actions">
                  <button
                    disabled={disabled}
                    onClick={() => void model.installParser("download")}
                  >
                    <Download size={14} />
                    Download from GitHub
                  </button>
                  <button
                    disabled={disabled}
                    onClick={() => void model.installParser("local")}
                  >
                    <FolderOpen size={14} />
                    Choose local EXE
                  </button>
                  {needsParser && (
                    <button
                      disabled={!!task}
                      onClick={() => void model.refreshParser()}
                    >
                      Recheck
                    </button>
                  )}
                </div>
              </div>
            )}
            {parserError && (
              <div className="up-problem" role="alert">
                {parserError}
              </div>
            )}
            {parserMessage && (
              <div className="parser-confirmed" role="status">
                {parserMessage}
              </div>
            )}
          </div>
        </section>
      )}
      {groups.map((group) => {
        const rows = items.filter(
          (x) =>
            x.group === group &&
            (filter === "All" ||
              (filter === "Optional"
                ? x.optional
                : managed(x) || x.status === "error")),
        );
        if (!rows.length) return null;
        return (
          <section className="up-group" key={group}>
            <div className="up-grid up-head">
              <h2>{group}</h2>
              <span>Installed</span>
              <span>Latest</span>
              <span>Status</span>
              <span />
            </div>
            {rows.map((row) => {
              const open = expanded === row.id;
              const ready = staged && row.id === "vamphunt";
              const launch = () => {
                void invoke("show_release", { id: row.id }).catch((e) =>
                  model.setNotice(String(e)),
                );
              };
              return (
                <div className="up-entry" key={row.id}>
                  <div className="up-grid">
                    <button
                      className="up-name"
                      aria-expanded={open}
                      onClick={() => setExpanded(open ? "" : row.id)}
                    >
                      <ChevronRight size={13} />
                      <span>
                        {row.name}
                        {row.optional && !row.installed && (
                          <small>Optional</small>
                        )}
                      </span>
                    </button>
                    <code title={row.installed}>
                      {short(row.installed) || "—"}
                    </code>
                    <code title={row.latest}>{short(row.latest) || "—"}</code>
                    <span
                      className={
                        "up-state state-" +
                        (errors[row.id]
                          ? "error"
                          : ready
                            ? "current"
                            : row.status)
                      }
                    >
                      {task === "check" || task === row.id ? (
                        <>
                          <LoaderCircle size={13} className="scan-spinner" />
                          {task === "check" ? "Checking…" : "Verifying"}
                        </>
                      ) : ready ? (
                        "Ready to restart"
                      ) : errors[row.id] ? (
                        "Failed"
                      ) : (
                        <>
                          {row.status === "current" ? (
                            <CheckCircle2 size={13} />
                          ) : (
                            <i />
                          )}
                          {states[row.status]}
                        </>
                      )}
                    </span>
                    {hasUpdate(row) && !ready ? (
                      <button
                        className="up-action"
                        disabled={disabled || !model.loaded || needsCheck(row)}
                        title={
                          needsCheck(row)
                            ? "Check again after the timer ends to verify this download."
                            : undefined
                        }
                        onClick={() => void model.install([row])}
                      >
                        {row.id === "vamphunt"
                          ? "Download"
                          : row.installed
                            ? "Update"
                            : "Install"}
                      </button>
                    ) : (
                      <button
                        title="View on GitHub"
                        aria-label={"View " + row.name + " on GitHub"}
                        className="up-link"
                        onClick={launch}
                      >
                        <ExternalLink size={14} />
                      </button>
                    )}
                  </div>
                  {(errors[row.id] || row.error) && (
                    <div className="up-problem">
                      {errors[row.id] || row.error}
                    </div>
                  )}
                  {open && (
                    <div className="up-details">
                      <button className="up-repo" onClick={launch}>
                        {row.repo}
                        <ExternalLink size={13} />
                      </button>{" "}
                      {row.date && <UtcTime value={row.date} />}
                      {row.note && <p>{row.note}</p>}
                      {row.notes && (
                        <pre>
                          {row.id === "vamphunt"
                            ? releaseText(row.notes)
                            : row.notes}
                        </pre>
                      )}
                      {row.id === "vamphunt" && (
                        <p>
                          Only signed stable releases can replace the
                          executable. Restart is always manual.
                        </p>
                      )}
                      {row.id === "sigma-core" && (
                        <p>
                          Reference pack. Event scans use Hayabusa’s compatible
                          Sigma rules.
                        </p>
                      )}
                      {row.id === "kev" && row.installed && (
                        <KevPanel revision={model.revision} />
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </section>
        );
      })}
      {filter === "Updates" && !model.count && !failed && (
        <p>No updates to show.</p>
      )}
      <p className="up-foot">
        Checks contact public GitHub repositories. Case and evidence data stay
        local. Optional sources are included in Update all only after
        installation.
      </p>
    </div>
  );
}
