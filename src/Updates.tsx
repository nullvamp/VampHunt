import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  ChevronRight,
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
import { checkDue, releaseText } from "./release";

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
type Cached = { when: number; items: Item[] };
const key = "vamphunt:updates:v1";
function cached(): Cached {
  try {
    const data = JSON.parse(localStorage.getItem(key) || "null");
    if (
      Array.isArray(data?.items) &&
      Number.isFinite(data.when) &&
      Number.isFinite(new Date(data.when).getTime())
    )
      return data;
  } catch {
    /* A read-only WebView can still check manually. */
  }
  return { when: 0, items: [] };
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
let checking: Promise<Item[]> | undefined;
export function useUpdates() {
  const [data, setData] = useState<Cached>(cached);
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
          ? await open({
              title: "Choose Vamparser executable",
              filters: [{ name: "Vamparser", extensions: ["exe"] }],
              directory: false,
              multiple: false,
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
  const save = (items: Item[], when: number) => {
    const value = { items, when };
    setData(value);
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {
      /* Keep in memory. */
    }
  };
  const check = useCallback(async () => {
    if (checkingNow.current) return;
    checkingNow.current = true;
    setTask("check");
    void refreshParser();
    setCheckError("");
    setNotice("");
    setErrors({});
    try {
      checking ??= invoke<Item[]>("check_updates").finally(() => {
        checking = undefined;
      });
      const fresh = await checking;
      if (!Array.isArray(fresh)) throw new Error("Update catalog unavailable.");
      const previous = cached().items;
      const items = fresh.map((row) => {
        const prior = previous.find((old) => row.id === old.id);
        if (row.status === "error" && prior?.latest)
          return {
            ...row,
            latest: prior.latest,
            date: prior.date,
            notes: prior.notes,
          };
        return row;
      });
      save(items, Date.now());
    } catch (e) {
      setCheckError(String(e));
    } finally {
      checkingNow.current = false;
      setTask("");
    }
  }, []);
  useEffect(() => {
    let alive = true;
    void invoke<Item[]>("update_inventory")
      .then((rows) => {
        if (!alive || !Array.isArray(rows) || checkingNow.current) return;
        const saved = cached();
        setData({
          when: saved.when,
          items: rows.map((row) => {
            const prior = saved.items.find((item) => item.id === row.id);
            return prior?.installed === row.installed
              ? { ...prior, available: row.available }
              : row;
          }),
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  useEffect(() => {
    if (!enabled) return;
    const refresh = () => {
      if (checkingNow.current) return;
      const last = cached();
      const app = last.items.find((row) => row.id === "vamphunt");
      if (checkDue(last.when, app?.installed, version)) void check();
    };
    const timer = window.setTimeout(refresh, 4000);
    const interval = window.setInterval(refresh, 3600000);
    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, [check, enabled]);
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
        const fresh = await invoke<Item[]>("check_updates");
        if (!Array.isArray(fresh)) throw new Error("Check failed.");
        setCheckError("");
        items = fresh;
        save(items, Date.now());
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
            save(items, Date.now());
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
    if (parserError)
      return { tone: "error", label: "Parser check failed" };
    if (!items.length || items.some((i) => i.status === "unchecked"))
      return { tone: "unchecked", label: "Not checked" };
    if (items.some((i) => i.status === "unpublished"))
      return { tone: "unchecked", label: "No pending updates" };
    return { tone: "current", label: "Up to date" };
  };
  const { tone, label } = summary();
  let message = model.checkError || notice;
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
        <button disabled={!!task} onClick={() => void model.check()}>
          <RefreshCw
            size={14}
            className={task === "check" ? "scan-spinner" : ""}
          />
          Check for updates
        </button>
        <button
          className="up-primary"
          disabled={disabled || !pending.length}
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
          <button className="up-primary" disabled={disabled} onClick={onRestart}>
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
                        disabled={disabled}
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
