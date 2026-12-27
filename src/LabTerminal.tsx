import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Eraser, LoaderCircle, RotateCcw, Square } from "lucide-react";
import { LabEditor } from "./LabEditor";
import { commandHint, type Data, type Language, type Run } from "./labModel";
import { type CompletionContext } from "@codemirror/autocomplete";
import { type FileQuery, type PathItem, pathRequest, consoleText, promptFor, type Mount } from "./labPaths";

type Turn = {
  input: string;
  prompt: string;
  output?: string;
  problem?: string;
  notice?: string;
};
type Props = {
  execute: (code: string, session: string) => Promise<{ result: Data | null; entry: Run } | undefined>;
  files: (query: FileQuery) => Promise<PathItem[]>;
  language: Language;
  mount: Mount;
  active: boolean;
  busy: boolean;
  running: boolean;
  stop: () => void;
  blocked: boolean;
  elapsed: number;
};
export function LabTerminal({
  execute,
  files,
  language,
  mount,
  active,
  busy,
  running,
  stop,
  blocked,
  elapsed,
}: Props) {
  const [session, setSession] = useState(() => crypto.randomUUID());
  const parts = mount.start ?? [];
  const reserved = /^(bin|sbin|usr|lib|lib64|dev|proc|sys|run|work|evidence)$/;
  const first =
    language === "powershell"
      ? mount.drive + ":\\" + parts.join("\\")
      : reserved.test(parts[0] ?? "")
        ? ["/evidence", mount.root, ...parts].filter(Boolean).join("/")
        : "/" + parts.join("/");
  const [cwd, setCwd] = useState(first);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState("");
  const [revision, resetEditor] = useState(0);
  const previous = useRef<string[]>([]);
  const offset = useRef(0);
  const scratch = useRef("");
  const log = useRef<HTMLDivElement>(null);
  const prompt = promptFor(language, cwd);
  const hint = commandHint(language, input);
  useEffect(
    () => () => {
      void invoke("close_terminal", { session }).catch(() => {});
    },
    [session],
  );
  useEffect(() => {
    const el = log.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [turns, active]);
  async function paths(ctx: CompletionContext) {
    if (!ctx.explicit || blocked || running) return null;
    const line = ctx.state.sliceDoc(ctx.state.doc.lineAt(ctx.pos).from, ctx.pos);
    const match = pathRequest(line, cwd, language, mount);
    if (!match) return null;
    const entries = await files(match.query).catch(() => []);
    const options = entries.flatMap(match.option);
    if (ctx.aborted || !options.length) return null;
    return { from: ctx.pos - match.length, options, filter: false };
  }
  useEffect(() => {
    if (!turns.at(-1)?.prompt || running) return;
    const timer = window.setTimeout(
      () => {
        setTurns((old) => [...old, { prompt: "", input: "Session closed after 30 minutes of inactivity." }]);
        setSession(crypto.randomUUID());
        setCwd(first);
      },
      30 * 60 * 1000,
    );
    return () => window.clearTimeout(timer);
  }, [turns, running, first]);
  function move(delta: number) {
    if (offset.current === previous.current.length) scratch.current = input;
    offset.current = Math.max(0, Math.min(previous.current.length, offset.current + delta));
    return previous.current[offset.current] ?? scratch.current;
  }
  function empty() {
    setInput("");
    resetEditor((n) => n + 1);
    offset.current = previous.current.length;
    scratch.current = "";
  }
  function reset() {
    setSession(crypto.randomUUID());
    setCwd(first);
    empty();
  }
  async function submit() {
    if (busy || running || blocked || !input.trim()) return;
    const cmd = input;
    if (previous.current.at(-1) !== cmd) previous.current = [...previous.current.slice(-99), cmd];
    empty();
    if (/^(clear|cls|clear-host)$/i.test(cmd.trim())) {
      setTurns([]);
      return;
    }
    const turn = { input: cmd, prompt };
    setTurns((old) => [...old.slice(-49), turn]);
    const reply = await execute(cmd, session);
    const result = reply?.result;
    const ended = !result || result.ended;
    if (ended) reset();
    else if (result.cwd) setCwd(consoleText([[result.cwd]]));
    const text = consoleText(result?.rows ?? []);
    const notice = [
      result?.diagnostics,
      result?.time_notice,
      result?.skipped ? result.skipped + " unreadable entries" : "",
      result?.excluded ? result.excluded + " excluded entries" : "",
      result?.access_log,
      result?.access_error,
      reply?.entry.save_error && "Run history could not be saved.",
      result?.more || text.length > 120000
        ? "Output clipped. Use the editor to filter or export results."
        : "",
      ended ? "Session closed. The next command starts a fresh shell." : "",
    ]
      .filter(Boolean)
      .join("\n");
    setTurns((old) =>
      old.map((row) =>
        row === turn ? { ...turn, output: text.slice(0, 120000), problem: reply?.entry.error, notice } : row,
      ),
    );
  }
  return (
    <div className="sl-terminal">
      <div className="sl-terminal-log" ref={log} role="log" aria-label="Terminal output">
        {turns.map((turn, i) => (
          <div key={i} className="sl-turn">
            <pre>
              <span>{turn.prompt}</span> {turn.input}
            </pre>
            {turn.output && <pre>{turn.output}</pre>}
            {turn.problem && <pre className="sl-error">{turn.problem}</pre>}
            {turn.notice && <pre className="sl-amber">{turn.notice}</pre>}
          </div>
        ))}
        {running && (
          <div className="sl-line-wait">
            <LoaderCircle className="scan-spinner" />
            {turns.length === 1 && elapsed < 6 ? "Starting isolated shell" : "Running"} · {elapsed}s
          </div>
        )}
      </div>
      {hint && <div className="sl-command-hint">{hint}</div>}
      <div className="sl-command">
        <span className="sl-prompt" title={prompt}>
          {prompt}
        </span>
        <LabEditor
          key={revision}
          language={language}
          initial=""
          onEdit={setInput}
          visible={active}
          console={{
            paths,
            history: move,
            clear: () => {
              if (!running) setTurns([]);
            },
            interrupt: () => (running ? stop() : empty()),
            busy: running,
          }}
          run={() => void submit()}
        />
        {running ? (
          <button className="sl-stop" onClick={stop}>
            <Square />
            Stop
          </button>
        ) : (
          <button
            className="sl-run"
            disabled={blocked || busy || !input.trim()}
            onClick={() => void submit()}
          >
            Run <kbd>↵</kbd>
          </button>
        )}
      </div>
      <div className="sl-status">
        <button title="Clear screen (Ctrl+L)" disabled={running} onClick={() => setTurns([])}>
          <Eraser />
          Clear
        </button>
        <button
          title="Discard variables and return to the root"
          disabled={running}
          onClick={() => {
            reset();
            setTurns([]);
          }}
        >
          <RotateCcw />
          Reset session
        </button>
        <span className="sl-space" />
        <span>↑ ↓ History · Tab Complete · Shift+Enter New line</span>
      </div>
    </div>
  );
}
