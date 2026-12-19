import { useLayoutEffect, useRef } from "react";
import {
  BriefcaseBusiness,
  Check,
  ChevronRight,
  FileText,
  FolderSearch,
  LoaderCircle,
  LockKeyhole,
  Network,
  Workflow,
} from "lucide-react";
import type { Stage, View } from "./workflow";
import "./WorkflowNav.css";

const stages = [
  { id: "case", label: "Case", icon: BriefcaseBusiness, requires: "" },
  {
    id: "evidence",
    label: "Evidence",
    icon: FolderSearch,
    requires: "Open a case",
  },
  {
    id: "jobs",
    label: "Parser jobs",
    icon: Workflow,
    requires: "Validate evidence",
  },
  {
    id: "connections",
    label: "Connections",
    icon: Network,
    requires: "Finish parsing",
  },
  {
    id: "report",
    label: "Report",
    icon: FileText,
    requires: "Find relationships",
  },
] as const;

type WorkflowNavProps = {
  selected: View;
  completed: Record<Stage, boolean>;
  running: boolean;
  parserMessage?: string;
  validating: boolean;
  onSelect: (stage: Stage) => void;
};

export function WorkflowNav({
  selected,
  completed,
  running,
  parserMessage,
  validating,
  onSelect,
}: WorkflowNavProps) {
  const nextIndex = stages.findIndex(({ id }) => !completed[id]);
  const count = nextIndex < 0 ? stages.length : nextIndex;
  const reached = Math.min(count, stages.length - 1);
  const previous = useRef(reached);
  const pulse = useRef<HTMLSpanElement>(null);
  const position = (step: number) => `${(step / (stages.length - 1)) * 100}%`;

  useLayoutEffect(() => {
    const from = previous.current;
    previous.current = reached;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (from >= reached || motion.matches) return;
    const travel = pulse.current?.animate(
      [
        { top: position(from), opacity: 0 },
        { opacity: 1, offset: 0.24 },
        { opacity: 1, offset: 0.76 },
        { top: position(reached), opacity: 0 },
      ],
      { duration: 620, easing: "ease-in-out" },
    );
    const cancel = () => travel?.cancel();
    motion.addEventListener("change", cancel);
    return () => {
      motion.removeEventListener("change", cancel);
      cancel();
    };
  }, [reached]);

  return (
    <section className="workflow" aria-label="Case flow">
      <div className="nav-section-label">
        Case flow
        <span className="workflow-count" aria-live="polite">
          {count} / {stages.length}{" "}
          <span className="workflow-sr">steps complete</span>
        </span>
      </div>
      <div className="workflow-track">
        <ol className="workflow-list">
          {stages.map(({ id, label, icon: Icon, requires }, index) => {
            const done = index < count;
            const locked = index > count;
            const loading = id === "jobs" && running;
            const checking = id === "evidence" && validating;
            const next = index === count && !loading && !checking;
            const status = locked
              ? requires
              : loading
                ? "Running…"
                : checking
                  ? "Validating…"
                  : done
                    ? "Complete"
                    : id === "jobs" && parserMessage
                      ? parserMessage
                      : "Ready";
            return (
              <li key={id} className="workflow-step">
                <span
                  className="workflow-node"
                  aria-hidden="true"
                  data-state={done ? "done" : locked ? "locked" : "ready"}
                >
                  {done && <Check size={10} strokeWidth={3} />}
                </span>
                <button
                  className="workflow-card"
                  type="button"
                  aria-current={selected === id ? "page" : undefined}
                  disabled={locked}
                  data-next={next || undefined}
                  aria-busy={loading || checking}
                  onClick={() => onSelect(id)}
                >
                  <Icon
                    className="workflow-icon"
                    size={18}
                    strokeWidth={1.7}
                    aria-hidden="true"
                  />
                  <span className="workflow-copy">
                    <strong>{label}</strong>
                    <span>{status}</span>
                  </span>
                  {locked ? (
                    <LockKeyhole size={13} aria-hidden="true" />
                  ) : loading || checking ? (
                    <LoaderCircle
                      className="workflow-loader"
                      size={16}
                      aria-hidden="true"
                    />
                  ) : (
                    selected === id && (
                      <ChevronRight size={15} aria-hidden="true" />
                    )
                  )}
                </button>
              </li>
            );
          })}
        </ol>
        <div className="workflow-rail" aria-hidden="true">
          <span
            className="workflow-fill"
            style={{ transform: `scaleY(${reached / (stages.length - 1)})` }}
          />
          <span className="workflow-pulse" ref={pulse} />
        </div>
      </div>
    </section>
  );
}
