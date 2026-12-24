import { useId, type ReactNode } from "react";
import { CircleAlert, CircleCheck, Info, LoaderCircle, TriangleAlert, X, type LucideIcon } from "lucide-react";
import "./Feedback.css";

const tones = {
  info: { icon: Info, label: "Information" },
  progress: { icon: LoaderCircle, label: "In progress" },
  success: { icon: CircleCheck, label: "Success" },
  warning: { icon: TriangleAlert, label: "Warning" },
  error: { icon: CircleAlert, label: "Error" },
};
export type Tone = keyof typeof tones;
export type Notice = { tone: Tone; text: string };

export function Feedback({ tone, children, onDismiss, compact = false }: {
  tone: Tone;
  children: ReactNode;
  onDismiss?: () => void;
  compact?: boolean;
}) {
  const { icon: Icon, label } = tones[tone];
  return (
    <div className={"vh-feedback" + (compact ? " compact" : "")} data-tone={tone}>
      <Icon size={16} aria-hidden="true" className={tone === "progress" ? "scan-spinner" : undefined} />
      <div role={tone === "error" ? "alert" : "status"} aria-atomic="true">
        <span className="feedback-label">{label}. </span>{children}
      </div>
      {onDismiss && <button type="button" aria-label="Dismiss message" onClick={onDismiss}><X size={14} /></button>}
    </div>
  );
}

export function OptionSwitch({ label, children, icon: Icon, checked, onChange, disabled }: {
  label: string;
  children: ReactNode;
  icon: LucideIcon;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <label className="vh-option">
      <Icon size={17} aria-hidden="true" />
      <span><strong id={id}>{label}</strong><span id={id + "-hint"}>{children}</span></span>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled}
        aria-labelledby={id} aria-describedby={id + "-hint"} onChange={event => onChange(event.target.checked)} />
      <span className="vh-track" aria-hidden="true" />
    </label>
  );
}
