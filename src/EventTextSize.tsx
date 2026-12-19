import type { CSSProperties } from "react";
import { Minus, Plus, RotateCcw } from "lucide-react";

export const eventTextSizes = [12, 13, 14, 15, 16, 18];
export const defaultEventTextSize = 14;

type Props = {
  value: number;
  onChange: (size: number) => void;
};

export function EventTextSize({ value, onChange }: Props) {
  // The last step goes from 16 to 18 px. Each preset gets the same space.
  const index = eventTextSizes.indexOf(value);
  const last = eventTextSizes.length - 1;
  const resetLabel = `Reset event text size to ${defaultEventTextSize} px`;
  return (
    <div className="event-text-size" role="group" aria-label="Text size controls">
      <button
        type="button"
        className="text-size-step"
        aria-label="Decrease event text size"
        title="Decrease event text size"
        disabled={index === 0}
        onClick={() => onChange(eventTextSizes[index - 1])}
      >
        A<Minus size={10} strokeWidth={2.5} aria-hidden="true" />
      </button>
      <div className="text-size-scale">
        <div
          className="text-size-track"
          style={{ "--fill": `${(index / last) * 100}%` } as CSSProperties}
          aria-hidden="true"
        >
          {eventTextSizes.map((size) => (
            <i key={size} className={size <= value ? "filled" : undefined} />
          ))}
        </div>
        <input
          type="range"
          aria-label="Event text size"
          aria-valuetext={`${value} px`}
          min={0}
          max={last}
          step={1}
          value={index}
          onChange={(event) => onChange(eventTextSizes[event.currentTarget.valueAsNumber])}
        />
      </div>
      <button
        type="button"
        className="text-size-step text-size-up"
        aria-label="Increase event text size"
        title="Increase event text size"
        disabled={index === last}
        onClick={() => onChange(eventTextSizes[index + 1])}
      >
        A<Plus size={11} strokeWidth={2.5} aria-hidden="true" />
      </button>
      <button
        type="button"
        className="text-size-reset"
        aria-label={resetLabel}
        title={resetLabel}
        onClick={() => onChange(defaultEventTextSize)}
      >
        {value} <span>px</span>
        <RotateCcw size={13} aria-hidden="true" />
      </button>
    </div>
  );
}
