import type { CSSProperties } from "react";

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
  const fill = `${(index / last) * 100}%`;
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
        A
      </button>
      <input
        className="text-size-scale"
        type="range"
        aria-label="Event text size"
        aria-valuetext={`${value} px`}
        min={0}
        max={last}
        step={1}
        value={index}
        style={{ "--fill": fill } as CSSProperties}
        onChange={(event) => onChange(eventTextSizes[event.currentTarget.valueAsNumber])}
      />
      <button
        type="button"
        className="text-size-step text-size-up"
        aria-label="Increase event text size"
        title="Increase event text size"
        disabled={index === last}
        onClick={() => onChange(eventTextSizes[index + 1])}
      >
        A
      </button>
      <button
        type="button"
        className="text-size-reset"
        aria-label={resetLabel}
        title={resetLabel}
        onClick={() => onChange(defaultEventTextSize)}
      >
        {value} <span>px</span>
      </button>
    </div>
  );
}
