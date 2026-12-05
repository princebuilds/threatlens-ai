import { useId, useState } from "react";

interface HelpPopoverProps {
  topic: string;
  text: string;
}

const SUPPORTS_NATIVE_POPOVER =
  typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");

export function HelpPopover({ topic, text }: HelpPopoverProps) {
  const id = useId();
  const [fallbackOpen, setFallbackOpen] = useState(false);

  if (!SUPPORTS_NATIVE_POPOVER) {
    return (
      <span className="tl-help-wrap">
        <button
          type="button"
          className="tl-help-btn"
          aria-expanded={fallbackOpen}
          aria-controls={id}
          aria-label={`Help: ${topic}`}
          onClick={() => setFallbackOpen((prev) => !prev)}
        >
          ?
        </button>
        {fallbackOpen ? (
          <div id={id} role="region" aria-label={`${topic} help`} className="tl-popover-card">
            <div className="tl-between">
              <strong className="tl-mono-label">{topic}</strong>
              <button type="button" className="tl-btn" onClick={() => setFallbackOpen(false)}>
                Close
              </button>
            </div>
            <p className="tl-muted">{text}</p>
          </div>
        ) : null}
      </span>
    );
  }

  return (
    <span className="tl-help-wrap">
      <button
        type="button"
        className="tl-help-btn"
        popoverTarget={id}
        popoverTargetAction="toggle"
        aria-label={`Help: ${topic}`}
      >
        ?
      </button>
      <div
        id={id}
        {...({ popover: "auto" } as Record<string, string>)}
        className="tl-popover-card"
      >
        <div className="tl-mono-label">{topic}</div>
        <p className="tl-muted">{text}</p>
      </div>
    </span>
  );
}
