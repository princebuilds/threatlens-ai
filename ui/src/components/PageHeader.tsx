import { TacticalButton } from "./TacticalButton";

interface PageHeaderProps {
  eyebrow: string;
  title: string;
  purpose: string;
  nextLabel?: string;
  onNext?: () => void;
  action?: React.ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  purpose,
  nextLabel,
  onNext,
  action,
}: PageHeaderProps) {
  return (
    <div className="tl-between">
      <div className="tl-stack tl-stack-tight">
        <div className="tl-mono-label">{eyebrow}</div>
        <h1 className="tl-h1">{title}</h1>
        <p className="tl-muted">{purpose}</p>
        {nextLabel && onNext ? (
          <div className="tl-row">
            <span className="tl-mono-label">Next:</span>
            <button type="button" className="tl-link-btn" onClick={onNext}>
              {nextLabel} →
            </button>
          </div>
        ) : null}
      </div>
      {action ? <div className="tl-row">{action}</div> : null}
    </div>
  );
}

export function EmptyStatePanel({
  busy,
  onLoadSynthetic,
  onOpenGuide,
}: {
  busy: boolean;
  onLoadSynthetic: () => void;
  onOpenGuide: () => void;
}) {
  return (
    <section className="tl-panel tl-stack">
      <h2 className="tl-h2">No data yet.</h2>
      <p className="tl-muted">
        Load the built-in SYNTHETIC Cowrie fixture to try ThreatLens safely offline, or open the
        five-step Guide.
      </p>
      <div className="tl-row">
        <TacticalButton variant="primary" pixelTrail disabled={busy} onClick={onLoadSynthetic}>
          Load synthetic demo
        </TacticalButton>
        <TacticalButton onClick={onOpenGuide}>Open Guide</TacticalButton>
      </div>
    </section>
  );
}

export function SkeletonRows({ count = 3 }: { count?: number }) {
  return (
    <div className="tl-stack" aria-busy="true" aria-label="Loading content">
      {Array.from({ length: count }, (_, idx) => (
        <div key={idx} className="tl-panel tl-skeleton-row">
          <div className="tl-skeleton-bar" style={{ width: "32%" }} />
          <div className="tl-skeleton-bar" style={{ width: "78%" }} />
        </div>
      ))}
    </div>
  );
}
