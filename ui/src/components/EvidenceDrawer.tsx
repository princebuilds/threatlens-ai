import { useEffect, useRef } from "react";
import type { EvidenceRecord } from "../types";
import { TacticalButton } from "./TacticalButton";

interface EvidenceDrawerProps {
  eventId: string | null;
  record: EvidenceRecord | null;
  loading: boolean;
  error: string | null;
  onClose: () => void;
}

export function EvidenceDrawer({
  eventId,
  record,
  loading,
  error,
  onClose,
}: EvidenceDrawerProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pressedOutsideRef = useRef(false);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (eventId && !dialog.open) {
      dialog.showModal();
    } else if (!eventId && dialog.open) {
      dialog.close();
    }
  }, [eventId]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;

    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return (
        e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom
      );
    };
    const onDown = (e: PointerEvent) => {
      pressedOutsideRef.current = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutsideRef.current && isOutside(e)) {
        dialog.close();
      }
      pressedOutsideRef.current = false;
    };
    dialog.addEventListener("pointerdown", onDown);
    dialog.addEventListener("pointerup", onUp);
    return () => {
      dialog.removeEventListener("pointerdown", onDown);
      dialog.removeEventListener("pointerup", onUp);
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      className="tl-drawer"
      aria-labelledby="evidence-drawer-title"
      {...({ closedby: "any" } as Record<string, string>)}
      onClose={onClose}
    >
      <div className="tl-stack">
        <div className="tl-between">
          <div>
            <div className="tl-mono-label">Untrusted evidence inspector</div>
            <h1 id="evidence-drawer-title" className="tl-h2">
              {eventId ? `Evidence ${eventId}` : "Evidence"}
            </h1>
          </div>
          <TacticalButton onClick={() => dialogRef.current?.close()} aria-label="Close evidence drawer">
            Close
          </TacticalButton>
        </div>

        <p className="tl-muted">
          Attacker-controlled strings below are rendered strictly as plain text and never
          executed or interpreted as HTML.
        </p>

        {loading ? <p className="tl-mono-label">Loading event evidence...</p> : null}
        {error ? (
          <div role="alert" className="tl-badge tl-badge-red">
            {error}
          </div>
        ) : null}

        {record ? (
          <div className="tl-stack">
            <div>
              <div className="tl-mono-label">Metadata</div>
              <pre className="tl-code-block">
                {JSON.stringify(
                  {
                    event_id: record.normalized.event_id,
                    session_id: record.normalized.session_id,
                    sensor_id: record.normalized.sensor_id,
                    source_ip: record.normalized.source_ip,
                    timestamp_utc: record.normalized.timestamp_utc,
                    event_type: record.normalized.event_type,
                    raw_event_ref: record.normalized.raw_event_ref,
                  },
                  null,
                  2
                )}
              </pre>
            </div>

            <div>
              <div className="tl-mono-label">Normalized fields (passwords redacted)</div>
              <pre className="tl-code-block">
                {JSON.stringify(
                  Object.fromEntries(
                    Object.entries(record.normalized.fields).filter(([k]) => k !== "password")
                  ),
                  null,
                  2
                )}
              </pre>
            </div>

            <div>
              <div className="tl-mono-label">Untouched raw Cowrie JSON line</div>
              <pre className="tl-code-block">{record.raw ?? "(raw line unavailable)"}</pre>
            </div>
          </div>
        ) : null}
      </div>
    </dialog>
  );
}
