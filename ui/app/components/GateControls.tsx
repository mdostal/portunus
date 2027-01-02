"use client";

import { useState } from "react";
import type { ApprovalStatus, PortunusReference } from "../types";
import { TTL_CHOICES, approve, approveRequest, describeApproval, setGate, setState } from "../actions";

// The human-only controls the CLI had and the UI did not (GH #257): turn the
// approval gate on/off, approve a gated reference for a time box, and enable
// a dropped value. Each one shells out to the same `portunus` command a
// human would type (gate / approve / state), audited there.
//
// The gate is honour-system against an agent running as the same OS user;
// these buttons make the human path the easy one.
export default function GateControls({
  reference,
  status,
  onChanged,
  compact = false,
}: {
  reference: PortunusReference;
  status?: ApprovalStatus;
  onChanged: () => void;
  compact?: boolean;
}) {
  const [ttl, setTtl] = useState("1h");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const gated = reference.approval === "required";
  // Once an authenticator is enrolled, `portunus approve` and `gate --off`
  // refuse without its current code (GH #251), so ask for it here.
  const needsCode = !!status?.factor_required;
  const codeReady = !needsCode || /^\d{6}$/.test(code);
  const request = status?.request || null;

  async function run(fn: () => Promise<string>) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg(`✓ ${await fn()}`);
      setCode("");
      onChanged();
    } catch (err) {
      setMsg(`✗ ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={`gate-controls ${compact ? "compact" : ""}`} data-testid="gate-controls">
      {!compact && <span className="k">Access</span>}

      {reference.state === "dropped" && (
        <div className="gate-row">
          <span className="gate-note">
            Stored but <strong>not injectable</strong> until enabled.
          </span>
          <button
            className="btn solid"
            disabled={busy}
            onClick={() => run(() => setState(reference.name, "enabled"))}
          >
            Enable
          </button>
        </div>
      )}

      {!compact && (
        <div className="gate-row">
          <span className="gate-note">
            {gated ? "🔒 Approval gate is ON" : "Approval gate is off"}
          </span>
          <button
            className="btn quiet"
            disabled={busy || (gated && !codeReady)}
            onClick={() => run(() => setGate(reference.name, !gated, code))}
          >
            {gated ? "Remove gate" : "Require approval"}
          </button>
        </div>
      )}

      {gated && (
        <>
          {status?.approved ? (
            <span className="gate-note gate-approved-text">🔓 {describeApproval(status)}</span>
          ) : status?.pending ? (
            <span className="gate-note gate-pending-text">⏳ An access is waiting on your approval.</span>
          ) : (
            <span className="gate-note">No live approval.</span>
          )}
          {request && (
            <div className="gate-request" data-testid="approval-request">
              <span className="gate-note">
                <strong>{request.view?.question || request.summary}</strong>
                {request.view && <> &quot;{request.view.claims.reason}&quot;</>} · expires in{" "}
                {Math.max(1, Math.round(request.expires_in_seconds / 60))}m
              </span>
              <a className="link-btn" href={`?request=${request.id}`}>
                Why, and for whom
              </a>
              <button
                className="btn solid"
                disabled={busy || !codeReady}
                onClick={() => run(() => approveRequest(reference.name, request.id, request.view?.item_hash || "", code))}
              >
                Approve this request
              </button>
              <span className="gate-note">One use, by {request.requester}, within 10 minutes.</span>
            </div>
          )}
          {needsCode && (
            <div className="gate-row">
              <input
                className="field gate-code"
                aria-label="authenticator code"
                placeholder="authenticator code"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                disabled={busy}
                // No maxLength: a pasted "123 456" must keep all six digits.
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              />
              <span className="gate-note">Approving or removing the gate needs the 6-digit code from your authenticator.</span>
            </div>
          )}
          <div className="gate-row">
            <select
              className="field"
              aria-label="approval duration"
              value={ttl}
              disabled={busy}
              onChange={(e) => setTtl(e.target.value)}
            >
              {TTL_CHOICES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
            <button
              className="btn solid"
              disabled={busy || !codeReady}
              onClick={() => run(() => approve(reference.name, ttl, code))}
            >
              {status?.approved ? "Extend" : request ? "Approve for a time box" : "Approve"}
            </button>
          </div>
        </>
      )}

      {msg && <p className="inline-status">{msg}</p>}
    </section>
  );
}
