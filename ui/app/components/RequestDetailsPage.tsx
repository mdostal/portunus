"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { RequestDetails } from "../types";
import { answerRequest } from "../actions";

// The details page behind the link in every approval prompt, ?request=<id>
// (GH #345). It shows the same rows as the prompt, plus what a prompt has no
// room for: earlier requests under the same name and the audit entries.

const when = (ts: number) => new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

const STATUS: Record<string, string> = {
  pending: "Waiting for you", escalated: "Waiting for you", approved: "Approved", granted: "Approved",
  denied: "Refused", expired: "Expired", used: "Used",
};

function timeLeft(until: number): string {
  const minutes = Math.max(0, Math.round((until * 1000 - Date.now()) / 60000));
  return minutes < 90 ? `${Math.max(1, minutes)} min` : `${Math.round(minutes / 60)} h`;
}

export default function RequestDetailsPage({
  id,
  skeleton,
  onOpenRequest,
  onOpenItem,
  onAnswered,
  onClose,
}: {
  id: string;
  skeleton: ReactNode;
  onOpenRequest: (id: string) => void;
  onOpenItem: (name: string) => void;
  onAnswered: () => void;
  onClose: () => void;
}) {
  const [data, setData] = useState<RequestDetails | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const res = await fetch(`/api/request?id=${encodeURIComponent(id)}`);
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setData(body as RequestDetails);
    } catch (e) {
      setData(null);
      setError((e as Error).message);
    }
  }, [id]);

  useEffect(() => {
    setData(null);
    setMessage(null);
    setCode("");
    load();
  }, [load]);

  async function answer(what: "approve" | "refuse") {
    setBusy(true);
    setMessage(null);
    try {
      await answerRequest(id, what, data?.view.item_hash || "", code);
      setMessage(what === "approve" ? "Approved." : "Refused. Nothing was shared.");
      onAnswered();
    } catch (e) {
      setMessage(`Not done: ${(e as Error).message}`);
    } finally {
      setCode("");
      setBusy(false);
      load();
    }
  }

  const back = (
    <button className="btn quiet" onClick={onClose}>
      Back to requests
    </button>
  );

  if (error) {
    return (
      <div className="empty-state error" role="alert" data-testid="request-details-error">
        <p className="empty-title">This request cannot be shown</p>
        <p className="empty-body">
          {error}. It may belong to another vault than the one this dashboard reads.
        </p>
        {back}
      </div>
    );
  }
  if (!data) return <>{skeleton}</>;

  const { view } = data;
  const tone = data.waiting ? "waiting" : ["approved", "granted", "used"].includes(view.status) ? "yes" : "no";
  return (
    <article className="request-page" data-testid="request-details">
      <header className="request-page-head">
        <span className={`request-status ${tone}`}>{STATUS[view.status] || view.status}</span>
        {data.waiting && view.facts.expires_at > 0 && (
          <span className="gate-note">expires in {timeLeft(view.facts.expires_at)}</span>
        )}
        {!data.waiting && data.decided_at > 0 && (
          <span className="gate-note">
            {when(data.decided_at)}
            {data.approver && ` by ${data.approver}`}
          </span>
        )}
        {back}
      </header>
      <h2 className="request-question" id="panel-title">{view.question}</h2>
      {view.facts.test_vault && (
        <p className="request-test-vault">{view.facts.test_vault}. This is not your default vault (~/.portunus)</p>
      )}

      <dl className="request-rows">
        {/* The banner above already names the vault. */}
        {view.rows.filter((row) => row.label !== "Vault").map((row) => (
          <div className="request-row" key={row.label}>
            <dt>{row.label}</dt>
            <dd>
              {row.lines.map((line) => (
                <p key={line.text} className={line.source === "portunus" ? "seen" : "said"}>
                  {line.url && /^https?:\/\//.test(line.url) ? (
                    <a href={line.url} target="_blank" rel="noopener noreferrer">{line.text}</a>
                  ) : (
                    line.text
                  )}
                </p>
              ))}
            </dd>
          </div>
        ))}
      </dl>
      <p className="gate-note request-legend">
        Underlined lines and links are not proven: they come from the program that asks, or are
        hints that it can fake. The rest comes from Portunus&apos;s own records.{" "}
        <button className="link-btn" onClick={() => onOpenItem(view.name)}>Open {view.name}</button>
      </p>

      {data.waiting && (
        <section className="request-answer" aria-label="Your answer">
          {data.factor_enrolled ? (
            <form
              className="request-answer-row"
              onSubmit={(e) => {
                e.preventDefault();
                answer("approve");
              }}
            >
              <label className="form-field">
                <span>
                  Code from &quot;Portunus{data.authenticator_entry ? `: ${data.authenticator_entry}` : ""}&quot; in
                  your authenticator app
                </span>
                <input
                  className="field gate-code"
                  aria-label="authenticator code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={code}
                  disabled={busy}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                />
              </label>
              <button className="btn solid" type="submit" disabled={busy || !/^\d{6}$/.test(code)}>
                Approve
              </button>
              <button className="btn" type="button" disabled={busy} onClick={() => answer("refuse")}>
                Refuse
              </button>
            </form>
          ) : (
            <div className="request-answer-row">
              <p className="request-terminal">
                {data.factor_error || "No authenticator app is enrolled, so this page can only refuse."} To
                approve, run this in your own terminal: <code>{data.approve_command}</code>
              </p>
              <button className="btn" type="button" disabled={busy} onClick={() => answer("refuse")}>
                Refuse
              </button>
            </div>
          )}
          <p className="gate-note">Didn&apos;t expect this? Choose Refuse. Nothing is shared.</p>
        </section>
      )}
      {message && <p className="inline-status" role="status">{message}</p>}

      <section className="request-section">
        <h3>Earlier requests under this name ({data.earlier_count})</h3>
        {data.earlier.length === 0 && (
          <p className="empty-line">None. This is the first time this name asks for anything.</p>
        )}
        {data.earlier.length > 0 && (
          <ul className="request-log">
            {data.earlier.map((r) => (
              <li key={r.id}>
                <button className="link-btn" onClick={() => onOpenRequest(r.id)}>{r.id}</button>
                <span>{STATUS[r.status] || r.status}</span>
                <span>{r.name}: &quot;{r.reason}&quot;</span>
                <time>{when(r.created_at)}</time>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="request-section">
        <h3>Audit entries</h3>
        {data.audit.length === 0 && <p className="empty-line">No audit entry names this request.</p>}
        {data.audit.length > 0 && (
          <ul className="request-log">
            {data.audit.map((e) => (
              <li key={e.seq}>
                <span>#{e.seq}</span>
                <span>{e.action}</span>
                <span>{e.result}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </article>
  );
}
