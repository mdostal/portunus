"use client";

import { useEffect, useMemo, useState } from "react";
import { checkMetadataCompleteness } from "../completeness";
import { renderReportMarkdown } from "../renderReportMarkdown";
import type { CrawlCandidate, LeakSummary, PortunusPolicy, PortunusReference, VaultBindingInfo } from "../types";

const SCOPE_TYPES: PortunusPolicy["scope_type"][] = ["org", "project", "env", "repo"];

// Settings (portunus-vault-trust-and-access Slice 7) -- vault-binding
// EDITING stays in Project Explorer (that epic's own deliberate scope
// call, not re-litigated here). This page owns: an org/project hierarchy
// overview, role/policy management (EDITABLE, writes genuinely persist,
// but always visibly labeled as not yet enforced -- never a control that
// looks live but silently does nothing), and (GitHub issue #128) a
// read-only vault-bindings overview -- a single place to see every
// configured project's backend/sync_mode/account at once, which nothing
// anywhere else in the UI gave an operator before this; Project Explorer
// only ever showed one project's binding at a time.
export default function SettingsPage({ refs }: { refs: PortunusReference[] }) {
  const [policies, setPolicies] = useState<Record<string, PortunusPolicy>>({});
  const [policiesError, setPoliciesError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState({
    scope_type: "org" as PortunusPolicy["scope_type"], scope_value: "", role: "", actions: "", principal: "",
  });

  function refreshPolicies() {
    fetch("/api/roles")
      .then((r) => r.json())
      .then((data) => setPolicies(data && typeof data === "object" ? data : {}))
      .catch(() => setPolicies({}));
  }

  useEffect(() => {
    refreshPolicies();
  }, []);

  const [bindings, setBindings] = useState<Record<string, VaultBindingInfo>>({});
  const [bindingsError, setBindingsError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/bindings")
      .then((r) => r.json())
      .then((data) => {
        if (data && typeof data === "object" && !data.error) {
          setBindings(data);
        } else {
          setBindingsError(data?.error || "failed to load bindings");
        }
      })
      .catch(() => setBindingsError("failed to load bindings"));
  }, []);

  async function submitPolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!draft.scope_value.trim() || !draft.role.trim()) return;
    setBusy(true);
    setPoliciesError(null);
    try {
      const res = await fetch("/api/roles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "set", ...draft }),
      });
      const data = await res.json();
      if (!res.ok) {
        setPoliciesError(data.error || "failed to set policy");
        return;
      }
      setPolicies(data);
      setDraft({ scope_type: "org", scope_value: "", role: "", actions: "", principal: "" });
    } finally {
      setBusy(false);
    }
  }

  async function deletePolicy(p: PortunusPolicy) {
    setBusy(true);
    try {
      const res = await fetch("/api/roles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "delete", scope_type: p.scope_type, scope_value: p.scope_value, role: p.role, principal: p.principal,
        }),
      });
      if (res.ok) refreshPolicies();
    } finally {
      setBusy(false);
    }
  }

  const orgSummary = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of refs) {
      const org = r.org || "(no org set)";
      counts.set(org, (counts.get(org) || 0) + 1);
    }
    return [...counts.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [refs]);

  const incompleteRefs = useMemo(
    () => refs.filter((r) => !checkMetadataCompleteness(r).isComplete),
    [refs],
  );

  const [crawlBundle, setCrawlBundle] = useState<CrawlCandidate[] | null>(null);
  const [crawlBusy, setCrawlBusy] = useState(false);
  const [crawlError, setCrawlError] = useState<string | null>(null);
  const [reportBusy, setReportBusy] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  async function fetchCrawlBundle() {
    setCrawlBusy(true);
    setCrawlError(null);
    try {
      const res = await fetch("/api/crawl");
      const data = await res.json();
      if (!res.ok) {
        setCrawlError(data.error || "crawl failed");
        return;
      }
      setCrawlBundle(data.candidates || []);
    } finally {
      setCrawlBusy(false);
    }
  }

  async function copyCrawlBundle() {
    if (!crawlBundle) return;
    await navigator.clipboard.writeText(JSON.stringify(crawlBundle, null, 2));
  }

  async function downloadReport() {
    setReportBusy(true);
    setReportError(null);
    try {
      const res = await fetch("/api/report");
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setReportError(data.error || "report failed");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "portunus-report.md";
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setReportBusy(false);
    }
  }

  // In-app view (portunus-leak-visibility Story 03) -- the report was
  // previously download-only. Fetches the same /api/report route, just
  // renders it instead of triggering a file download.
  const [reportMarkdown, setReportMarkdown] = useState<string | null>(null);
  const [reportViewBusy, setReportViewBusy] = useState(false);

  async function viewReport() {
    setReportViewBusy(true);
    setReportError(null);
    try {
      const res = await fetch("/api/report");
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setReportError(data.error || "report failed");
        return;
      }
      setReportMarkdown(await res.text());
    } finally {
      setReportViewBusy(false);
    }
  }

  const [scanPaths, setScanPaths] = useState<string[]>([]);
  const [newScanPath, setNewScanPath] = useState("");
  const [scanRepos, setScanRepos] = useState<string[]>([]);
  const [newScanRepo, setNewScanRepo] = useState("");
  const [leakStatuses, setLeakStatuses] = useState<LeakSummary[]>([]);
  const [leakBusy, setLeakBusy] = useState(false);
  const [leakError, setLeakError] = useState<string | null>(null);
  const [lastScanAt, setLastScanAt] = useState<string | null>(null);

  function refreshScanPaths() {
    fetch("/api/leak-scan-config")
      .then((r) => r.json())
      .then((data) => {
        setScanPaths(data.paths || []);
        setScanRepos(data.repos || []);
      })
      .catch(() => {
        setScanPaths([]);
        setScanRepos([]);
      });
  }

  function refreshLeakStatuses() {
    fetch("/api/leak-status")
      .then((r) => r.json())
      .then((data) => setLeakStatuses(data.statuses || []))
      .catch(() => setLeakStatuses([]));
  }

  useEffect(() => {
    refreshScanPaths();
    refreshLeakStatuses();
  }, []);

  async function addScanPath(e: React.FormEvent) {
    e.preventDefault();
    if (!newScanPath.trim()) return;
    setLeakBusy(true);
    setLeakError(null);
    try {
      const res = await fetch("/api/leak-scan-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "add", target: "path", glob: newScanPath.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setLeakError(data.error || "failed to add scan path");
        return;
      }
      setScanPaths(data.paths || []);
      setNewScanPath("");
    } finally {
      setLeakBusy(false);
    }
  }

  async function removeScanPath(glob: string) {
    setLeakBusy(true);
    try {
      const res = await fetch("/api/leak-scan-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "remove", target: "path", glob }),
      });
      const data = await res.json();
      if (res.ok) setScanPaths(data.paths || []);
    } finally {
      setLeakBusy(false);
    }
  }

  // Git-repo scan targets (portunus-leak-scan-git-awareness) -- same
  // add/remove pattern as scan paths, disambiguated via `target: "repo"`.
  async function addScanRepo(e: React.FormEvent) {
    e.preventDefault();
    if (!newScanRepo.trim()) return;
    setLeakBusy(true);
    setLeakError(null);
    try {
      const res = await fetch("/api/leak-scan-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "add", target: "repo", repo_path: newScanRepo.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setLeakError(data.error || "failed to add repo");
        return;
      }
      setScanRepos(data.repos || []);
      setNewScanRepo("");
    } finally {
      setLeakBusy(false);
    }
  }

  async function removeScanRepo(repoPath: string) {
    setLeakBusy(true);
    try {
      const res = await fetch("/api/leak-scan-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "remove", target: "repo", repo_path: repoPath }),
      });
      const data = await res.json();
      if (res.ok) setScanRepos(data.repos || []);
    } finally {
      setLeakBusy(false);
    }
  }

  async function runLeakScanNow() {
    setLeakBusy(true);
    setLeakError(null);
    try {
      const res = await fetch("/api/leak-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await res.json();
      if (!res.ok) {
        setLeakError(data.error || "leak-scan failed");
        return;
      }
      setLastScanAt(new Date().toLocaleString());
      refreshLeakStatuses();
    } finally {
      setLeakBusy(false);
    }
  }

  async function markRotated(refName: string) {
    setLeakBusy(true);
    try {
      const res = await fetch("/api/leak-status", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: refName }),
      });
      if (res.ok) refreshLeakStatuses();
    } finally {
      setLeakBusy(false);
    }
  }

  return (
    <div className="settings-page">
      <section className="settings-section">
        <h2>Organization hierarchy</h2>
        <p className="inline-status">
          {orgSummary.length} org{orgSummary.length === 1 ? "" : "s"} across {refs.length} reference
          {refs.length === 1 ? "" : "s"} -- browse a specific org/project in Vault Map.
        </p>
        <div className="settings-hierarchy-list">
          {orgSummary.map(([org, count]) => (
            <div className="settings-hierarchy-row" key={org}>
              <span>{org}</span>
              <span>{count}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="settings-section">
        <h2>Vault bindings</h2>
        <p className="inline-status">
          {Object.keys(bindings).length} project{Object.keys(bindings).length === 1 ? "" : "s"}{" "}
          bound -- which backend, sync mode, and account each project's secrets route through.
          Edit a project's binding from its own panel in Project Explorer.
        </p>
        {bindingsError && <p className="inline-status error">✗ {bindingsError}</p>}
        <div className="settings-hierarchy-list">
          {Object.entries(bindings).map(([project, b]) => (
            <div className="settings-hierarchy-row" key={project}>
              <span>{project}</span>
              <span className="policy-actions">
                {b.backend}
                {b.sync_mode ? ` · ${b.sync_mode}` : ""}
                {b.account ? ` · ${b.account}` : ""}
                {b.wif_audience ? ` · ${b.wif_audience}` : ""}
              </span>
            </div>
          ))}
          {Object.keys(bindings).length === 0 && !bindingsError && (
            <p className="empty-line">No project has a binding yet. Choose a backend for a project in Project Explorer.</p>
          )}
        </div>
      </section>

      <section className="settings-section">
        <h2>Crawl &amp; report</h2>
        <p className="inline-status">
          {incompleteRefs.length} reference{incompleteRefs.length === 1 ? "" : "s"} still missing
          description/purpose/org.
        </p>
        <p className="stub-banner">
          The crawl bundle is context for an LLM session (Claude Code, another MCP-connected
          agent, or you) to read and propose metadata from -- it does not fill anything in
          automatically. Nothing here writes to the vault; confirming a suggestion still goes
          through the existing metadata confirm flow.
        </p>

        {crawlError && <p className="inline-status error">✗ {crawlError}</p>}
        {reportError && <p className="inline-status error">✗ {reportError}</p>}

        <div className="settings-actions">
          <button className="btn quiet" disabled={crawlBusy || incompleteRefs.length === 0} onClick={fetchCrawlBundle}>
            {crawlBusy ? "Fetching…" : "Fetch crawl bundle"}
          </button>
          {crawlBundle && crawlBundle.length > 0 && (
            <button className="btn quiet" onClick={copyCrawlBundle}>
              Copy bundle JSON
            </button>
          )}
          <button className="btn quiet" disabled={reportViewBusy} onClick={viewReport}>
            {reportViewBusy ? "Generating…" : "View report"}
          </button>
          <button className="btn quiet" disabled={reportBusy} onClick={downloadReport}>
            {reportBusy ? "Generating…" : "Download report"}
          </button>
        </div>

        {reportMarkdown !== null && (
          <div className="report-view-panel">{renderReportMarkdown(reportMarkdown)}</div>
        )}

        {crawlBundle && (
          <div className="settings-hierarchy-list">
            {crawlBundle.length === 0 ? (
              <p className="empty-line">Nothing to crawl: every reference already has a description, purpose and org.</p>
            ) : (
              crawlBundle.map((c) => (
                <div className="settings-hierarchy-row" key={c.name}>
                  <span>{c.name}</span>
                  <span>sm_name={c.sm_name}</span>
                  <span>group={c.group || "-"}</span>
                </div>
              ))
            )}
          </div>
        )}
      </section>

      <details className="settings-section settings-disclosure" open={leakStatuses.length > 0}>
        <summary>
          <h2>Leak scan</h2>
          <span className="summary-meta">
            {scanPaths.length} path{scanPaths.length === 1 ? "" : "s"} · {scanRepos.length} repo
            {scanRepos.length === 1 ? "" : "s"} · {leakStatuses.length} with findings
          </span>
        </summary>
        <p className="stub-banner">
          Detective, not preventive: this finds secrets that already leaked into the paths you
          configure below -- it does not stop the next paste into a chat window, and it never
          scans anything you haven't explicitly added here. Nothing is auto-rotated;
          "Mark rotated" only records that you rotated the credential yourself.
        </p>

        <p className="inline-status">
          {scanPaths.length} scan path{scanPaths.length === 1 ? "" : "s"}, {scanRepos.length} git
          repo{scanRepos.length === 1 ? "" : "s"} configured
          {lastScanAt ? ` -- last scan ${lastScanAt}` : ""}.
        </p>

        {leakError && <p className="inline-status error">✗ {leakError}</p>}

        <div className="settings-hierarchy-list">
          {scanPaths.map((p) => (
            <div className="settings-hierarchy-row" key={p}>
              <span>{p}</span>
              <button className="btn quiet" disabled={leakBusy} onClick={() => removeScanPath(p)}>
                Remove
              </button>
            </div>
          ))}
          {scanPaths.length === 0 && <p className="empty-line">No scan paths yet. Add a glob below, for example your agent transcripts.</p>}
        </div>

        <form className="settings-policy-form" onSubmit={addScanPath}>
          <input
            className="field"
            aria-label="path glob to scan"
            placeholder="path glob, e.g. ~/.claude/projects/**/*.jsonl"
            value={newScanPath}
            disabled={leakBusy}
            onChange={(e) => setNewScanPath(e.target.value)}
          />
          <button className="btn quiet" type="submit" disabled={leakBusy || !newScanPath.trim()}>
            + add path
          </button>
        </form>

        <p className="inline-status">
          Git repos -- scans a repo&apos;s full history (all branches, all commits), not just the
          current working tree, and reports whether the repo&apos;s GitHub remote is public or
          private.
        </p>

        <div className="settings-hierarchy-list">
          {scanRepos.map((r) => (
            <div className="settings-hierarchy-row" key={r}>
              <span>{r}</span>
              <button className="btn quiet" disabled={leakBusy} onClick={() => removeScanRepo(r)}>
                Remove
              </button>
            </div>
          ))}
          {scanRepos.length === 0 && <p className="empty-line">No repos yet.</p>}
        </div>

        <form className="settings-policy-form" onSubmit={addScanRepo}>
          <input
            className="field"
            aria-label="local git repo to scan"
            placeholder="path to a local git repo clone"
            value={newScanRepo}
            disabled={leakBusy}
            onChange={(e) => setNewScanRepo(e.target.value)}
          />
          <button className="btn quiet" type="submit" disabled={leakBusy || !newScanRepo.trim()}>
            + add repo
          </button>
        </form>

        <div className="settings-actions">
          <button
            className="btn quiet"
            disabled={leakBusy || (scanPaths.length === 0 && scanRepos.length === 0)}
            onClick={runLeakScanNow}
          >
            {leakBusy ? "Scanning…" : "Run scan now"}
          </button>
        </div>

        <div className="settings-hierarchy-list">
          {leakStatuses.map((s) => (
            <div className="settings-hierarchy-row" key={s.ref_name}>
              <span>{s.ref_name}</span>
              <span className={`leak-severity leak-severity-${s.severity}`}>{s.severity}</span>
              <span>{s.finding_count} finding{s.finding_count === 1 ? "" : "s"}</span>
              <button className="btn quiet" disabled={leakBusy} onClick={() => markRotated(s.ref_name)}>
                Mark rotated
              </button>
            </div>
          ))}
          {leakStatuses.length === 0 && (
            <p className="empty-line">No reference has an active leak finding.</p>
          )}
        </div>
      </details>

      <details className="settings-section settings-stub settings-disclosure" open={Object.keys(policies).length > 0}>
        <summary>
          <h2>Roles &amp; policies</h2>
          <span className="summary-meta">audit-only · {Object.keys(policies).length} recorded</span>
        </summary>
        <p className="stub-banner">
          ⚠ AUDIT-ONLY -- these records persist for real and now feed a would-allow/would-deny
          line on every resolve's audit entry, but check_injectable()/retag() never raise on
          them yet. Real access-level enforcement (an explicit opt-in) is planned future work
          (Petitio).
        </p>

        {policiesError && <p className="inline-status error">✗ {policiesError}</p>}

        <div className="settings-hierarchy-list">
          {Object.values(policies).map((p) => (
            <div
              className="settings-hierarchy-row"
              key={`${p.scope_type}:${p.scope_value}:${p.role}:${p.principal || "*"}`}
            >
              <span>
                {p.scope_type}={p.scope_value} / {p.role}
                {p.principal ? ` (${p.principal})` : " (everyone)"}
              </span>
              <span className="policy-actions">{p.actions.join(", ") || "(no actions)"}</span>
              <button className="btn quiet" disabled={busy} onClick={() => deletePolicy(p)}>
                Remove
              </button>
            </div>
          ))}
          {Object.keys(policies).length === 0 && (
            <p className="empty-line">No policies recorded.</p>
          )}
        </div>

        <form className="settings-policy-form" onSubmit={submitPolicy}>
          <label className="form-field">
          <span>scope type</span>
          <select
            className="field"
            value={draft.scope_type}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, scope_type: e.target.value as PortunusPolicy["scope_type"] }))}
          >
            {SCOPE_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          </label>
          <label className="form-field">
          <span>scope value</span>
          <input
            className="field"
            placeholder="e.g. acme"
            value={draft.scope_value}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, scope_value: e.target.value }))}
          />
          </label>
          <label className="form-field">
          <span>role</span>
          <input
            className="field"
            placeholder="e.g. dev"
            value={draft.role}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, role: e.target.value }))}
          />
          </label>
          <label className="form-field">
          <span>actions</span>
          <input
            className="field"
            placeholder="e.g. read,test"
            value={draft.actions}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, actions: e.target.value }))}
          />
          </label>
          <label className="form-field">
          <span>principal (blank = everyone)</span>
          <input
            className="field"
            placeholder="e.g. deploy-agent"
            value={draft.principal}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, principal: e.target.value }))}
          />
          </label>
          <button className="btn quiet" type="submit" disabled={busy || !draft.scope_value.trim() || !draft.role.trim()}>
            + add policy
          </button>
        </form>
      </details>
    </div>
  );
}
