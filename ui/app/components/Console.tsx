"use client";

import { useEffect, useMemo, useState } from "react";
import type { ApprovalStatus, LeakSummary, PortunusReference, PortunusView } from "../types";
import StatePill from "./StatePill";
import RotationBadge from "./RotationBadge";
import CompletenessBadge from "./CompletenessBadge";
import LeakBadge from "./LeakBadge";
import { checkMetadataCompleteness } from "../completeness";
import GateBadge from "./GateBadge";

/** Case-insensitive text filter over the metadata a human would search by
 * (GH #257: the search box must narrow the list, not open a second panel).
 * Every whitespace-separated term must match somewhere. */
export function matchesQuery(r: PortunusReference, query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return true;
  const hay = [
    r.name, r.sm_name, r.description, r.purpose, r.provider, r.project, r.env,
    r.org, r.group, r.repo, r.kind, r.state,
    ...Object.entries(r.tags || {}).map(([k, v]) => `${k}=${v}`),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return terms.every((t) => hay.includes(t));
}

export default function Console({
  refs,
  onSelect,
  leakMap = {},
  approvals = {},
  query = "",
  onQueryChange = () => {},
  waitingCount = 0,
  onOpenRequests,
}: {
  waitingCount?: number;
  onOpenRequests?: () => void;
  refs: PortunusReference[];
  onSelect: (ref: PortunusReference) => void;
  leakMap?: Record<string, LeakSummary>;
  approvals?: Record<string, ApprovalStatus>;
  query?: string;
  onQueryChange?: (q: string) => void;
}) {
  const [providerFilter, setProviderFilter] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState<string | null>(null);
  const [completenessFilter, setCompletenessFilter] = useState<"complete" | "missing" | null>(null);
  const [leakedFilter, setLeakedFilter] = useState(false);
  // Facets sit in a side rail on wide screens and fold away on phones,
  // where they would otherwise push the list below the fold.
  const [filtersOpen, setFiltersOpen] = useState(true);
  useEffect(() => {
    if (window.matchMedia("(max-width: 720px)").matches) setFiltersOpen(false);
  }, []);

  // Custom views (portunus-vault-trust-and-access Slice 4) -- task-shaped
  // clustering ("everything for the Shindig deploy"), orthogonal to the
  // structural provider/state/metadata facets above. Fetched once here
  // (not per-row) since a view filter applies to the whole list, same as
  // every other facet.
  const [views, setViews] = useState<Record<string, PortunusView>>({});
  const [viewFilter, setViewFilter] = useState<string | null>(null);
  const [newViewName, setNewViewName] = useState("");
  const [viewsBusy, setViewsBusy] = useState(false);

  function refreshViews() {
    fetch("/api/views")
      .then((r) => r.json())
      .then((data) => setViews(data && typeof data === "object" ? data : {}))
      .catch(() => setViews({}));
  }

  useEffect(() => {
    refreshViews();
  }, []);

  async function createView(e: React.FormEvent) {
    e.preventDefault();
    const name = newViewName.trim();
    if (!name) return;
    setViewsBusy(true);
    try {
      const res = await fetch("/api/views", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "create", name }),
      });
      if (res.ok) {
        setNewViewName("");
        refreshViews();
      }
    } finally {
      setViewsBusy(false);
    }
  }

  const providers = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of refs) {
      const p = r.provider || "(none)";
      counts.set(p, (counts.get(p) || 0) + 1);
    }
    return [...counts.entries()];
  }, [refs]);

  const states = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of refs) counts.set(r.state, (counts.get(r.state) || 0) + 1);
    return [...counts.entries()];
  }, [refs]);

  // Sorting/facet answer to "a warning if we don't have extra metadata and
  // some project tags" -- a real, clickable filter, not just a badge you
  // have to scan the whole list to notice.
  const completenessCounts = useMemo(() => {
    let missing = 0;
    for (const r of refs) if (!checkMetadataCompleteness(r).isComplete) missing += 1;
    return { missing, complete: refs.length - missing };
  }, [refs]);

  function matchesCompletenessFilter(r: PortunusReference): boolean {
    if (!completenessFilter) return true;
    const isComplete = checkMetadataCompleteness(r).isComplete;
    return completenessFilter === "complete" ? isComplete : !isComplete;
  }

  const activeViewRefNames = viewFilter ? new Set(views[viewFilter]?.ref_names || []) : null;

  const leakedCount = useMemo(
    () => refs.filter((r) => leakMap[r.name]?.severity).length,
    [refs, leakMap],
  );

  const gatedCount = useMemo(() => refs.filter((r) => r.approval === "required").length, [refs]);
  const [gatedFilter, setGatedFilter] = useState(false);

  const [sortKey, setSortKey] = useState<"name" | "state" | "provider" | "project">("name");
  const filteredUnsorted = refs.filter(
    (r) =>
      matchesQuery(r, query) &&
      (!gatedFilter || r.approval === "required") &&
      (!providerFilter || (r.provider || "(none)") === providerFilter) &&
      (!stateFilter || r.state === stateFilter) &&
      matchesCompletenessFilter(r) &&
      (!leakedFilter || Boolean(leakMap[r.name]?.severity)) &&
      (!activeViewRefNames || activeViewRefNames.has(r.name)),
  );
  const filtered = [...filteredUnsorted].sort(
    (a, b) => (a[sortKey] || "~").localeCompare(b[sortKey] || "~") || a.name.localeCompare(b.name),
  );

  const enabledCount = refs.filter((r) => r.state === "enabled").length;

  return (
    <div className="console-wrap">
      {refs.length > 0 && (
        <ul className="summary-strip" aria-label="Vault summary">
          <li>
            <span className="summary-n">{refs.length}</span> references
          </li>
          <li>
            <span className="summary-n">{enabledCount}</span> enabled
          </li>
          <li className={waitingCount > 0 ? "attn" : ""}>
            {waitingCount > 0 && onOpenRequests ? (
              <button type="button" className="summary-link" onClick={onOpenRequests}>
                <span className="summary-n">{waitingCount}</span> waiting on you →
              </button>
            ) : (
              <>
                <span className="summary-n">0</span> waiting on you
              </>
            )}
          </li>
          <li className={completenessCounts.missing > 0 ? "attn" : ""}>
            {completenessCounts.missing > 0 ? (
              <button
                type="button"
                className="summary-link"
                aria-pressed={completenessFilter === "missing"}
                onClick={() => setCompletenessFilter(completenessFilter === "missing" ? null : "missing")}
              >
                <span className="summary-n">{completenessCounts.missing}</span> missing metadata
              </button>
            ) : (
              <>
                <span className="summary-n">0</span> missing metadata
              </>
            )}
          </li>
        </ul>
      )}
      <form
        className="console-filter"
        role="search"
        onSubmit={(e) => e.preventDefault()}
      >
        <input
          className="field mono"
          type="search"
          name="q"
          data-testid="console-filter"
          aria-label="filter references"
          placeholder="Filter by name, project, tag, description…  ( / )"
          value={query}
          onChange={(e) => onQueryChange(e.target.value)}
        />
        {query && (
          <button type="button" className="btn quiet" onClick={() => onQueryChange("")}>
            clear
          </button>
        )}
        <label className="sort-field">
          <span>Sort</span>
          <select
            className="field"
            value={sortKey}
            onChange={(e) => setSortKey(e.target.value as typeof sortKey)}
          >
            <option value="name">name</option>
            <option value="state">state</option>
            <option value="provider">provider</option>
            <option value="project">project</option>
          </select>
        </label>
        <span className="console-count" aria-live="polite">
          {filtered.length} of {refs.length}
        </span>
      </form>
    <div className="console">
      <details
        className="console-rail-wrap"
        open={filtersOpen}
        onToggle={(e) => setFiltersOpen((e.currentTarget as HTMLDetailsElement).open)}
      >
      <summary className="rail-summary">
        Filters
        {[providerFilter, stateFilter, completenessFilter, viewFilter].filter(Boolean).length +
          (gatedFilter ? 1 : 0) +
          (leakedFilter ? 1 : 0) >
          0 && <span className="tab-count">on</span>}
      </summary>
      <aside className="console-rail" aria-label="Filters">
        <div className="rail-group">
          <span className="k">Provider</span>
          {providers.map(([p, n]) => (
            <button
              key={p}
              className={`rail-facet ${providerFilter === p ? "active" : ""}`}
              aria-pressed={providerFilter === p}
              onClick={() => setProviderFilter(providerFilter === p ? null : p)}
            >
              <span>{p}</span>
              <span>{n}</span>
            </button>
          ))}
        </div>
        <div className="rail-group">
          <span className="k">State</span>
          {states.map(([s, n]) => (
            <button
              key={s}
              className={`rail-facet ${stateFilter === s ? "active" : ""}`}
              aria-pressed={stateFilter === s}
              onClick={() => setStateFilter(stateFilter === s ? null : s)}
            >
              <span>{s}</span>
              <span>{n}</span>
            </button>
          ))}
        </div>
        {gatedCount > 0 && (
          <div className="rail-group">
            <span className="k">Gate</span>
            <button
              className={`rail-facet ${gatedFilter ? "active" : ""}`}
              aria-pressed={gatedFilter}
              onClick={() => setGatedFilter((v) => !v)}
            >
              <span>🔒 gated</span>
              <span>{gatedCount}</span>
            </button>
          </div>
        )}
        {leakedCount > 0 && (
          <div className="rail-group">
            <span className="k">Leaked</span>
            <button
              className={`rail-facet ${leakedFilter ? "active" : ""}`}
              aria-pressed={leakedFilter}
              onClick={() => setLeakedFilter((v) => !v)}
            >
              <span>⚠ leaked</span>
              <span>{leakedCount}</span>
            </button>
          </div>
        )}
        {completenessCounts.missing > 0 && (
          <div className="rail-group">
            <span className="k">Metadata</span>
            <button
              className={`rail-facet ${completenessFilter === "missing" ? "active" : ""}`}
              aria-pressed={completenessFilter === "missing"}
              onClick={() => setCompletenessFilter(completenessFilter === "missing" ? null : "missing")}
            >
              <span>⚠ missing</span>
              <span>{completenessCounts.missing}</span>
            </button>
            <button
              className={`rail-facet ${completenessFilter === "complete" ? "active" : ""}`}
              aria-pressed={completenessFilter === "complete"}
              onClick={() => setCompletenessFilter(completenessFilter === "complete" ? null : "complete")}
            >
              <span>complete</span>
              <span>{completenessCounts.complete}</span>
            </button>
          </div>
        )}
        <div className="rail-group">
          <span className="k">My views</span>
          {Object.values(views).map((v) => (
            <button
              key={v.name}
              className={`rail-facet ${viewFilter === v.name ? "active" : ""}`}
              aria-pressed={viewFilter === v.name}
              onClick={() => setViewFilter(viewFilter === v.name ? null : v.name)}
              title={v.description}
            >
              <span>{v.name}</span>
              <span>{v.ref_names.length}</span>
            </button>
          ))}
          <form className="view-create-form" onSubmit={createView}>
            <input
              className="field"
              aria-label="new view name"
              placeholder="new view name"
              value={newViewName}
              disabled={viewsBusy}
              onChange={(e) => setNewViewName(e.target.value)}
            />
            <button className="btn quiet" type="submit" disabled={viewsBusy || !newViewName.trim()}>
              + create
            </button>
          </form>
        </div>
      </aside>
      </details>

      <div className="console-main">
        <div className="console-table-head" aria-hidden="true">
          <span>reference</span>
          <span>provider</span>
          <span>project</span>
          <span>env</span>
          <span>state</span>
        </div>
        {filtered.map((r) => (
          <button className="console-table-row" key={r.name} onClick={() => onSelect(r)}>
            <span className="ref-cell">
              <span className="ref-name">{r.name}</span>
              {r.description && <span className="ref-desc">{r.description}</span>}
            </span>
            <span className="cell-meta" data-label="provider">{r.provider || "—"}</span>
            <span className="cell-meta" data-label="project">{r.project || "—"}</span>
            <span className="cell-meta" data-label="env">{r.env || "—"}</span>
            <span className="cell-state">
              <StatePill state={r.state} />
              <GateBadge reference={r} status={approvals[r.name]} />
              <RotationBadge reference={r} />
              <CompletenessBadge reference={r} />
              <LeakBadge summary={leakMap[r.name]} />
            </span>
          </button>
        ))}
        {filtered.length === 0 && refs.length > 0 && (
          <div className="empty-state" role="status">
            <p className="empty-title">No references match</p>
            <p className="empty-body">Clear the filter text or a facet on the left to see more.</p>
          </div>
        )}
        {refs.length === 0 && (
          <div className="empty-state">
            <p className="empty-title">No secrets yet</p>
            <p className="empty-body">
              Use <strong>+ Add secret</strong> above, or let an agent request one with <code>portunus ask &quot;add …&quot;</code>.
              It will wait under Requests until you fill in the value.
            </p>
          </div>
        )}
      </div>
    </div>
    </div>
  );
}
