"use client";

import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import type { AddSecretDraft, ApprovalStatus, LeakSummary, PortunusReference } from "./types";
import Console from "./components/Console";
import VaultMap from "./components/VaultMap";
import AskBar from "./components/AskBar";
import DetailDrawer from "./components/DetailDrawer";
import AddSecretForm from "./components/AddSecretForm";
import OAuthCredentialForm from "./components/OAuthCredentialForm";
import ProjectExplorer from "./components/ProjectExplorer";
import SettingsPage from "./components/SettingsPage";
import SetupWizard from "./components/SetupWizard";
import AboutPage from "./components/AboutPage";
import SearchBar from "./components/SearchBar";
import RequestsView from "./components/RequestsView";
import RequestDetailsPage from "./components/RequestDetailsPage";
import InventoryPage from "./components/InventoryPage";
import { fetchApprovals } from "./actions";
import { themeWipe } from "./motion-kit";

type Tab = "console" | "requests" | "map" | "project" | "inventory" | "settings" | "about" | "search";
const TABS: Tab[] = ["console", "requests", "map", "project", "inventory", "settings", "about", "search"];
const TAB_LABELS: [Tab, string][] = [
  ["console", "Console"],
  ["requests", "Requests"],
  ["map", "Vault Map"],
  ["project", "Project Explorer"],
  ["inventory", "Inventory"],
  ["search", "Search"],
  ["settings", "Settings"],
  ["about", "About"],
];
/** One heading and one plain sentence per section, so a first-time reader
 * knows what each tab is for without opening About. */
const PANELS: Record<Tab, { title: string; lede: string }> = {
  console: {
    title: "Console",
    lede: "Every secret Portunus knows, by reference name. Values are never shown here: pick a row to see its metadata, gate and audit trail.",
  },
  requests: {
    title: "Requests",
    lede: "Everything waiting on you: values an agent asked for, gated secrets waiting for approval, and stored values not yet enabled.",
  },
  map: {
    title: "Vault Map",
    lede: "Browse the vault by org, then project, then provider.",
  },
  project: {
    title: "Project Explorer",
    lede: "Open one project to see its references, compare them with what its cloud vault holds, and choose where its values live.",
  },
  inventory: {
    title: "Inventory",
    lede: "The same credential across every machine that runs Portunus, and who consumes it.",
  },
  search: {
    title: "Search",
    lede: "Ranked search over names, tags and descriptions. Use it when you remember what a secret is for, not what it is called.",
  },
  settings: {
    title: "Settings",
    lede: "Org hierarchy, vault bindings, crawl reports, leak scanning and roles.",
  },
  about: {
    title: "About",
    lede: "What Portunus is, how its three parts fit together, and how to keep a large vault tidy.",
  },
};

/** Placeholder rows while the registry loads: same shape as the table, so
 * nothing jumps when the data arrives. */
function TableSkeleton({ label }: { label: string }) {
  return (
    <div className="skeleton" role="status" aria-live="polite">
      <span className="visually-hidden">{label}…</span>
      {[0, 1, 2, 3].map((i) => (
        <div className="skeleton-row" key={i} aria-hidden="true">
          <span className="skeleton-bar w-40" />
          <span className="skeleton-bar w-20" />
          <span className="skeleton-bar w-15" />
        </div>
      ))}
    </div>
  );
}

/** Rewrite the query string in place (no navigation, no reload). Next.js
 * keeps useSearchParams in step with native history.replaceState. Empty
 * values are removed. */
function replaceParams(update: Record<string, string | null>) {
  const params = new URLSearchParams(window.location.search);
  for (const [k, v] of Object.entries(update)) {
    if (v) params.set(k, v);
    else params.delete(k);
  }
  const qs = params.toString();
  window.history.replaceState(
    window.history.state,
    "",
    window.location.pathname + (qs ? `?${qs}` : "") + window.location.hash,
  );
}

/** {a: "1", b: "2"} -> "a=1,b=2" -- same convention as DetailDrawer's own
 * local dictToKvString (not imported from there to keep this a plain,
 * dependency-free helper; both independently avoid ui/lib/portunus.ts,
 * which pulls in node:child_process and must never load in a client
 * component). */
function dictToKvString(dict: Record<string, string>): string {
  return Object.entries(dict)
    .map(([k, v]) => `${k}=${v}`)
    .join(",");
}

/** A state=requested reference already carries every metadata field an
 * agent's own `portunus ask "add ..."` knew (portunus-secure-entry Story
 * 03) -- this is a straight field-for-field mapping into AddSecretForm's
 * draft shape, no data invented or guessed. `backend` is deliberately
 * omitted: PortunusReference doesn't expose it today (a separate, larger
 * change to the /api/registry response shape, out of this story's scope) --
 * AddSecretForm's own "(project default)" default applies instead. */
function referenceToDraft(ref: PortunusReference): Partial<AddSecretDraft> {
  return {
    name: ref.name,
    sm_name: ref.sm_name,
    kind: ref.kind,
    scope: ref.scope,
    org: ref.org,
    provider: ref.provider,
    project: ref.project,
    env: ref.env,
    tags: dictToKvString(ref.tags),
    account: ref.account || "",
    description: ref.description,
    purpose: ref.purpose,
    injected_as: dictToKvString(ref.injected_as),
    group: ref.group,
    related: ref.related.join(","),
    repo: ref.repo,
    source_files: ref.source_files.join(","),
  };
}

export default function Home() {
  return (
    // useSearchParams() (the ?fulfill=<name> deep link, portunus-secure-
    // entry Story 03) opts this page into a Suspense boundary at build/
    // prerender time -- Next.js requires one even though this app never
    // statically prerenders in practice (client-fetched data, output:
    // "standalone"). The fallback is never visible in normal use.
    <Suspense fallback={<div className="shell" />}>
      <HomeInner />
    </Suspense>
  );
}

function HomeInner() {
  const searchParams = useSearchParams();
  // Deep-link state lives in the URL (GH #257) so a reload, or a preview
  // pane re-opening the page, lands where the human was:
  //   ?tab=requests   which tab
  //   ?q=<text>       Console filter; an exact reference name also opens it
  //   ?project=<p>    only that project's references (fixed for the load)
  //   ?fulfill=<ref>  the fill form for a requested reference
  //   ?request=<id>   the details page an approval prompt links to (GH #345)
  const initialTab = searchParams.get("tab") as Tab | null;
  const [tab, setTabState] = useState<Tab>(
    initialTab && TABS.includes(initialTab) ? initialTab : "console",
  );
  const [query, setQueryState] = useState(() => searchParams.get("q") || "");
  const [project] = useState(() => (searchParams.get("project") || "").trim());
  const [approvals, setApprovals] = useState<Record<string, ApprovalStatus>>({});
  const qParamHandled = useRef(false);
  const [requestId, setRequestId] = useState(() => (searchParams.get("request") || "").trim());

  const openRequest = useCallback((id: string) => {
    setRequestId(id);
    replaceParams({ request: id || null });
  }, []);
  const setTab = useCallback((t: Tab) => {
    setTabState(t);
    setRequestId("");
    replaceParams({ tab: t === "console" ? null : t, request: null });
  }, []);
  const setQuery = useCallback((q: string) => {
    setQueryState(q);
    replaceParams({ q: q || null });
  }, []);
  const [askOpen, setAskOpen] = useState(false);

  // Theme: follow the system unless the human picks one (kept in localStorage).
  type ThemePref = "system" | "light" | "dark";
  const [theme, setTheme] = useState<ThemePref>("system");
  useEffect(() => {
    const saved = window.localStorage.getItem("portunus-theme");
    if (saved === "light" || saved === "dark") setTheme(saved);
  }, []);
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") delete root.dataset.theme;
    else root.dataset.theme = theme;
  }, [theme]);
  const cycleTheme = useCallback((event: React.MouseEvent<HTMLButtonElement>) => {
    const next: ThemePref = theme === "system" ? "light" : theme === "light" ? "dark" : "system";
    // The new theme spreads from the button (motion kit's themeWipe; the theme just changes where View
    // Transitions are missing or motion is reduced). The wipe snapshots before and after `apply`, so the
    // attribute changes right here; the effect above then sets the same value again.
    themeWipe(() => {
      const root = document.documentElement;
      if (next === "system") delete root.dataset.theme;
      else root.dataset.theme = next;
    }, { from: event.nativeEvent });
    if (next === "system") window.localStorage.removeItem("portunus-theme");
    else window.localStorage.setItem("portunus-theme", next);
    setTheme(next);
  }, [theme]);

  // Phones: keep the active tab in view in the scrolling strip, and drop the
  // edge fade once the strip is scrolled to its end.
  const navRef = useRef<HTMLElement>(null);
  const [navAtEnd, setNavAtEnd] = useState(false);
  const onNavScroll = useCallback(() => {
    const n = navRef.current;
    if (n) setNavAtEnd(n.scrollLeft + n.clientWidth >= n.scrollWidth - 4);
  }, []);
  useEffect(() => {
    const active = navRef.current?.querySelector('[aria-current="page"]') as HTMLElement | null;
    const n = navRef.current;
    if (active && n && n.scrollWidth > n.clientWidth) {
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      n.scrollTo({ left: Math.max(0, active.offsetLeft - 24), behavior: reduce ? "auto" : "smooth" });
    }
    onNavScroll();
  }, [tab, onNavScroll]);
  const [refs, setRefs] = useState<PortunusReference[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<PortunusReference | null>(null);
  const [addDraftProvider, setAddDraftProvider] = useState<string | null>(null);
  const [oauthFormOpen, setOauthFormOpen] = useState(false);
  const [rotateDraft, setRotateDraft] = useState<PortunusReference | null>(null);
  // portunus-secure-entry Story 03: the target of a "Fulfill" action (a
  // one-click path from a state=requested reference into AddSecretForm,
  // fully pre-filled) -- either the DetailDrawer button or a ?fulfill=<name>
  // deep link (Story 04's `portunus ui open --fulfill`).
  const [fulfillDraft, setFulfillDraft] = useState<PortunusReference | null>(null);
  const [fulfillError, setFulfillError] = useState<string | null>(null);
  const fulfillParamHandled = useRef(false);
  // First-run setup wizard (Slice 8) -- null while unknown (avoids a flash
  // of the wizard OR the main app before we actually know), then true/false
  // from `portunus vault status`. Checked once per load; the wizard's own
  // Finish button just flips this to false rather than re-checking, since
  // by then a binding/reference genuinely exists.
  const [needsSetup, setNeedsSetup] = useState<boolean | null>(null);
  // ref_name -> LeakSummary, fetched once per page load (portunus-leak-
  // visibility) and passed down to every surface that renders a
  // reference -- not a per-row fetch, matching CompletenessBadge's own
  // derive-from-already-fetched-data discipline.
  const [leakMap, setLeakMap] = useState<Record<string, LeakSummary>>({});

  useEffect(() => {
    fetch("/api/vault-status")
      .then((r) => r.json())
      .then((data) => setNeedsSetup(data.initialized === false))
      .catch(() => setNeedsSetup(false));
  }, []);

  const refreshLeakMap = useCallback(() => {
    fetch("/api/leak-status")
      .then((r) => r.json())
      .then((data) => {
        const map: Record<string, LeakSummary> = {};
        for (const s of data.statuses || []) map[s.ref_name] = s;
        setLeakMap(map);
      })
      .catch(() => setLeakMap({}));
  }, []);

  useEffect(() => {
    refreshLeakMap();
  }, [refreshLeakMap]);

  const refreshApprovals = useCallback(() => {
    fetchApprovals(project)
      .then(setApprovals)
      .catch(() => setApprovals({}));
  }, [project]);

  useEffect(() => {
    refreshApprovals();
  }, [refreshApprovals]);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(project ? `/api/registry?project=${encodeURIComponent(project)}` : "/api/registry");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "failed to load registry");
      setRefs(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // After a gate/approve/enable/drop: reload the list and the gate status.
  const refreshAll = useCallback(() => {
    refresh();
    refreshApprovals();
  }, [refresh, refreshApprovals]);

  // Keep the open drawer on the fresh copy of its reference after a reload,
  // so a just-changed state or gate shows at once.
  useEffect(() => {
    setSelected((cur) => (cur ? refs.find((r) => r.name === cur.name) || cur : cur));
  }, [refs]);

  // ?q=<exact reference name> opens that reference (GH #257): a deep link
  // such as ?q=free-reign-card-1 lands on the one entry, not the full list.
  useEffect(() => {
    if (qParamHandled.current || refs.length === 0) return;
    qParamHandled.current = true;
    const q = (searchParams.get("q") || "").trim();
    const exact = q && refs.find((r) => r.name === q);
    if (exact) setSelected(exact);
  }, [refs, searchParams]);

  const openFulfill = useCallback((ref: PortunusReference) => {
    setFulfillDraft(ref);
    setSelected(null);
    replaceParams({ fulfill: ref.name });
  }, []);
  const closeForms = useCallback(() => {
    setAddDraftProvider(null);
    setRotateDraft(null);
    setFulfillDraft(null);
    replaceParams({ fulfill: null });
  }, []);

  // Runs once, after the first successful registry load -- never re-fires
  // on a later refresh() (e.g. right after the human successfully submits
  // the fulfill form), which would otherwise misreport a just-fulfilled
  // reference as "no longer pending."
  useEffect(() => {
    if (fulfillParamHandled.current || refs.length === 0) return;
    const name = searchParams.get("fulfill");
    fulfillParamHandled.current = true;
    if (!name) return;
    const ref = refs.find((r) => r.name === name);
    if (!ref) {
      setFulfillError(`No reference named "${name}" was found.`);
      replaceParams({ fulfill: null });
      return;
    }
    if (ref.state !== "requested") {
      setFulfillError(`"${name}" is not a pending request (current state: ${ref.state}).`);
      replaceParams({ fulfill: null });
      setSelected(ref);
      return;
    }
    setFulfillDraft(ref);
  }, [refs, searchParams]);

  // Keyboard: "/" jumps to the Console filter, Escape closes the detail drawer.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
      if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        setTab("console");
        requestAnimationFrame(() =>
          (document.querySelector('[data-testid="console-filter"]') as HTMLInputElement | null)?.focus(),
        );
      } else if (e.key === "Escape" && !typing && document.querySelector(".modal") === null) {
        setSelected(null);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setTab]);

  const waitingCount =
    refs.filter((r) => r.state === "requested").length +
    refs.filter((r) => r.approval === "required" && approvals[r.name]?.pending).length;

  const addOpen = addDraftProvider !== null || rotateDraft !== null || fulfillDraft !== null;

  if (needsSetup && !requestId) {
    return (
      <div className="shell">
        <SetupWizard
          onDone={() => {
            setNeedsSetup(false);
            refresh();
          }}
        />
      </div>
    );
  }

  return (
    <div className="shell">
      <a className="skip-link" href="#panel">
        Skip to content
      </a>
      <header className="topbar">
        <div className="topbar-title">
          <img className="brand-mark" src="/icon.png" alt="" width={28} height={28} />
          <div className="brand-text">
            <h1>Portunus</h1>
            <span className="eyebrow">Vault console</span>
          </div>
        </div>
        <nav className={`tabs ${navAtEnd ? "at-end" : ""}`} aria-label="Vault sections" ref={navRef} onScroll={onNavScroll}>
          {TAB_LABELS.map(([t, label]) => (
            <button
              key={t}
              className={`tab-btn ${!requestId && tab === t ? "active" : ""}`}
              aria-current={!requestId && tab === t ? "page" : undefined}
              onClick={() => setTab(t)}
            >
              {label}
              {t === "requests" && waitingCount > 0 && (
                <span className="tab-count" aria-label={`${waitingCount} waiting`}>
                  {waitingCount}
                </span>
              )}
            </button>
          ))}
        </nav>
        <div className="topbar-actions">
          <button className="btn solid" onClick={() => setAddDraftProvider("")}>
            + Add secret
          </button>
          <button className="btn quiet" onClick={() => setOauthFormOpen(true)} aria-label="Add OAuth credential">
            + <span className="long-label">Add </span>OAuth<span className="long-label"> credential</span>
          </button>
          <button
            className={`btn ${askOpen ? "solid" : "quiet"}`}
            aria-pressed={askOpen}
            onClick={() => setAskOpen((v) => !v)}
          >
            Ask
          </button>
          <button
            className="btn quiet theme-btn"
            onClick={cycleTheme}
            aria-label={`Theme: ${theme}. Change theme`}
            title={`Theme: ${theme} (click to change)`}
          >
            <svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
              {theme === "dark" ? (
                <path d="M13 9.5A5.5 5.5 0 0 1 6.5 3a5.5 5.5 0 1 0 6.5 6.5Z" />
              ) : theme === "light" ? (
                <>
                  <circle cx="8" cy="8" r="3" />
                  <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1" />
                </>
              ) : (
                <>
                  <circle cx="8" cy="8" r="6" />
                  <path d="M8 2a6 6 0 0 1 0 12Z" fill="currentColor" />
                </>
              )}
            </svg>
          </button>
        </div>
      </header>

      <div className="layout">
        <main className="main" id="panel" aria-labelledby="panel-title" tabIndex={-1}>
          {requestId ? (
            <RequestDetailsPage
              id={requestId}
              skeleton={<TableSkeleton label="Loading the request" />}
              onOpenRequest={openRequest}
              onOpenItem={(name) => {
                const ref = refs.find((r) => r.name === name);
                if (ref) setSelected(ref);
              }}
              onAnswered={refreshAll}
              onClose={() => setTab("requests")}
            />
          ) : (
          <>
          <div className="panel-head">
            <h2 id="panel-title">{PANELS[tab].title}</h2>
            <p className="panel-lede">{PANELS[tab].lede}</p>
          </div>
          <div className="panel-body" key={tab}>
          {project && (
            <p className="scope-banner" data-testid="scope-banner">
              Showing project <strong>{project}</strong> only.{" "}
              <a href="?">Show all projects</a>
            </p>
          )}
          {loading && <TableSkeleton label="Loading the registry" />}
          {error && (
            <div className="empty-state error" role="alert">
              <p className="empty-title">The registry did not load</p>
              <p className="empty-body">{error}</p>
              <button className="btn" onClick={refresh}>
                Try again
              </button>
            </div>
          )}
          {fulfillError && (
            <p className="inline-status error" role="alert">
              ✗ {fulfillError}{" "}
              <button className="btn quiet" onClick={() => setFulfillError(null)}>
                dismiss
              </button>
            </p>
          )}
          {!loading && !error && tab === "console" && (
            <Console
              waitingCount={waitingCount}
              onOpenRequests={() => setTab("requests")}
              refs={refs}
              onSelect={setSelected}
              leakMap={leakMap}
              approvals={approvals}
              query={query}
              onQueryChange={setQuery}
            />
          )}
          {!loading && !error && tab === "requests" && (
            <RequestsView
              refs={refs}
              approvals={approvals}
              onFill={openFulfill}
              onSelect={setSelected}
              onChanged={refreshAll}
            />
          )}
          {!loading && !error && tab === "map" && (
            <VaultMap
              refs={refs}
              onSelect={setSelected}
              onAdd={(provider) => setAddDraftProvider(provider)}
              leakMap={leakMap}
            />
          )}
          {tab === "project" && (
            <ProjectExplorer
              onSelect={setSelected}
              leakMap={leakMap}
              knownProjects={[...new Set(refs.map((r) => r.project).filter(Boolean))].sort()}
            />
          )}
          {tab === "inventory" && <InventoryPage skeleton={<TableSkeleton label="Loading the inventory" />} />}
          {!loading && !error && tab === "settings" && <SettingsPage refs={refs} />}
          {tab === "search" && (
            <SearchBar
              onSelect={(r) => setSelected(refs.find((x) => x.name === r.name) || r)}
              examples={[...new Set([...refs.map((r) => r.project), ...refs.map((r) => r.name)].filter(Boolean))].slice(0, 4)}
            />
          )}
          {tab === "about" && <AboutPage />}
          </div>
          </>
          )}
        </main>

        {askOpen && <AskBar onAdd={() => setAddDraftProvider("")} />}

        {selected && !addOpen && !oauthFormOpen && (
          <DetailDrawer
            reference={selected}
            allRefs={refs}
            leakSummary={leakMap[selected.name]}
            onLeakStatusChanged={refreshLeakMap}
            onClose={() => setSelected(null)}
            onRotate={(ref) => {
              setRotateDraft(ref);
              setSelected(null);
            }}
            onFulfill={openFulfill}
            approvalStatus={approvals[selected.name]}
            onAccessChanged={refreshAll}
            onMoved={() => {
              setSelected(null);
              refresh();
            }}
            onSelectRelated={setSelected}
          />
        )}
      </div>

      {addOpen && (
        <AddSecretForm
          initial={
            rotateDraft
              ? {
                  name: rotateDraft.name,
                  sm_name: rotateDraft.sm_name,
                  provider: rotateDraft.provider,
                  project: rotateDraft.project,
                  env: rotateDraft.env,
                }
              : fulfillDraft
              ? referenceToDraft(fulfillDraft)
              : { provider: addDraftProvider || "" }
          }
          fulfilling={fulfillDraft !== null && rotateDraft === null}
          onClose={closeForms}
          onAdded={() => {
            closeForms();
            refreshAll();
          }}
        />
      )}

      {oauthFormOpen && (
        <OAuthCredentialForm
          onClose={() => setOauthFormOpen(false)}
          onAdded={() => {
            setOauthFormOpen(false);
            refresh();
          }}
        />
      )}
    </div>
  );
}
