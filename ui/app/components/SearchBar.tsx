"use client";

import { useRef, useState } from "react";
import type { PortunusReference } from "../types";
import StatePill from "./StatePill";

export default function SearchBar({
  onSelect,
  examples = [],
}: {
  /** Opens a result in the detail drawer (GH #257). */
  onSelect?: (ref: PortunusReference) => void;
  /** A few words from this vault (providers, projects) offered as one-click searches. */
  examples?: string[];
} = {}) {
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<PortunusReference[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  async function handleSearch(e: React.FormEvent | null, override?: string) {
    e?.preventDefault();
    const q = (override ?? query).trim();
    if (!q) {
      inputRef.current?.focus();
      return;
    }
    setBusy(true);
    setResults(null);
    setError(null);
    try {
      const params = new URLSearchParams({ query: q });
      const res = await fetch(`/api/search?${params}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "search failed");
      setResults(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="search-panel">
      <form onSubmit={handleSearch} className="ask-form">
        <input
          ref={inputRef}
          className="field mono"
          type="search"
          aria-label="search secrets"
          data-testid="search-input"
          placeholder='Search secrets by name, tag, description… (e.g. "linear", "discord")'
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          disabled={busy}
          autoFocus
        />
        <button className="btn solid" type="submit" disabled={busy}>
          {busy ? "Searching…" : "Search"}
        </button>
      </form>

      {results === null && !busy && !error && examples.length > 0 && (
        <div className="example-row">
          <span className="eyebrow">Try</span>
          {examples.map((x) => (
            <button
              key={x}
              type="button"
              className="chip chip-clickable"
              onClick={() => {
                setQuery(x);
                handleSearch(null, x);
              }}
            >
              {x}
            </button>
          ))}
        </div>
      )}

      {error && <p className="inline-status error">✗ {error}</p>}

      {results !== null && results.length === 0 && (
        <div className="empty-state" data-testid="search-empty" role="status">
          <p className="empty-title">No matches for &ldquo;{query}&rdquo;</p>
          <p className="empty-body">Search reads names, tags, descriptions and purposes. Try a provider or a project name.</p>
        </div>
      )}

      {results !== null && results.length > 0 && (
        <ul className="search-results" data-testid="search-results">
          {results.map((ref) => (
            <li key={ref.name} className="result-card">
              <div className="result-row-head">
                {onSelect ? (
                  <button className="link-btn ref-name" onClick={() => onSelect(ref)}>
                    {ref.name}
                  </button>
                ) : (
                  <span className="ref-name">{ref.name}</span>
                )}
                <StatePill state={ref.state} />
              </div>
              {ref.sm_name && <span className="chip">{ref.sm_name}</span>}
              <div className="tags-row">
                {ref.project && <span className="chip">project={ref.project}</span>}
                {ref.env && <span className="chip">env={ref.env}</span>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
