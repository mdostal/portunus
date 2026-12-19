"use client";

import { useEffect, useState, type ReactNode } from "react";

// Cross-instance inventory (PANT-1675): which Portunus instance holds which
// credential, how each resolves it, and what uses it. Renders
// `portunus inventory merge --self --json` via /api/inventory. Metadata only.

interface Instance {
  name: string;
  state: string;
  resolved_backend: string;
  backend_source: string;
  also_named?: string[];
}
interface Consumer {
  name: string;
  kind: string;
  runs_on: string;
  declared_on: string;
  via?: string;
}
interface Credential {
  sm_name: string;
  provider: string;
  names: string[];
  instances: Record<string, Instance>;
  consumers: Consumer[];
  held_remotely: boolean;
}
interface Warning {
  code: string;
  sm_name: string;
  provider: string;
  consumer: string;
  consumer_host: string;
  message: string;
}
interface Merged {
  hosts: { host: string; generated_at: string; references: number }[];
  credentials: Credential[];
  warnings: Warning[];
}

export default function InventoryPage({ skeleton = null }: { skeleton?: ReactNode } = {}) {
  const [data, setData] = useState<Merged | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  useEffect(() => {
    fetch("/api/inventory")
      .then(async (r) => {
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
        setData(body as Merged);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  if (error)
    return (
      <div className="empty-state error" role="alert">
        <p className="empty-title">The inventory did not load</p>
        <p className="empty-body">{error}</p>
      </div>
    );
  if (!data) return <>{skeleton ?? <p className="inline-status" role="status">loading inventory…</p>}</>;

  const hosts = data.hosts.map((h) => h.host);
  const q = filter.trim().toLowerCase();
  const rows = data.credentials.filter(
    (c) =>
      !q ||
      c.sm_name.toLowerCase().includes(q) ||
      c.provider.toLowerCase().includes(q) ||
      c.names.some((n) => n.toLowerCase().includes(q)) ||
      c.consumers.some((x) => x.name.toLowerCase().includes(q)),
  );
  const warned = new Set(data.warnings.map((w) => `${w.sm_name}\u0000${w.provider}`));
  const cols = `minmax(12rem, 1.4fr) repeat(${hosts.length}, minmax(8rem, 1fr)) minmax(10rem, 1.2fr)`;

  return (
    <div className="inventory-page" data-testid="inventory-page">
      <section className="settings-section">
        <h2>Inventory across instances</h2>
        <p className="about-p">
          {hosts.length} instance{hosts.length === 1 ? "" : "s"}: {hosts.join(", ")}. Same
          credential = same <code>sm_name</code> + provider. Add another instance by running{" "}
          <code>portunus inventory export</code> there and copying the file into this host&apos;s
          inventory folder (<code>~/.portunus/inventory</code> or <code>PORTUNUS_INVENTORY_DIR</code>).
        </p>
        {data.warnings.length > 0 && (
          <ul className="inventory-warnings" data-testid="inventory-warnings">
            {data.warnings.map((w) => (
              <li key={`${w.sm_name}-${w.provider}-${w.consumer}-${w.consumer_host}`} className="inline-status error">
                ⚠ {w.message}
              </li>
            ))}
          </ul>
        )}
        <input
          className="field"
          type="search"
          aria-label="filter inventory"
          placeholder="filter by credential, provider or consumer"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </section>
      <div className="console-main">
        <div className="console-table-head" style={{ gridTemplateColumns: cols }}>
          <span>credential</span>
          {hosts.map((h) => (
            <span key={h}>{h}</span>
          ))}
          <span>consumers</span>
        </div>
        {rows.map((c) => (
          <div
            key={`${c.sm_name}\u0000${c.provider}`}
            className="console-table-row inventory-row"
            style={{ gridTemplateColumns: cols, cursor: "default" }}
            data-testid="inventory-row"
            data-warn={warned.has(`${c.sm_name}\u0000${c.provider}`) ? "true" : undefined}
          >
            <span className="ref-cell">
              <span className="ref-name">{c.sm_name}</span>
              <span className="ref-desc">
                {c.provider || "no provider"}
                {c.names.some((n) => n !== c.sm_name) && ` · refs: ${c.names.join(", ")}`}
              </span>
            </span>
            {hosts.map((h) => {
              const inst = c.instances[h];
              return (
                <span key={h} className="ref-cell">
                  {inst ? (
                    <>
                      <span>{inst.resolved_backend}</span>
                      <span className="ref-desc">
                        {inst.backend_source} · {inst.state || "enabled"}
                      </span>
                    </>
                  ) : (
                    <span className="ref-desc">—</span>
                  )}
                </span>
              );
            })}
            <span className="ref-cell">
              {c.consumers.length === 0 && <span className="ref-desc">none recorded</span>}
              {c.consumers.map((x) => (
                <span key={`${x.name}@${x.runs_on}`} className="chip">
                  {x.name}@{x.runs_on}
                </span>
              ))}
            </span>
          </div>
        ))}
        {rows.length === 0 && <p className="inline-status">no credentials match</p>}
      </div>
    </div>
  );
}
