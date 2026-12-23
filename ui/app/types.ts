// Client-safe types (no node built-ins) shared by API routes and components.

// One project's entry from `portunus bindings show --json` / /api/bindings
// (GitHub issue #128) -- account is a local gcloud identity selector,
// wif_audience is WIF infrastructure topology; neither is a credential
// (see VaultBinding's own docstring in backend.py), so neither is masked.
export interface VaultBindingInfo {
  backend: string;
  sync_mode: string;
  account: string;
  wif_audience: string;
}

export interface ReferenceConsumer {
  name: string;
  kind: "service" | "agent" | "daemon" | "ci" | "repo" | "host";
  host?: string;
  via?: string;
  note?: string;
}

export interface PortunusReference {
  name: string;
  sm_name: string;
  scope: string;
  kind: string;
  state: string;
  approval: string;
  sm_path: string;
  resolved_backend?: string;
  backend_source?: string;
  org: string;
  provider: string;
  project: string;
  env: string;
  tags: Record<string, string>;
  /** Whose it is: an email, a username or a business. A label, never a secret. */
  account?: string;
  description: string;
  purpose: string;
  injected_as: Record<string, string>;
  group: string;
  related: string[];
  repo: string;
  source_files: string[];
  consumers?: ReferenceConsumer[];
  suggested: Record<string, { value: unknown; by: string; at: string }>;
  // kind=card only (GH #251): brand + last four, the only card data kept
  // outside the vault.
  card?: { brand?: string; last4?: string };
}

// "visa ••••4242" -- the only way the UI shows a card.
export function cardDisplay(card?: { brand?: string; last4?: string }): string {
  if (!card || !card.last4) return "";
  return `${card.brand || "card"} ••••${card.last4}`;
}

// One entry from `portunus crawl --json` / portunus_crawl_candidates --
// discovery context only, never a value (portunus-metadata-crawl Slice 1).
export interface CrawlCandidate {
  name: string;
  sm_name: string;
  group: string;
  project: string;
  org: string;
  repo: string;
  source_files: string[];
  provider: string;
  env: string;
  missing: {
    description: boolean;
    purpose: boolean;
    org_or_project_or_tags: boolean;
  };
  vault_binding: {
    backend: string;
    sync_mode: string;
    account: string;
    wif_audience: string;
  } | null;
  rotation_binding: { status: string; account: string } | null;
}

// portunus_leak_status's own summary shape -- severity/finding_count/
// timestamps only, never a value, never a file's content (portunus-leak-
// scan Slice 4).
export interface LeakFindingDetail {
  path: string;
  line_number: number;
  first_detected_at: number;
  last_detected_at: number;
  // portunus-leak-scan-git-awareness -- WHERE this finding came from.
  // source_kind is a soft, named heuristic for "log"/"local" (getting it
  // wrong is cosmetic, never a security gap); repo_visibility is only
  // ever "public"/"private" when actually resolved via `gh repo view` --
  // "unknown" otherwise, never a guess.
  source_kind: "log" | "local" | "git-history";
  repo_path: string | null;
  repo_visibility: "public" | "private" | "unknown" | null;
}

export interface LeakSummary {
  ref_name: string;
  severity: "warn" | "urgent" | "critical" | null;
  finding_count: number;
  first_detected_at: number | null;
  last_detected_at: number | null;
  // Only present when fetched with ?name=/--detail (portunus-leak-visibility
  // Story 01) -- distinct_files is the "leaked in N conversations" headline
  // number (unique file paths, not raw finding_count, which can double-count
  // one secret matching many lines of the same transcript).
  distinct_files?: number;
  findings?: LeakFindingDetail[];
}

export interface PortunusView {
  name: string;
  description: string;
  ref_names: string[];
}

// STUB ONLY -- see roles.py. Persisted for real, but not enforced by
// check_injectable/retag yet (Petitio's future access-level engine).
export interface PortunusPolicy {
  scope_type: "org" | "project" | "env" | "repo";
  scope_value: string;
  role: string;
  actions: string[];
  // "" / "*" = applies to everyone. Audit-only as of portunus-petitio-rbac
  // Story 02 -- feeds a would-allow/would-deny audit line, never enforced
  // (raised on) yet; see roles.py's own module docstring.
  principal: string;
}

export interface AuditEntry {
  seq: number;
  actor: string;
  task: string;
  action: string;
  secret: string;
  result: string;
}

export interface AddSecretDraft {
  name: string;
  sm_name: string;
  kind: string;
  scope: string;
  backend: string;
  org: string;
  provider: string;
  project: string;
  env: string;
  tags: string;
  account: string;
  description: string;
  purpose: string;
  injected_as: string;
  group: string;
  related: string;
  repo: string;
  source_files: string;
}

// `portunus impact <name> --json` / portunus_impact -- a reference's blast
// radius: everything reachable through `related` (both directions) and what
// those references are wired into. Metadata only, never a value (PANT-1122).
export interface ImpactNode {
  name: string;
  depth: number;
  via: string | null;
  direction: "root" | "related" | "related-by";
  state: string;
  provider: string;
  org: string;
  project: string;
  env: string;
  group: string;
  repo: string;
  source_files: string[];
  injected_as: Record<string, string>;
  consumers?: ReferenceConsumer[];
}

export interface ImpactResult {
  root: string;
  nodes: ImpactNode[];
  edges: { from: string; to: string; direction: string }[];
  unresolved: { from: string; name: string }[];
  summary: {
    other_references: number;
    projects: string[];
    repos: string[];
    envs: string[];
    groups: string[];
    files: string[];
    injection_targets: string[];
  };
  suggested_related: { name: string; reasons: string[] }[];
}

// `portunus approvals --json` / /api/approvals (GH #257) -- one gated
// reference's gate status. Metadata only, never a value.
export interface ApprovalStatus {
  name: string;
  sm_name: string;
  state: string;
  gated: boolean;
  approved: boolean;
  approved_by: string;
  expires_at: number | null; // epoch seconds (wall-clock approval)
  ticks_left: number | null; // audit-clock approval
  single_use?: boolean; // one resolve, then the approval is gone
  approved_for?: string; // the only requester the approval works for
  factor_required?: boolean; // approving needs an authenticator code
  // An agent's open `portunus request-approval` for this reference.
  request?: { id: string; requester: string; summary: string; view?: RequestView; expires_in_seconds: number } | null;
  pending: boolean; // an access was denied and is waiting on a human
  last_requested_seq: number | null;
  last_requested_ts: number | null;
}

// What every surface shows about a request (GH #345): one line per fact, and
// where it comes from: Portunus's own records, the caller's words, or a hint
// Portunus saw that a program can fake. src/portunus/request_view.py
export interface RequestView {
  id: string;
  kind: "approval" | "access";
  status: string;
  name: string;
  question: string;
  item_hash: string; // sent back with an approval: what was shown
  facts: { test_vault: string; created_at: number; expires_at: number };
  claims: { requester: string; reason: string };
  rows: { label: string; lines: { text: string; source: "portunus" | "caller" | "hint"; url?: string }[] }[];
}

// `portunus requests show <id> --json`. Metadata only, never a value.
export interface RequestDetails {
  view: RequestView;
  waiting: boolean;
  approver: string;
  decided_at: number;
  factor_enrolled: boolean;
  factor_error: string;
  authenticator_entry: string;
  approve_command: string;
  refuse_command: string;
  earlier: { id: string; name: string; status: string; reason: string; created_at: number }[];
  earlier_count: number;
  audit: { seq: number; ts: unknown; actor: string; action: string; result: string }[];
}
