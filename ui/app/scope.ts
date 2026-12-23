// Client-safe (no node built-ins): used by API routes and components alike.

/** The same "is this reference in project X" rule as the CLI's
 * `diagnose.in_project` (src/portunus/diagnose.py): the project field, the
 * repo field, or the first segment of the group path. Keep the two in step. */
export function inProject(
  ref: { project?: string; repo?: string; group?: string },
  project: string,
): boolean {
  if (!project) return false;
  const groupRoot = (ref.group || "").replace(/^\/+|\/+$/g, "").split("/", 1)[0];
  return project === ref.project || project === ref.repo || project === groupRoot;
}

/** Wall-clock (90s/30m/2h/1d) or tick-count TTLs `portunus approve --ttl`
 * accepts. Validated before it ever reaches argv. */
export const TTL_PATTERN = /^[1-9]\d{0,5}[smhd]?$/;

/** The authenticator code `portunus approve --code` takes (TOTP, 6 digits). */
export const CODE_PATTERN = /^\d{6}$/;

/** An approval request id (`portunus request-approval`): 8 hex characters. */
export const REQUEST_ID_PATTERN = /^[0-9a-f]{8}$/;

/** Either kind of request a prompt links to: an approval (8 hex characters)
 * or an access request (12). */
export const ANY_REQUEST_ID_PATTERN = /^(?:[0-9a-f]{8}|[0-9a-f]{12})$/;

// view.item_hash of a request: stands for the item facts the page showed.
export const SHOWN_PATTERN = /^[0-9a-f]{64}$/;
