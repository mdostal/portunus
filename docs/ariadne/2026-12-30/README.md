# Portunus: three Ariadne review passes (PANT-4654)

Expanded mobile buttons and the skip link; raised the eyebrow text to 12px. Expanded landing-page brand, secondary CTA and footer links. Imported the existing gh-pages landing source and assets into `site/` and extended the existing incremental docs publisher to copy those owned paths (no history replacement or force push).

## Scope and result

Reviewed the app entry screen and landing page at **390 × 844 and 1280 × 900**, with **light and dark** contrast checks. Three chronological passes preserve the baseline, first corrections and final corrections. `pass-3-final` (where present) is a targeted verification of CSS specificity fixes found during pass three, not a replacement of earlier evidence.

Ariadne a30376e4ac3fa78e94c61b0dfa8d765ca62f9664 was used for `crawl`, `contrast`, `digest` and `check`. Every stored contrast result has zero detected failures; some layered/gradient elements remain inconclusive. No document overflow or JavaScript exceptions appeared in the browser matrix. Normal/reduced motion was observed separately at 390 × 900 and 1280 × 900; no active animations were observed under reduced motion, including the tab-transition probes.

**This is a bounded visual review, not an exhaustive feature crawl.** Each Ariadne run captures one entry state (`maxStates=1`, `maxDepth=0`). The separate navigation sweep captures the available top-level app routes in both themes and widths. Empty local instances do not exercise populated tables, authenticated cloud connections, writes, approvals or every dialog. The snapshots are local source previews, not a claim that these changes are live.

## Pass results

Counts are machine findings across both widths, including contextual review notes; they are not counts of confirmed defects. Each snapshot's contrast pass visits light and dark.

| Pass | Surface | Snapshots | Raw findings | Contrast failures |
|---|---|---:|---:|---:|
| pass-1 | app | 2 | 7 | 0 |
| pass-1 | page | 2 | 18 | 0 |
| pass-2 | app | 2 | 1 | 0 |
| pass-2 | page | 2 | 2 | 0 |
| pass-3 | app | 2 | 2 | 0 |
| pass-3 | page | 2 | 2 | 0 |
| pass-3-final | app | 2 | 1 | 0 |
| pass-3-source-cli | app | 2 | 1 | 0 |

Pass 1 identified small standalone targets and small text. Pass 2 rechecked the fixes. Pass 3 verified the final layout, with focused follow-up captures where selector specificity needed correction. Remaining target-size findings are links embedded in prose; they are retained as review notes rather than inflating every prose line into a standalone button. Contrast-review findings mean axe could not settle a color pair, not a measured failure. Check the raw JSON and screenshots before treating this as an accessibility sign-off.

## Evidence

- `pass-*/{app,page}/runs/*/graph.json`, `quality-facts.json`, `findings.json`, `contrast.json`, `measures.json`: raw Ariadne output.
- `pass-*/{app,page}/runs/*/screens/*.webp`: Ariadne captures from each pass.
- `pass-*/{app,page}/{390,1280}-{light,dark}.png`: full-page browser captures (reduced motion).
- `pass-*/{app,page}/browser-probes.json`: normal/reduced-motion load, hover/focus, overflow and script-error observations.
- `navigation/results.json` and PNGs: supplementary route screenshots at both widths/themes.
- `motion-interactions/results.json`: normal/reduced-motion tab transitions, sampled immediately, after 80ms, and after a further 350ms.
- `provenance.json`: source, tool revisions and scope. Raw artifacts use UTC; the review date is December 30 in America/Chicago.

## Skills and design decisions

The requested plugin-hive skills were read by name against the existing brand artifacts. `brand-system` and `logo-exploration`: retain the established owner-selected identity; no new logo candidates or selection are appropriate for this evidence task. `design-system`: retain the existing token sources and light/dark palette. `design`: no replacement layouts or new wireframes were commissioned; the fixes preserve existing components. `visual-qa`: compare against the existing brand guide and actual captures, with reduced fidelity because the repositories do not all have the skill's complete brief/export manifest. This report does not claim a completed formal wireframe-fidelity workflow. `polish-audit`: a separate motion-opportunity review builds on `.pHive/audits/ui-audit/pant-4654.md`.

Ariadne's checked-out version exposes motion schemas/configuration but no runnable `motion` command. The saved browser motion probes are explicitly supplementary; no fabricated `motion.json` or Ariadne motion score is supplied.

## Reproduction

The exact scripts are in `tools/`. They were run from a workspace with sibling `heimdall`, `mnemosyne`, `portunus`, `portunus-page` (a detached gh-pages worktree), and `ariadne` checkouts. They require the pinned Ariadne checkout's dependencies and Chromium. These scripts address all three repositories; to rerun just one Ariadne surface set `REVIEW_TARGETS=heimdall-app` (substitute the desired repo/surface). Use a fresh output label via `REVIEW_PASS_DIR` to preserve prior results.

Local targets: Heimdall app `127.0.0.1:14870/dashboard`, Mnemosyne app `127.0.0.1:18477/ui/`, Portunus app `127.0.0.1:17781/`; a static server at `127.0.0.1:18080` serves the workspace root. Use an isolated `HEIMDALL_DB_PATH`, a new Mnemosyne `--home`, and a new `PORTUNUS_HOME`. Heimdall's isolated DB sets `dashboard_theme=system` so both palettes are exercised. The browser probes create fresh contexts without saved theme overrides.

```sh
python3 audit-run.py 1
node browser-probe.mjs 1
# Make corrections, repeat with 2 and 3, then:
node navigation-probe.mjs
node motion-interactions.mjs
```

No production credentials or user vaults were used. Browser navigation probes block non-read HTTP methods. Ariadne retains its default request safety policy. Workspace-local absolute paths in text artifacts are replaced by `$WORKSPACE`; timestamps and measurements are unchanged. Redundant SQLite/checkpoint files are excluded; the portable JSON and screenshots are retained. Rerunning the scripts regenerates paths from the current workspace.

## Validation and limitations

The extra navigation sweep covered eight app tabs × two widths × two themes. `mkdocs build --strict` passed. No Next.js production build or full suite was run on Hive. Earlier UI captures ran against installed CLI 0.32.0 in an isolated home and include first-run/shell states and a registry error: that CLI lacks the UI’s `--with-backend` option. `pass-3-source-cli`, `navigation-source-cli` and `motion-interactions-source-cli` are the final evidence against the checked-out Python source, using an isolated home with an empty `ariadne-demo` local binding and no secret values. Registry and approvals endpoints returned HTTP 200 with empty lists. The earlier evidence is preserved transparently. Therefore app finding counts across passes are not a strict same-data benchmark. The landing source was copied from gh-pages commit `d0c1e91`; the preview worktree received the same index changes as `site/index.html`. The installer and existing gh-pages history remain owned by their existing release flow.

For the source-backed Portunus rerun, put a `portunus` wrapper on PATH that invokes the environment Python without `-E`, set `PYTHONPATH` to the checkout’s `src`, and retain the isolated `PORTUNUS_HOME`. Use `REVIEW_REPO=portunus` for browser scripts, `REVIEW_NAV_DIR=navigation-source-cli` and `REVIEW_MOTION_DIR=motion-interactions-source-cli` for fresh output directories.
