# Pantheon Ways of Working

> Managed by Vulcan (`vulcan baseline --apply` / `vulcan nurse` / `vulcan provision --kickoff`). Applies to every Pantheon and product repo and mirrors the top-level operator rules stored in Mnemosyne (`scope: top`).

## 1. The Full Hive Loop (mandatory for every repo)

Every piece of work across every Pantheon and product repo runs the complete Hive loop — never skip steps or jump straight into ad-hoc untested code:

1. **Plan:** Define the epic/story spec, acceptance criteria, system boundaries, and Multica tickets before writing code. Track planning artifacts and decisions in `.pHive/` / `docs/` and Multica.
2. **Grill:** Pressure-test and collaboratively review the plan and architecture before building — challenge assumptions, trust boundaries, scope creep, edge cases, and Pantheon contracts early while changes are cheap.
3. **Execute:** Branch from the repo's working branch (`dev` / `development`) as `<ticket-id>-<short-slug>`, push immediately, commit small focused increments referencing the ticket, and keep `.pHive/` and Multica updated as you go.
4. **Test (local, mandatory before every PR):** Run the full local test, lint, typecheck, and build suite **before** opening or updating any PR. Cite the exact commands and pass/fail results.
5. **Verify (local Pantheon integration gate + independent review):** Run the full local integration test gate hitting all parts of the app before merge, and obtain an independent reviewer verdict backed by live evidence. Absent evidence never counts as a pass.
6. **Ship & feed back into Pantheon:** Review closer merges approved PRs to the working branch (`dev` / `development`); promote to `main` via release PR after full integration verification. Feed progress, durable decisions/lessons (Mnemosyne), ticket states (Multica), and god/product registry updates (`pantheon.gods.yaml`) back into Pantheon so the whole swarm stays aligned.

## 2. Local testing before every PR (non-negotiable)

- **Run the full local test, lint, typecheck, and build suite BEFORE opening or updating any PR.** Never push untested code and wait for GitHub Actions to tell you whether it passes — that is lazy, bad engineering practice, and wastes CI minutes and money.
- In your PR description / ticket handoff, list every acceptance criterion with exact verification commands and pass/fail results.
- **`scripts/verify` is the one local check.** It runs the repo's build, lint, typecheck and tests and is the same script the Pantheon gate runs. Never make it pass trivially: a repo with no tests gets tests, not an empty script.
- **Enable the pre-push hook once per clone:** `git config core.hooksPath .githooks`. `.githooks/pre-push` runs `scripts/verify` before every push and refuses direct pushes to `main` and the working branch.

## 3. Pantheon merge gate (run by Pantheon agents, not GitHub Actions)

- The repo's merge gate is its **Pantheon gate steps**: the tenant registry's `gate_steps` (seeded from the repo's `pantheon.gods.yaml` entry, registered by Vulcan; by default `verify` → `scripts/verify`). The build lane runs them and reports them in the PR body's `<!-- pantheon-gate -->` block.
- The review closer merges into the working branch (`dev` / `development`) only on a fresh GATE-PASS for the PR's head commit.

## 4. GitHub Actions is not used

- Do **not** add `.github/workflows` (no `ci.yml`, no `promote.yml`). Tests run locally and the merge gate runs through Pantheon. `vulcan maintain` reports an existing `.github/workflows` directory as drift to remove.
- **NEVER stop, block, refuse to work, refuse to review, refuse to merge, or escalate because a GitHub Actions run is missing.** There is none to wait for; your local tests and the Pantheon gate are the evidence.

## 5. Git flow & PR hygiene

- Branch from the repo's working branch (`dev` unless the repo's own docs say `development` or `develop`) as `<ticket-id>-<short-slug>`, push immediately, commit and push as you go.
- Update with `git merge origin/<working-branch>` — **never rebase, never force-push**.
- Target PRs to the working branch (`dev` / `development`). Releases promote the working branch → `main` via a release PR after full integration testing.
- Use real git identities and ticket-referenced commit messages; never placeholder authors (`x@x`, `t@t`).

## 6. Pantheon systems & autonomous execution

- **Task tracking (Multica):** `hive.config.yaml` uses `task_tracking.adapter: multica`. Track work, status transitions, and handoff comments on the Multica ticket.
- **Memory (Mnemosyne):** Recall `top` and this repo's Mnemosyne scope before making architectural assumptions; record durable decisions, progress milestones, and corrections so lessons persist across the swarm.
- **Secrets (Portunus):** Never commit or print secrets, tokens, or personal credentials. Resolve runtime secrets through Pantheon's `core-api` `/api/secrets/inject` facade.
- **When to escalate (Consus) vs. decide:** Only escalate genuine human decisions (live money/billing switches, brand/product direction, irreversible external actions). Do **not** stop to ask basic process, git-flow, CI, or tooling questions answered here.

## 7. Product standard: full UI, runs on its own, ends as a download

- **Every product has a full UI for everything it holds and does.** Every entity it stores can be seen and edited there, and every action it takes can be started or watched there.
- **It runs on its own**, with its own local store, for somebody who has no Pantheon.
- **It ends as an app ordinary people can download** (desktop and/or mobile).
- **Links to other products go through adapters and are optional.** The product still works when none of them is there.
- Declare where the repo stands in `.pHive/project-profile.yaml` (`kind`, and `product_standard`: `ui`, `runs_alone`, `download`, `links_optional`). Libraries and one-off tools set `kind: library` / `kind: tool` and are exempt only with a written `exempt_reason`. `vulcan maintain` reports each item for every repo.
- **A new product without a UI plan gets a planning ticket, never generated code.** Plan the UI (entities, actions, screens, local store, download target, optional links) first; build tickets come from that plan. See Vulcan's `docs/product-standard.md`.

## 8. Use the hive's skills, by name (mandatory)

Work runs through the `plugin-hive` skills. Do not do by hand what a skill below covers, and never swap in your own version of a skill the owner named: its agents, steps and output files are the point.

| Work                                   | Skill                                                                                         |
| -------------------------------------- | --------------------------------------------------------------------------------------------- |
| Set up a repo or project               | `/plugin-hive:kickoff`                                                                        |
| New bug or idea                        | `/plugin-hive:triage`                                                                         |
| Plan anything larger than a small fix  | `/plugin-hive:plan` (it calls `grill`)                                                        |
| Build planned stories                  | `/plugin-hive:execute`                                                                        |
| Colours, type, spacing, voice          | `/plugin-hive:brand-system`                                                                   |
| Logo                                   | `/plugin-hive:logo-exploration`                                                               |
| Design tokens                          | `/plugin-hive:design-system`                                                                  |
| New screen, flow or page               | `/plugin-hive:design`, then `/plugin-hive:design-review`                                      |
| Built screen against its design        | `/plugin-hive:visual-qa`                                                                      |
| Motion and finish                      | `/plugin-hive:polish-audit`                                                                   |
| Tests                                  | `/plugin-hive:test`                                                                           |
| Review of a change                     | `/plugin-hive:review`; `/plugin-hive:security-review` when it touches trust, secrets or input |
| Evidence for each acceptance criterion | `/plugin-hive:verify`                                                                         |
| Release                                | `/plugin-hive:ship`                                                                           |

- **Order for anything with a UI:** brand, logo, tokens and motion rules are settled before the first screen is built, so every screen is built with them. Ariadne judges contrast in light and dark, and motion once its motion grading is available, before release.
- **A tool the skill needs is missing** (an MCP server, an image model): run the same skill with another provider through Portunus. If that fails too, say which step did not run. Do not quietly replace the step.
- **No plugin in your harness** (Codex, Gemini and others): read the skill's `SKILL.md` from the plugin and follow it step by step.
- In the PR or ticket, name the skills you ran.
