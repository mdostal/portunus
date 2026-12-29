# Lessons learned — portunus-chrome-credential-writeback

## What shipped

Five of six stories reached `dev`. The scope followed the operator decisions in
design-discussion.md §6 (2026-12-08):

- Q1 = (b): Portunus-owned test profiles only.
- Q2: no extension.
- Q3: CSV driver dropped.
- Q4: standalone command first.
- Q5: consent on the Portunus side.

| Story | Ticket / PR | What |
|---|---|---|
| 01-spike-chrome-write-paths | PANT-1422 / #267 | Live spike on Chrome for Testing 153 / Linux: findings F1–F7 in `spike-results.md` |
| 02-writeback-plan-preflight | PANT-1423 / #297 | `chrome_writeback.plan()`, `portunus browser update --dry-run`, shared `chrome:` parser |
| 03-native-messaging-host | PANT-1424, **cancelled** | Not built (Q2: no extension, so no carrier) |
| 04-delivery-drivers | PANT-1425 / #298 | Driver B only: `chrome_writeback_cdp.py`, CDP on `chrome://password-manager` → `chrome.passwordsPrivate.changeCredential` in a Portunus-owned `--user-data-dir` |
| 05-verify-audit-rotation-sink | PANT-1426 / #299 | `portunus browser update`: consent, delivery, `ChromeBackend` read-back with SHA-256 compare and a row count of 1, one `chrome.writeback` audit entry per outcome |
| 06-closeout | PANT-1427 (this PR) | Live proof harness and artifacts, the bugs it found, docs, 0.35.0, follow-ups |

Only one driver exists, `cdp-test-profile`. Driver A (extension plus native host, the only route to
real profiles) and driver C (CSV import) were not built. No code writes `Login Data`.

## Live proof: what was verified, and what wasn't

The harness is `scripts/chrome_writeback_live_proof.py` and its artifacts are in `proof/`. Each run:

1. Builds a throwaway 0700 temp profile.
2. Seeds a dummy login for `http://localhost:8765/login` / `portunus-proof-user` through
   `chrome.passwordsPrivate.addPassword`.
3. Runs the product path: `plan()`, then `chrome_writeback_update.update(..., yes=True)`.
4. Writes an artifact of SHA-256 digests plus value-free metadata (results, row counts, booleans).
   `write_artifact` refuses to write if either dummy value appears anywhere in the artifact, keys
   included.
5. Deletes the profile.

The old and new values are random per run and never printed.

**macOS: Chrome stable 158.0.8127.108, darwin-arm64 (hive). Partially verified.**
`proof/macos-chrome158-mock-keychain.json`:
- Seed: ok, 1 row. Plan: driver `cdp-test-profile`, store `profile`.
- Delivery: `stored`, in the `DEVICE` store.
- The row's ciphertext changed (`ciphertext_before_sha256` ≠ `ciphertext_after_sha256`). So
  Chrome did rewrite the row; this does not show which value it now holds.
- Audit: exactly 1 `chrome.writeback` entry, holding neither value.
- Overall result: **`verify_failed`**.

**Not verified on macOS: that the stored value's digest equals the new value's.** All three
routes failed:

1. **`ChromeBackend` read-back.** The agent session's login Keychain is locked
   (`security find-generic-password` → rc 36, "interaction not allowed"). Without
   `--use-mock-keychain`, `addPassword` resolves but saves no row at all
   (`proof/macos-chrome158.json`: "resolved-but-no-row-saved"). With the mock keychain the row
   saves, but `macos_key()` still needs the real Keychain.
2. **Decrypting the mock-keychain blobs.** Chrome 158 writes `v11` blobs under
   `--use-mock-keychain`. `chrome_crypto` could not decrypt them with Chromium's mock password at
   1003 or 1 iterations. **Unverified concern:** current macOS Chrome stable may also write `v11`
   for real profiles. Checking a real profile is outside this epic's security bar, so it was not
   done (#301).
3. **In-browser digest.** `chrome.passwordsPrivate.requestCredentialsDetails` was refused, so the
   in-page hash could not run. This most likely means macOS requires OS reauth.

**Update (PANT-2975, 2026-12-19): `v11` explained, digest proven with the mock Keychain.**
On macOS, `v11` is not a new cipher. Chromium's `KeychainKeyProvider` with
`kKeychainKeyProviderUserDataDirProtection` (on by default) encrypts rows in any non-default
`--user-data-dir` as `v11`, with PBKDF2 salt `pepper` instead of `saltysalt`. The Keychain item,
the 1003 iterations, AES-128-CBC and the fixed IV are unchanged. Rows in the default user data
directory stay `v10`. The mock Keychain's password is `mock_password`. Route 2 failed only because
of the salt. Sources: `components/os_crypt/async/browser/keychain_key_provider.mm`,
`chrome/browser/browser_process_impl.cc`, `chrome/common/chrome_features.cc`, and
`crypto/apple/fake_keychain_v2.mm` in Chromium main. `chrome_crypto.macos_key(version)` now picks
the salt from the row's prefix.
`proof/macos-chrome159-mock-keychain.json` (Chrome 159.0.8154.112, hive): the stored row is `v11`.
Decrypted with the mock key, its SHA-256 equals the new value's and not the old one's.
Still open: `ChromeBackend`'s read-back against a real, unlocked login Keychain. That needs a
logged-in GUI session. The default-directory `v10` path is the one that has always worked.

**Linux: Chrome for Testing 147.0.7727.15, linux-x86_64 (example-host). Verified.**
`proof/linux-cft147.json` (default store, `--no-sandbox`) and `proof/linux-cft147-basic-store.json`
(plus `--password-store=basic`):
- Seed: ok, 1 row. Plan: driver `cdp-test-profile`, store `profile`.
- Delivery: `stored`, in the `DEVICE` store.
- Verify: `ChromeBackend` read-back matched (`verify_matched: true`, `verify_rows: 1`).
- In-browser digest: `in_browser.equals_new: true`, `equals_old: false`, 1 matching row.
- The row's ciphertext changed. Audit: exactly 1 `chrome.writeback` entry, holding neither value.
- No stale `SingletonLock` after either Chrome exited; the seed Chrome exited with code 0.
- All six runs after the `v10` fix (three per store) gave the same result. The reviewer's
  independent run on Playwright Chromium 159 also returned `stored` with a matching verify.

The driver B live pytest (`test_live_cdp_driver_updates_a_throwaway_profile_row`) is not skipped
on example-host: without `PORTUNUS_TEST_CHROME`, `_live_chrome()` falls back to a Playwright Chromium
under `~/.cache/ms-playwright/`, so it runs in the gate. An earlier draft of this file said it
had never run; that was wrong.

**Not tested anywhere:**
- **Google-account store:** there was no signed-in throwaway account (spike F4, #302).
- **Linux keyring (`v11`) rows end to end:** every Linux run stored `v10` (public-key) blobs, so
  verify through a Secret Service / KWallet key was not exercised (#302).
- **Windows:** blocked on #181. `ChromeBackend` refuses Windows, so verify cannot run there.

## Bugs the live proof found

1. **Headless-created profiles were invisible.** Headless Chrome 158 on macOS writes no
   `profile.info_cache` to `Local State`. `discover_profiles` therefore found nothing, and `plan()`
   raised `NoSuchProfile` on a fresh test profile. Fixed: discovery falls back to `Default` /
   `Profile N` dirs that hold `Preferences` or `Login Data`.
2. **A key-fetch failure crashed verify.** `ChromeCryptoError` from `macos_key()` escaped
   `ChromeBackend.access()`, so `update` crashed instead of reporting `verify_failed`. Fixed: it is
   now wrapped in `BackendError`.
3. **Leftover port file read as the new one (fixed) and leftover lock (not fixed, #300).** A Chrome
   that has just exited leaves `DevToolsActivePort`. `LaunchedChrome` accepted any port file
   within a 1 s mtime tolerance, so a relaunch right after the seed Chrome connected to a dead
   port and failed with `error:cdp`. This is what made the live pytest flaky in the example-host gate.
   On example-host, the unchanged test failed 19/20 runs at load ~45 and 12/12 at load 10–29; with the
   port file removed after seeding it passed 12/12. Fixed without deleting anything: the driver
   snapshots the file before launch and accepts only a rewritten one (12/12 live passes on
   example-host afterwards). Separately, headless Chrome 158 on macOS leaves `SingletonLock` on every
   exit (`Browser.close` crashes with rc -10/-11, and a clean SIGTERM leaves the lock too), so the
   next run hits `ProfileInUse`. The harness clears its own lock; the driver deletes nothing, so
   changing that is still #300. Linux left no lock.
4. **Linux `v10` rows failed to decrypt when a keyring was running.** Linux Chromium writes `v10`
   only with the public `peanuts` key (a keyring key gives `v11`). `ChromeBackend` asked the
   keyring first, and on a desktop session with KWallet running it applied that key to a `v10`
   blob ("invalid PKCS7 padding"), so verify returned `verify_failed` with both the default and
   the basic store. Fixed: a Linux `v10` blob always uses the public key. Before the fix, the
   failing run did fetch example-host's real "Chrome Safe Storage" keyring password to derive a key. It
   was never printed or stored, and no real saved login was read.

None of these showed up in the unit tests. Every one needed a real Chrome binary.

## Corrections to planning

- **Story 01 AC1 / AC4 / AC5** (ChromeBackend read-back, account store, Chrome stable CSV import)
  were only partly met; the spike recorded the gaps. F7 (Linux decrypt) became #266, now closed.
- **F1 changed the consent model.** The plan assumed Chrome's own "Update password?" bubble was
  the consent step. Chrome updates without a prompt, so consent moved into Portunus (Q5:
  interactive confirm or `--yes`, recorded in the audit entry).
- **Story 03 and driver A were not built** (Q2). Story 04's extension ACs (sentinel echo test,
  MAIN-world capture test) have no code to apply to. **Story 04 AC4** ("user dismisses Chrome's
  update bubble") was met only in the sense that `dismissed` means the operator declined the
  Portunus confirm, because no bubble appears.
- **Story 05 AC4** (`--also-update-chrome` rotation sink) was not built (Q4, #303).
- **Story 06 AC1** says the artifact holds "only SHA-256 digests". It holds digests plus
  value-free metadata (results, counts, booleans, platform). `check_artifact` enforces that no
  value appears and that every `*_sha256` field is a 64-hex digest.
- **The research brief expected to verify through `ChromeBackend` on every platform.** On macOS
  that needs an unlocked login Keychain, which an unattended agent session doesn't have. A macOS
  proof has to be run from a logged-in GUI session.

## Follow-ups filed

- #300: headless macOS Chrome leaves `SingletonLock`; driver B hits `ProfileInUse` on the next
  run. The stale `DevToolsActivePort` half is fixed in this PR.
- #301: macOS digest equality not proven (locked Keychain, `v11` mock blobs, details refused);
  does `chrome_crypto` read Chrome 158+ macOS blobs?
- #302: live-run driver B against the Google-account store, and a Linux keyring (`v11`) row.
- #303: `--also-update-chrome` rotation sink (Q4).
- #304: record of what was not built: real profiles / driver A, and driver C dropped.
- #181: Windows. A comment there notes that write-back is blocked on it too.
