# Senior gap audit: OrbitRamp

2026-12-29 · Hackathon prototype / public Testnet beta (live Soroban Protocol 30 Testnet contract + local/deployable Node app, no real mainnet customer funds yet) · Read fully: `contracts/orbitramp-vault/src/lib.rs`, `circuits/orbitramp_claim.circom`, `lib/dkim.mjs`, `lib/bn254-prover.mjs`, `apps/web/server.mjs`, `apps/web/public/index.html`, `apps/web/public/dashboard.html`, `package.json`, `README.md`, `AUDIT.md`. Screens inspected live at `1440x900` and `390x844`: `/judge` and `/dashboard`.

> This is a gap-finding self-check, not an assurance audit. Closing these gaps brings
> the app close to what a senior engineer and designer would build; it doesn't certify
> that it is secure, production-ready or well designed.

---

## Verdict

**Senior Engineer:** The core Soroban contract, compiled Circom BN254 Groth16 circuit, and 105-check test pyramid are unusually solid for a hackathon build — real cryptography, real on-chain invariants, and clean atomic git history. The biggest gaps sit in the web/operations layer: unescaped `innerHTML` interpolation on user-supplied `.eml` fields/errors, unthrottled server-sponsored Testnet endpoints before public deployment, flat-file `.live-session.json` blinding state that doesn't survive ephemeral hosts or concurrent writes, and zero CI or `.env.example`.

**Senior Product Designer:** The editorial alabaster visual direction (`#fcfcf9`, electric cobalt `Silkscreen`, open-ground `/dashboard` with only the `.eml` receipt boxed) is distinctive and avoids typical AI dark-neon card soup. The main gaps are invisible keyboard focus states (`0` `:focus-visible` rules, `outline: none` on inputs), swallowed network-error states that leave `"Loading..."` stuck forever on `/dashboard`, a drifted 14–16 step font-size scale across two 1,100+ line HTML files, and a stale `28MS ZK` stat in the landing header after the real `snarkjs` prover upgrade (`~116ms`).

**Engineering: 7/10 · Design: 7/10**

| Engineering area | Score | One-line reason |
| :--- | :---: | :--- |
| 1. Security and access control | 6 | Strong on-chain auth/nullifier invariants, but `innerHTML` XSS surface and zero rate limiting or security headers on Express. |
| 2. Data model and integrity | 7 | Soroban uses integer stroops/cents with strict bounds, but local `.live-session.json` blinding state has no file lock or recovery backup. |
| 3. Architecture and boundaries | 6 | Clean contract/crypto separation, but `index.html` (1,137 lines) and `dashboard.html` (1,388 lines) duplicate styles, SVGs, and ledger logic. |
| 4. Error handling and resilience | 6 | Contract error enum is crisp, but 3 empty `catch {}` blocks swallow session/network failures silently. |
| 5. Testing and verification | 9 | 105/105 real tests across 7 disciplines (24 Rust, 35 crypto/fuzz, 17 HTTP, 6 perf, 9 E2E, lint, live Horizon verify), missing CI runner. |
| 6. Code hygiene and consistency | 7 | Clean atomic commits and zero `TODO`/mocks, but hardcoded contract IDs repeat across 6 files and monolithic HTML mixes CSS+JS. |
| 7. Performance | 8 | Real `snarkjs` Groth16 averages `116.5ms` with `+0.05 MB` heap delta and parallel RPC reads in `/api/live-state`. |
| 8. Operations and delivery | 5 | No GitHub Actions CI, no `.env.example`, no deploy manifest (`render.yaml`/`Dockerfile`), and no structured request logging. |
| 9. Dependencies and configuration | 7 | Minimal dependencies + committed lockfile, but `npm audit` flags 2 high-severity transitive `axios` issues in `@stellar/stellar-sdk` and env vars aren't validated at startup. |
| 10. Docs and developer experience | 8 | Strong Two-Tier `README.md`, `JUDGES.md`, `AUDIT.md`, and `AGENTS.md`, missing `.env.example`. |
| 11. Product and scope judgement | 8 | Tight, finished end-to-end claim + withdraw workflow with zero dead tabs or "coming soon" stubs. |

| Design and UX area | Score | One-line reason |
| :--- | :---: | :--- |
| 1. Hierarchy and layout | 8 | Clear single primary action per view, generous whitespace, and open-ground `/dashboard` (only `.eml` receipt boxed). |
| 2. Typography | 6 | Distinctive `Silkscreen` + `Inter` pairing with `tabular-nums`, but 14–16 ad hoc `font-size` values instead of a locked 5–7 step token scale. |
| 3. Colour, contrast and theming | 8 | Cohesive alabaster + cobalt palette with restrained semantic colors; a few raw hexes sit outside `:root`. |
| 4. Component consistency | 7 | Clean underlined tabs and buttons, but CSS tokens and table/KV markup are copy-pasted between `index.html` and `dashboard.html`. |
| 5. Navigation and information architecture | 8 | Clear 5-view sidebar matching user mental model; adversarial tests cleanly separated into `Security Proofs`. |
| 6. Core flows and feedback | 7 | Guided 2-step on-ramp + live 3-stage pipeline works end-to-end, but button shows no elapsed progress during ~5s Testnet finality. |
| 7. Forms and input | 7 | Visible labels, numeric bounds (`1–500`), drag-and-drop `.eml`, but lacks inline validation message before submit when amount is out of range. |
| 8. States: loading, empty, error, success | 6 | Success/rejection states are clear, but failed `/api/live-state` silently leaves `"Loading..."` stuck with no retry button. |
| 9. Accessibility | 5 | `0` `:focus-visible` rules, `outline: none` on inputs (`dashboard.html:311, 352`), missing `role="tab"`/`aria-selected` and `aria-live` announcements. |
| 10. Responsive and mobile | 8 | Verified `0` horizontal overflow at `390x844` on both `/judge` and `/dashboard` with clean mobile tab strip. |
| 11. Copy and microcopy | 7 | Plain, honest copy with zero hype; stale `28MS ZK` label in `index.html:661` lags the real `~116ms` Circom prover. |

---

## Fix first

1. **[Engineering · High · S] Escape all dynamic strings before `innerHTML` (or use `textContent`):**
   - *Why a senior cares:* Uploading a crafted `.eml` whose `d=` domain or error string contains HTML/JS injects executable script into the browser (DOM XSS).
   - *Evidence:* `apps/web/public/dashboard.html:1059, 1079, 1107, 1147, 1186, 1227, 1243, 1273, 1293` and `apps/web/public/index.html:1025, 1044, 1061, 1073, 1083`.
   - *Fix:* Add a 6-line `escapeHtml()` helper and wrap every dynamic field (`out.error`, `out.dkim.domain`, `auditorView`, `txHash`), or build DOM nodes with `textContent`.

2. **[Engineering · High · S] Add rate limiting & security headers before public hosting:**
   - *Why a senior cares:* `POST /api/issue-receipt` generates RSA-2048 keys/signatures and `/api/prove-and-settle` + `/api/withdraw` spend server-sponsored Testnet XLM; an open public endpoint can be drained or CPU-flooded in seconds.
   - *Evidence:* `apps/web/server.mjs:27–28` (`app.use(cors())`, zero rate limiter, zero `X-Content-Type-Options`/`X-Frame-Options` headers).
   - *Fix:* Add a lightweight in-memory IP rate limiter (e.g., 15 POSTs/min per IP) and standard security headers in `apps/web/server.mjs`.

3. **[Design · High · S] Add keyboard `:focus-visible` rings, `aria-selected`, and `aria-live`:**
   - *Why a senior cares:* Keyboard-only users cannot see which tab, sidebar item, or input is focused (`outline: none` on inputs + `0` `:focus-visible` rules).
   - *Evidence:* `apps/web/public/dashboard.html:311, 352` (`outline: none`); `0` `:focus-visible` rules across both HTML files.
   - *Fix:* Add `:focus-visible { outline: 2px solid var(--cobalt); outline-offset: 2px; }` globally, add `role="tab"` + `aria-selected` in `switchView()`, and add `aria-live="polite"` to `#dashResult`.

4. **[Design & Engineering · Medium · S] Surface network/RPC errors with Retry instead of swallowing `catch {}`:**
   - *Why a senior cares:* If Stellar Testnet RPC blips or times out, `/dashboard` stays stuck on `"Loading..."` forever and `loadSession()` silently zeros out a corrupted session file without logging.
   - *Evidence:* `apps/web/public/dashboard.html:1324, 1379` (empty `catch {}`); `apps/web/server.mjs:54`.
   - *Fix:* Log `loadSession()` parse errors explicitly, and render an inline `"Testnet RPC unreachable — Retry"` link in `refreshLiveState()` on failure.

5. **[Engineering · Medium · S] Add `.env.example`, GitHub Actions CI, and `render.yaml`:**
   - *Why a senior cares:* Reviewers expect CI running `npm test` on every push and a `.env.example` documenting required variables.
   - *Evidence:* `Test-Path ".github"` = `False`; `Test-Path ".env.example"` = `False`.
   - *Fix:* Commit `.env.example` (blank values), `.github/workflows/ci.yml` (running `test:crypto`, `test:e2e`, `check:words`, and Rust `cargo test`), and `render.yaml` for 1-click public deployment.

6. **[Design · Low · S] Update stale `28MS ZK` metric in landing header:**
   - *Why a senior cares:* Saying `28ms` when the real Circom `snarkjs` prover now runs in `~116ms` (`test:perf` avg) looks unverified to a careful technical judge.
   - *Evidence:* `apps/web/public/index.html:661` (`<span id="heroClock">28MS ZK</span>`) and `README.md:3` (`28ms BN254 proofs`).
   - *Fix:* Update to `~116ms` (or `Sub-200ms ZK`) matching the latest `npm run test:perf` measurement.

---

## Engineering findings

### Security and access control
- **High · effort S · Unescaped `innerHTML` DOM XSS surface:** `dashboard.html:1059–1293`, `index.html:1025–1083`. Escape all dynamic strings before inserting into HTML.
- **High · effort S · No rate limiting or security headers on sponsored endpoints:** `apps/web/server.mjs:27–28, 307, 360, 476`. Add per-IP rate limit and `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

### Data model and integrity
- **Medium · effort M · Non-atomic `.live-session.json` blinding accumulator:** `apps/web/server.mjs:47–60, 440–455`. Concurrent requests can race on `fs.writeFileSync`, and an ephemeral host restart drops the local blinding scalar needed to open the on-chain Pedersen commitment. Add an in-process write queue and let users download/copy their `(totalCents, totalBlinding)` recovery receipt.

### Architecture and boundaries
- **Medium · tell · effort M · Monolithic HTML files with duplicated CSS/JS:** `apps/web/public/index.html` (1,137 lines) and `apps/web/public/dashboard.html` (1,388 lines) duplicate `:root` tokens, Aperture Split SVG, and ledger rendering. Extract shared `tokens.css` if adding more screens.

### Error handling and resilience
- **Medium · tell · effort S · Swallowed `catch {}` blocks:** `apps/web/server.mjs:54`, `apps/web/public/dashboard.html:1324, 1379`. Replace with explicit logging and user-facing retry states.

### Operations and dependencies
- **Medium · effort S · Missing CI workflow and `.env.example`:** No `.github/workflows/` and no `.env.example`.
- **Medium · effort S · 2 high-severity transitive `axios` advisories in `@stellar/stellar-sdk@17.5.0`:** Reported by `npm audit --omit=dev` (`GHSA-6746-99mh-37fc`, `GHSA-26pv-57r2-4g6r`). Track upstream `@stellar/stellar-sdk` patch or pin `overrides.axios`.

---

## Design and UX findings

### Accessibility
- **High · effort S · Missing `:focus-visible` & `outline: none` on inputs:** `dashboard.html:311, 352`, `0` `:focus-visible` rules across both pages. Add a 2px cobalt focus ring and `aria-selected`/`aria-live` attributes.

### Typography & Tokens
- **Medium · tell · effort S · Ad hoc font sizes & stray hex colors:** `16` distinct `font-size` values and `28` hex literals in `index.html`; `14` font sizes and `15` hex literals in `dashboard.html`. Consolidate into 6 `--text-*` tokens and move stray hexes (`#1e40af`, `#f8faff`) into `:root`.

### States & Copy
- **Medium · effort S · Stuck `"Loading..."` on RPC failure:** `dashboard.html:1324` swallows errors silently; show an inline retry control.
- **Low · tell · effort S · Stale `28MS ZK` copy:** `index.html:661` and `README.md:3` still show the pre-Circom `28ms` number instead of the current real `snarkjs` `~116ms` benchmark.

---

## What reads as AI-generated

- **Monolithic single-file HTML pages (1,137 and 1,388 lines)** with duplicated CSS/JS between landing and dashboard.
- **14–16 ad hoc `font-size` declarations** (stepping by `0.5px`: `11px`, `11.5px`, `12px`, `12.5px`, `13px`, `13.5px`, `14px`, `14.5px`, `15px`, `15.5px`) instead of a disciplined 5–6 step scale.
- **Empty `catch {}` blocks** (`dashboard.html:1324, 1379`, `server.mjs:54`) swallowing errors instead of designing failure states.
- **Hardcoded fallback contract IDs** repeated in 6 separate files instead of deriving from one manifest.

---

## Already at senior level

- **Real on-chain cryptography & invariants:** Compiled Circom R1CS circuit (`circuits/orbitramp_claim.circom`) + real `snarkjs` BN254 Groth16 proofs verified natively by Soroban Protocol 30 `CAP-0074` (`CARZWY5FOIAFA3ZEW5OQQZFUWIDUEPT5VIDSGYISXG2XSG4AMHEYCSSP`), with real integer stroop math, permanent nullifier burns, and `env.auths()` access control.
- **105/105 multi-layer test pyramid (`npm test`):** 24 Rust contract/property/conservation tests, 35 crypto/pairing/Pedersen fuzz tests, 17 HTTP boundary tests, 6 perf/concurrency stress tests, 9 E2E checks, word lint, and live Horizon verification — all passing with `exit 0`.
- **Radical honesty & secret hygiene:** Zero secrets leaked across 28 tracked files; `shortcut:` comments in code and an explicit `What Is Real and What Is Simplified` table in `README.md`.
- **Restrained open-ground UI:** Zero dark-neon box soup on `/dashboard` (only the physical `.eml` receipt is boxed), `0` horizontal overflow on `390x844` mobile, and clean atomic git commit history (17 focused commits).

---

## Not checked

- Live public hosted URL under external traffic (app currently runs on `localhost:3030` only).
- Real bank `.eml` uploaded from an external Gmail/Apple Mail export via live DNS `TXT` lookup (verified with RSA-2048 fixtures and unit tests; live DNS path depends on external resolver).
- Screen-reader / automated `axe-core` audit in browser.

---

## Re-audit when

- After closing the 6 **Fix first** items (XSS escaping, rate limit + headers, `:focus-visible` + ARIA, error retry states, `.env.example` + CI, stale `28ms` copy).
- Immediately after deploying to a public Render/Railway URL to verify live HTTPS headers, CORS, and ephemeral-disk behavior.
