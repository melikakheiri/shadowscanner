# ShadowScan v1.1 — Technical Audit Report (Reliability & Security Hardening)

- **Branch:** `wip/scope-integration`
- **Baseline HEAD:** `c6cc0f9` (merge: port-3000 local runner + %5C normalizer/no-store caching)
- **Method:** full code inspection of engine/analyzers/auth/config/DB/tests, baseline test run before any change, then phase-by-phase implementation with tests. No external targets were scanned; all verification used local lab fixtures only.

## Baseline test results (before v1.1 changes)

| Suite | Result |
|---|---|
| `python -m unittest discover -s tests -p "test_*.py"` | Ran 16 tests — **OK** |
| test_engine.py | 53/53 |
| test_source_scan.py | 58/58 |
| test_dashboard.py | 36/36 |
| test_assistant.py | 99/99 |
| test_analyzers.py / 2 / 3 / 5 / 6 | 46/46, 26/26, 27/27, 18/18, 15/15 |
| test_completion.py / completion2 | 113/113, 34/34 |
| test_security_review.py | 19/19 |
| test_smuggling.py | 6/6 |
| **Total script checks** | **550/550** |

## Confirmed findings (verified in current code) and fixes

| ID | Severity | Finding | Evidence | Fix |
|---|---|---|---|---|
| F1 | **High** | One long line (>3000 chars) made the *whole file* skipped (`reason: minified`) — silent coverage loss on minified/generated files | `core/source_inventory.py::_read_file` | Long lines are chunk-scanned with overlap; only recorded as `long_lines_chunked` |
| F2 | **High** | Source scan had no per-file isolation: any exception in rules/AST aborted the whole scan; failures were not recorded | `core/source_scanner.py::scan_inventory` | Per-file try/except + timeouts; failures recorded with kind+reason; scan continues |
| F3 | **Medium** | Scans were always reported `completed` even when files/analyzers failed (source: unconditional; web: despite analyzer failures) | `core/source_orchestrator.py`, `core/orchestrator.py` | Explicit `completed`/`partial`/`failed` status propagated to DB, phases, logs and reports |
| F4 | **Medium** | Regex quantifiers unbounded (`.*` in insecure-random and yaml-load lookahead) and long lines silently skipped | `core/source_rules.py` | Quantifiers bounded (`{0,160}?`, `{0,200}?`); input bounded by chunking; secret-value patterns stay `{8,}` because chunk size bounds total work (no coverage loss) |
| F5 | **High** | Production could run with an empty `API_KEY` (middleware pass-through was the only behavior; no environment separation) | `core/api_auth.py`, `config.py` | `APP_ENV` + fail-fast production validation at startup; secure key generation (`python -m core.api_auth`) |
| F6 | **High** | Default DB password (`shadowscan123`) only produced a warning | `config.py::security_warnings` | Production startup rejects the known default password with an actionable error |
| F7 | **High** | Missing `SECRET_KEY` silently auto-generated a file key (also in production); key-file race could regenerate/overwrite keys; corrupted key raised raw errors | `core/crypto.py` | Production requires explicit `SECRET_KEY`; exclusive-create key file; validate stored key; all key errors wrapped as `CryptoError`; `python -m core.crypto` generator. Existing env/file derivation unchanged (data preserved) |
| F8 | **Medium** | Wildcard CORS only warned; any-local-port CORS regex active in production too | `main.py`, `config.py` | Production rejects `*` at startup and disables the any-port regex (explicit allowlist only) |
| F9 | **Medium** | `cmd_blind` only used the hostname-resolved callback URL; on hosts resolving to `127.0.1.1`/unreachable addresses, local proofs silently missed (found by new integration tests, not by inspection) | `analyzers/cmd_blind.py::payloads` | Try both `listener.url` and `listener.local_url` (like XXE already did), local first for lab targets |
| F10 | **Low** | `.env.example` DATABASE_URL pointed at DB `shadowscanner` while `POSTGRES_DB=shadowscan` | `.env.example` vs `docker-compose.yml` | Aligned to `shadowscan` |
| F11 | **Low** | Backend discovery probed candidates sequentially (up to ~5.6s worst case) | `static/dashboard/app.js::resolveApiBase` | Parallel probes with `Promise.all`, candidate priority preserved |
| F12 | **Low** | Dashboard assets could be served stale from browser cache after `git pull` | `main.py` StaticFiles (no cache headers) | `Cache-Control: no-store` for dashboard paths + `?v=3` asset versioning |

## Claims checked and found incorrect / already handled

- **"_KV_RE catastrophic backtracking"** — no symbol named `_KV_RE` exists. The equivalent secret-literal rules use fixed alternations for keys; value quantifiers are unbounded but input is now chunk-bounded. No detection was removed.
- **"WebSocket is unauthenticated"** — false in current code: `api/routes/ws.py` requires the API key (query param or cookie, close code 4401) when `API_KEY` is set. Re-verified.
- **"Web analyzers have no failure isolation"** — false: the orchestrator already isolates per-analyzer exceptions and logs them. The defect was only that the final/phase status still said `completed` (F3).
- **ScopeGuard / Safeguard / engagement audit trail** — inspected and intentionally untouched.

## Test results after v1.1 changes

| Suite | Baseline | After |
|---|---|---|
| `unittest discover` | Ran 16 — OK | **Ran 48 — OK** |
| Original script suites (13 files) | 550/550 | **550/550** (3 expectations updated from "minified file skipped" to the new chunk-scanned behavior; counts unchanged) |
| New: `test_v11_reliability.py` | — | **22/22** (regex bounds, partial-scan statuses, timeouts/deadline, concurrency equivalence, config validation, production enforcement, Fernet handling, key generation, report completion rendering) |
| New: `test_v11_integration.py` | — | **10/10** (see coverage matrix below) |
| E2E with real PostgreSQL (`tests/e2e_smoke.py` via pgserver) | not run in sandbox | **PASS** (findings/fingerprints/triage/reports HTML·CSV·SARIF·JSON, quick scan completed, source scan completed with redaction, smuggling+h2c detection on lab server, WebSocket snapshot, cancel flow) |
| `ruff check --select F` on changed files | — | **clean** (one real bug found & fixed: `e` used before assignment in HTML report completion block) |

## Integration coverage (Phase 4) — vulnerable vs secure lab apps (in-process ASGI)

| Analyzer | Vulnerable fixture | Secure fixture | Result |
|---|---|---|---|
| SQL Injection (error-based) | DB error signatures on `'` | parameterized (static response) | finding / no finding ✔ |
| Reflected XSS | raw reflection of `<script>` payload | escaped/static response | finding / no finding ✔ |
| Open Redirect | 302 to external payload | relative-only redirect | finding / no finding ✔ |
| Path Traversal | `../` reads system-file content | basename allowlist | finding / no finding ✔ |
| XXE (file + HTTP callback) | entity resolved (file + listener fetch) | DOCTYPE ignored | finding / no finding ✔ |
| IDOR | other object's data by id change | 403 for foreign id | finding / no finding ✔ |
| Command Injection (passwd reflection) | shell echo wrapper | allowlist validation, no shell | finding / no finding ✔ |
| SSRF (callback) | server fetches attacker URL → listener hit | fetch blocked | finding / no finding ✔ |
| Request Smuggling / h2c | existing coverage retained: `test_smuggling.py` (6/6) + e2e lab desync detection in PostgreSQL run | `request_smuggling=false` disables (existing e2e check) | not duplicated in ASGI suite (needs raw-socket desync server by design) |

Detection is asserted on actual findings (category), reproducibility is via deterministic fixtures, and all targets are local lab services only. No 100%-coverage claim is made: analyzers not listed above rely on their existing unit suites (550 checks) plus the e2e lab run.

## Non-destructive verification (Phase 5)

| Active test | Verification |
|---|---|
| `upload_rce` | Integration test captures uploaded bytes: marker-only `echo` file (self-deleting PHP template), no `$_GET/$_POST/system/eval`; DELETE cleanup observed and file gone afterwards; secure fixture rejects executable extensions and stores nothing |
| `cmd_blind` | Integration test records every executed payload: each contains only a callback to the scanner listener (`curl/wget/nslookup/certutil/powershell Invoke-WebRequest` to listener URL); asserted absence of reverse-shell primitives (`bash -i`, `/dev/tcp`, `nc -e`, `socat`, `mkfifo`, `/bin/sh`); secure fixture executes nothing |
| SQLi dump | Opt-in only (`sqli_dump.rows`), sensitive columns redacted by default — existing `test_analyzers6.py::test_dump_redaction` (password column `[REDACTED]`, hash not leaked; nothing dumped without opt-in) |
| Slowloris indicator | By design 2 partial connections + one normal request, read-timeout indication only (existing unit test + code inspection) |
| Race / default-creds / smuggling | Bounded request budgets, lab-profile + engagement safeguard gates unchanged; default-cred attempts can cause account lockout on real targets — documented limitation, lab use only |

## Production configuration checklist

- [ ] `APP_ENV=production`
- [ ] `API_KEY` set to a generated secret (`python -m core.api_auth`) — never logged
- [ ] `SECRET_KEY` explicitly set (`python -m core.crypto`); never commit it; back it up (losing it loses AuthConfig credentials)
- [ ] `DATABASE_URL` with a strong unique password (not `shadowscan123`); `.env` not committed
- [ ] `CORS_ORIGINS` explicit allowlist, no `*`
- [ ] Backend reachable only as intended; dashboard/API keys not exposed in logs or error responses

## Known limitations / unresolved

- Per-file timeout is cooperative (checked between rules/files); a single regex call is bounded by chunk size (3000 chars) but not preemptible mid-call.
- File concurrency uses threads (GIL-bound); it gives isolation/determinism, not linear speedup for CPU-bound regex work.
- Callback-based proofs (SSRF/XXE/cmd_blind) require the target to reach the scanner listener; otherwise they degrade to tentative/blind evidence only.
- If no backend candidate responds, the dashboard retries discovery on the next action instead of caching a failure (by design); with the backend down, errors surface from the static origin.
- PostgreSQL e2e requires Docker or `pgserver` (CI `e2e-postgres` job runs it); it was executed successfully in the v1.1 verification environment via pgserver.
- Analyzer coverage is evidence-based per analyzer (unit + selected integration + e2e lab), not a blanket 100% detection claim.

## Release notes — ShadowScan v1.1

- Source scans are now failure-isolated with explicit `completed`/`partial`/`failed` status end-to-end (engine → DB → API → reports); incomplete scans are never presented as clean.
- Long-line/minified files are chunk-scanned instead of skipped; the two riskiest regex quantifiers are bounded; adversarial perf tests guard regressions.
- Resource limits are env-configurable (`MAX_FILE_SIZE`, `PER_FILE_TIMEOUT`, `MAX_SCAN_DURATION`, `MAX_CONCURRENT_FILES`) with hard caps and quiet validation.
- `APP_ENV` production mode fails fast on empty API key, default DB password, missing `SECRET_KEY`, or wildcard CORS; secure key generators added (`python -m core.api_auth`, `python -m core.crypto`); Fernet key-file handling hardened without breaking existing encrypted data.
- Web scans report `partial`/`failed` when analyzers fail; reports gain a completion block and duration.
- `cmd_blind` callback proof now tries both listener URLs (found via new integration tests).
- New test suites: `test_v11_reliability.py` (22) and `test_v11_integration.py` (10, ASGI lab vulnerable/secure + non-destructive proofs). Full offline suite: discover Ran 48 OK, 550 script checks unchanged, PostgreSQL e2e PASS, ruff (F) clean on changed files.
