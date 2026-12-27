# ShadowScan v1.1.1 — Security Remediation & Hardening Report

- **Baseline HEAD:** `74bd04c` (v1.1.0, branch `wip/scope-integration`)
- **Target version:** 1.1.1
- **Method:** mandatory pre-change inspection (HEAD/branch recorded, `docs/V1_1_AUDIT.md` read in full, each finding reproduced in code before fixing), test baseline established first, then targeted fixes preserving architecture/interfaces. All verification used local lab fixtures / mocked DNS only — no external targets were contacted.
- **Change management:** changes are uncommitted in the working tree (per task instructions: no automatic commit/push). Apply with `git add -A && git commit` after review, or apply the generated patch on a clean `74bd04c` checkout.

## A. Summary

Five verified audit findings were remediated: (1) encryption keys are now loaded from the single validated `Settings` object (`SECRET_KEY`/`FERNET_KEY` from process environment **or** `.env` file) instead of `crypto.py` reading `os.environ` directly, with fail-fast production validation; (2) production can no longer silently fall back to an embedded/local database or the built-in default `DATABASE_URL`; (3) the duplicate `ssti` rubric key (CRITICAL/9.8 shadowed by HIGH/8.1) was removed and `CWE_SEVERITY["CWE-1336"]` aligned; (4) Ruff is at zero errors and the CI lint job is strict (`continue-on-error` removed, full `ruff check backend`); (5) `ScopeGuard` now validates DNS resolution results (every resolved IP) and pins the actual connection to a validated IP (anti DNS-rebinding), including redirect hops and raw-socket/TLS analyzers.

## B. Finding-by-Finding Status

### Priority 1 — SECRET_KEY / FERNET_KEY — Status: FIXED AND VERIFIED

- **Original finding:** `config.py` (pydantic-settings) could load `SECRET_KEY` from `.env`, while `core/crypto.py` read `os.environ` directly and used raw `APP_ENV` from the process environment. A key present only in `.env` was therefore ignored (silent file-key generation in development; wrong-environment behaviour in production).
- **Root cause:** two independent configuration reads (`Settings` vs `os.environ` in `crypto.py`).
- **Files changed:** `backend/core/crypto.py`, `backend/config.py`, `backend/main.py`, `.env.example`, `backend/tests/test_v11_reliability.py` (hermetic crypto tests), `backend/tests/test_v111_remediation.py` (new).
- **Implementation:** `crypto.resolve_key(settings)` resolves the effective Fernet key from validated `Settings`: explicit `FERNET_KEY` first (must be a valid Fernet key, otherwise `CryptoError`), then `SECRET_KEY` with the **unchanged** SHA-256 derivation (existing encrypted credentials remain decryptable — no migration), then the `.secret_key` file **only outside production** (existing exclusive-create + validation behaviour preserved). `APP_ENV` is taken from `Settings.is_production`. `check_key_configuration(settings)` is called in the FastAPI lifespan right after `enforce_production_config()`: in production a missing/invalid explicit key fails startup; in development it generates nothing eagerly. `Settings` gained a `fernet_key` field (`FERNET_KEY` env / `.env`), and `production_config_errors()` validates FERNET_KEY format and requires `SECRET_KEY` or `FERNET_KEY` in production.
- **Tests added:** `CryptoSettingsTests` — key from `.env` file honoured, key from process environment, FERNET_KEY roundtrip + restart stability, SECRET_KEY derivation restart stability, invalid FERNET_KEY fails loudly (crypto + production config), production missing key fails and creates no file.
- **Remaining limitations:** if an operator switches from `SECRET_KEY`-derived keys to a *different* `FERNET_KEY`, previously encrypted AuthConfig passwords cannot be decrypted (by design of Fernet). Keep using the same `SECRET_KEY`, or set `FERNET_KEY` to the previously derived key, or re-enter credentials. No data migration is performed automatically (existing keys are never overwritten).

### Priority 2 — Production Database Fallback — Status: FIXED AND VERIFIED

- **Original finding:** `models/database.init_db()` silently fell back to a local TCP PostgreSQL scan and then an auto-installed embedded PostgreSQL (`pgserver`) whenever the primary database was unavailable — in any environment — with default credentials in the built-in URL.
- **Root cause:** fallback path in `init_db()` was environment-blind; the built-in default `DATABASE_URL` was indistinguishable from an explicitly configured one.
- **Files changed:** `backend/models/database.py`, `backend/core/local_fallback_db.py`, `backend/config.py`.
- **Implementation:** in production, `init_db()` attempts only the configured `DATABASE_URL` and raises a clear `RuntimeError` on failure (no embedded install, no silent switch). `autostart_enabled()` additionally returns `False` when `APP_ENV=production` (defence in depth). `Settings` now exposes `DEFAULT_DATABASE_URL`; `production_config_errors()` rejects an empty URL and the built-in development default (must be explicitly configured in production), in addition to the existing known-default-password rejection. Development/testing behaviour (local TCP scan + embedded pgserver fallback, `PGSERVER_AUTOSTART`) is preserved.
- **Tests added:** `ProductionDatabaseConfigTests` (default URL rejected, empty URL rejected, default password rejected, explicit strong URL passes) and `DatabaseFallbackTests` (production: fallback never called after primary failure; development: fallback path still works — mocked engine, labelled as mocked).
- **Remaining limitations:** production connection-failure handling is verified with mocked engine failures; no live production PostgreSQL was available in the sandbox. The development embedded-PostgreSQL path is verified live via the e2e suite (below).

### Priority 3 — SSTI Severity Collision — Status: FIXED AND VERIFIED

- **Original finding:** `CATEGORY_RUBRICS` contained two `"ssti"` keys; the second (HIGH/8.1) silently overrode the first (CRITICAL/9.8).
- **Root cause:** duplicate dictionary key (also caught by Ruff F601).
- **Files changed:** `backend/core/severity_rubric.py`.
- **Implementation:** removed the duplicate HIGH/8.1 entry; the single authoritative SSTI definition is CRITICAL / CVSS 9.8 / CWE-1336. `CWE_SEVERITY["CWE-1336"]` was aligned from HIGH to CRITICAL so CWE-based fallback scoring agrees with the category rubric. An AST scan of the whole rubric module confirms no other duplicate string keys (`RUBRIC`, `CATEGORY_RUBRICS`, `CWE_SEVERITY` clean).
- **Tests added:** `SstiRubricTests` — AST duplicate-key scan over the module, authoritative severity/score assertions, CWE mapping consistency, and `make_finding()` factory consistency (the same objects feed normalization, risk scoring and HTML/JSON/SARIF reports).
- **Remaining limitations:** none for this finding. No other severity values were changed.

### Priority 4 — Ruff and CI Enforcement — Status: FIXED AND VERIFIED

- **Original finding:** 124 Ruff errors on `backend/`; CI lint job used `continue-on-error: true` and only `--select F`.
- **Evidence (baseline, reproduced):** `ruff check backend` → **124 errors** (I001×39, UP017×21, W292×15, E402×11, UP035×5, B904×5, B023×4, B007×4, UP042×3, UP041×3, F401×3, E401×2, B905×2, W605×1, F601×1, UP031×1, UP037×1, W291×1, F821×1, UP012×1). 91 were mechanically fixable.
- **Files changed:** `.github/workflows/tests.yml` plus mechanical/manual fixes across `backend/` (import sorting, EOF newlines, deprecated-import/alias updates, `timezone.utc`→`datetime.UTC` alias, unused-import removal after side-effect review, E402 restructure in `main.py` by moving router/model imports to the top, `raise ... from exc` (B904), loop-variable bindings (B023), unused loop variables (B007), explicit `zip(..., strict=False)` (B905), printf-format removal (UP031), dead placeholder removal fixing the real F821 undefined-name bug in `upload_proof.py`, `str, Enum`→`StrEnum` (UP042, verified against actual `str()`/serialization usages and the full suites), duplicate SSTI key (F601, Priority 3), trailing-whitespace cleanup (W291), production CORS regex gating verified/reformatted in `main.py`).
- **CI:** removed `continue-on-error: true`; lint step now runs the full project configuration: `ruff check backend`.
- **Narrow, documented exceptions (per-line `noqa`, no global disables):** E402 in test modules where `sys.path` setup must precede backend imports (pre-existing pattern); F401 on side-effect model imports in `main.py` (`models.fingerprint`/`models.engagement` register tables); E731 on the pre-existing JWT cookie lambda. No rule categories were globally disabled.
- **Remaining limitations:** none — final `ruff check backend` reports zero errors.

### Priority 5 — ScopeGuard DNS/IP Validation — Status: FIXED AND VERIFIED (local/mocked; see limitations)

- **Original finding:** `ScopeGuard` validated URL syntax/host/port/path only. A permitted hostname resolving (or rebinding) to loopback/private/link-local/metadata addresses was not checked, and the HTTP library performed its own independent DNS resolution (TOCTOU).
- **Root cause:** validation happened only at the URL-name layer; connection establishment re-resolved DNS unchecked.
- **Files changed:** `backend/core/scan_policy.py`, `backend/core/scoped_http.py`, `backend/core/raw_http.py`, `backend/analyzers/tls_analyzer.py`, `backend/analyzers/request_smuggling.py`, `backend/analyzers/h2c.py`, `backend/analyzers/slowloris.py`.
- **Implementation:**
  - `parse_ip_literal()` normalises alternative IPv4 representations (single-integer decimal/hex, octal dotted parts via `inet_aton`) and unwraps IPv4-mapped IPv6, so encoded loopback/private forms cannot slip past as "hostnames".
  - `ScopeGuard.validate_resolved_ip()` rejects loopback/private/link-local/multicast/unspecified/reserved addresses **unless the IP is explicitly in scope** (literal-IP scope host, or `localhost` scope for loopback). Every resolved address must pass — one bad address rejects the whole resolution.
  - Real network traffic uses `_PinnedDnsTransport`: per request it resolves the host once (no caching), validates **all** results, then connects to the first validated IP by rewriting the URL host to that IP while preserving the original `Host` header and, for HTTPS, `sni_hostname` (certificate verification still binds to the original hostname when `verify=True`). Because the connection target is the validated IP literal, there is no second library-side resolution (rebinding-resistant by construction for this transport).
  - Redirects are followed manually by `ScopedHTTPClient` (existing architecture); every hop re-enters URL validation **and** the pinned transport, so each redirect destination is independently DNS-validated.
  - Raw-socket analyzers (`request_smuggling`, `h2c`, `slowloris`) now pass the `ScopeGuard` into `RawConnection`, which resolves, validates all addresses and connects only to a validated IP (TLS SNI stays on the original host). `tls_analyzer` resolves+validates through the scope and hands `tls_handshake()` a pinned `validated_ip` while keeping `server_hostname` on the original host.
  - Injected transports (`transport=` parameter, used by tests/mocks) bypass pinning by design and are documented as a test seam; production code paths never inject a transport.
- **Tests added:** `ScopeGuardDnsTests` (literal-parsing variants incl. integer/hex/octal/mapped forms, IP policy matrix, literal/`localhost` scope exceptions, redirect URL-layer rejections), `PinnedTransportTests` (IP pinning with Host/SNI preservation, private rejection before inner transport is touched, mixed public+private rejection, rebinding simulation where the second resolution turns private), `RawConnectionScopeTests` (rejection before `create_connection`, connects to validated IP). Live local integration: the PostgreSQL e2e suite's smuggling/h2c checks exercise the real raw-socket path against the local lab server through the new scope-pinned `RawConnection` (target addressed by literal `127.0.0.1`, explicitly in scope).
- **Remaining limitations (honest):** (1) No live public-DNS rebinding test was performed (policy: no external targets); DNS behaviour is verified with controlled fake resolvers and local fixtures. (2) Lab targets addressed by docker service names that resolve to container-private IPs will now be rejected unless addressed by literal IP — intentional fail-closed behaviour; use literal IPs (as the e2e/lab scripts already do). (3) The `llm.py` Ollama client talks to the operator-configured local LLM endpoint, not scan targets, and is intentionally outside ScopeGuard. (4) Injected test transports bypass pinning (test seam only).

## C. Test Results

Environment note: in the sandbox, dependencies were supplied via `PYTHONPATH=/tmp/pylibs` (equivalent to `pip install -r backend/requirements.txt` + `ruff` + `pgserver`); commands below are the canonical repository commands.

Baseline (before changes, HEAD `74bd04c`):

```
cd backend && python -m unittest discover -s tests -p "test_*.py"   → Ran 48 tests OK
ruff check backend                                                  → Found 124 errors
```

After remediation:

```
cd backend && python -m unittest discover -s tests -p "test_*.py"   → Ran 75 tests OK (48 existing + 27 new v1.1.1)
python tests/test_v111_remediation.py                               → Ran 27 tests OK
ruff check backend                                                  → All checks passed! (0 errors)
```

Individual script suites (all exit 0; check counts identical to the v1.1 baseline — no regressions):

```
test_engine.py 53/53 · test_source_scan.py 58/58 · test_dashboard.py 36/36 · test_assistant.py 99/99
test_analyzers.py 46/46 · test_analyzers2.py 26/26 · test_analyzers3.py 27/27 · test_analyzers5.py 18/18 · test_analyzers6.py 15/15
test_completion.py 113/113 · test_completion2.py 34/34 · test_security_review.py 19/19 · test_smuggling.py 6/6
→ 550 script checks, unchanged. Unittest-style suites (test_local_bootstrap, test_v11_integration, test_v11_reliability, test_v111_remediation): OK.
```

End-to-end (real embedded PostgreSQL via `pgserver`, local lab targets only):

```
cd backend && python tests/e2e_smoke.py   → exit 0 PASS
  (findings/fingerprints/triage, HTML/CSV/SARIF/JSON reports, quick scan completed,
   source scan completed with redaction, smuggling+h2c detection on lab server,
   WebSocket snapshot, cancel flow, assistant structured reply)
```

Syntax/type-adjacent checks: `python -m py_compile` on all touched Python files OK; `node --check backend/static/dashboard/app.js` OK; `import main` smoke OK (45 routes). The repository has no mypy configuration, so no separate type-check step exists. There is no frontend build step in this repository (vanilla JS dashboard) — `node --check` was used for `app.js`.

Test taxonomy: unit tests (unittest discover + new-file unit classes), mocked integration (DB fallback with mocked engine, pinned transport with `MockTransport` inner + fake resolvers, raw socket with patched `create_connection`), real local integration (e2e_smoke with embedded PostgreSQL + lab servers on loopback). Mocked tests are not claimed as proof of real network security; the live-network boundary verified for real is the loopback lab path (explicit literal-IP scope), while public-DNS behaviour is covered by controlled-resolver unit tests.

## D. Security Regression Assessment

- **Authentication / API_KEY:** unchanged (middleware, public-path exemptions, key generation). Production still fail-fasts on empty `API_KEY`.
- **WebSocket auth:** unchanged; `initLive()` now awaits the same API-base discovery before connecting.
- **CORS:** production gating of the any-local-port regex was verified present (from v1.1) and reformatted; production rejects wildcard origins at startup (config) — explicit allowlist only.
- **Audit logging / engagements:** untouched; e2e verifies audit trail creation.
- **Sensitive data exposure:** `security_warnings()` and error messages never print secret values (length/format problems only). Existing redaction behaviour verified by e2e (secrets redacted in reports) and existing suites.
- **HTML report escaping:** the v1.1 `esc` helper fix is retained; reports render in e2e. No template changes in this remediation.
- **Database credential storage:** AuthConfig encryption now always derives from the validated settings; derivation unchanged for `SECRET_KEY`, so existing rows remain decryptable. No credential values were migrated or regenerated.
- **Request header handling:** pinned transport preserves the original `Host` header and sensitive-header stripping on cross-origin redirects (existing behaviour in `ScopedHTTPClient` unchanged).
- **New vulnerability found during review:** none confirmed. One pre-existing F821 dead-code bug (`upload_proof.py` placeholder referencing `re` before import) was fixed as part of Priority 4; it was unreachable dead code (`if False else None`), not an exploitable issue.

## E. Deployment Notes (1.1.0 → 1.1.1)

Required production configuration (startup fails fast otherwise):

- `APP_ENV=production`
- `API_KEY` — generated secret (`python -m core.api_auth` from `backend/`)
- `SECRET_KEY` **or** `FERNET_KEY` — explicit encryption key (`python -m core.crypto`). If you previously relied on a `SECRET_KEY` in `.env`, it now works even if it is not exported in the process environment. If you switch to `FERNET_KEY`, it must be the key that can decrypt existing AuthConfig rows (the previously derived key), otherwise stored credentials become undecryptable and must be re-entered.
- `DATABASE_URL` — explicitly set with a strong unique password. The built-in development default (including its known password) is rejected at startup in production. There is no embedded/local fallback in production; from Docker use the compose `postgres` service, from a bare-metal install point it at your PostgreSQL.
- `CORS_ORIGINS` — explicit allowlist without `*`. The any-local-port regex is disabled in production.

Development/testing: unchanged conveniences (auto-generated `backend/.secret_key` file key when no explicit key is set, embedded/local PostgreSQL fallback, localhost CORS regex).

Migration: **no data migration required.** Encrypted credentials keep working with the same `SECRET_KEY` (derivation unchanged). Rollback: reverting to 1.1.0 is safe for data (same derivation), but reintroduces the findings above.

Dashboard serving notes: paste URLs must be clean paths — `%5C` file-picker URLs now redirect to the cleaned path automatically; after `git pull`, hard-refresh once (`Ctrl+F5`) if your browser cached older assets (the server now sends `no-store`).

## F. Remaining Risks

- Live production database failure behaviour is unit/mocked-verified; no production PostgreSQL smoke test was run against a real remote database in the sandbox.
- Public-DNS rebinding resistance is verified with controlled fake resolvers and local fixtures; no live public resolver test was performed (by policy). The design (resolve-once + connect-to-validated-IP + per-hop revalidation) removes the TOCTOU window for the real transport.
- Hostnames that intentionally resolve to private addresses (e.g., docker service names) are now rejected unless the literal IP is in scope — a deliberate fail-closed trade-off; lab setups should use literal IPs.
- Pre-existing v1.1 limitations carry over (cooperative per-file timeouts, thread-based file concurrency, callback proofs requiring listener reachability) — see `docs/V1_1_AUDIT.md`.
- The pinned transport is bypassed when a custom transport is injected (test seam). Production wiring never injects one; keep it that way.

## G. Release Recommendation

**READY WITH CONDITIONS**

Evidence: all five findings are implemented with targeted tests; the full offline suite (75 discover tests + 550 script checks), Ruff (0 errors), and the real-PostgreSQL e2e pass. Conditions: (1) deploy only with the production configuration checklist in section E (explicit `DATABASE_URL` with strong password, `SECRET_KEY`/`FERNET_KEY`, `API_KEY`, explicit CORS); (2) run one production smoke test against your real PostgreSQL before exposing the service; (3) lab/docker targets must use literal IPs under the new DNS policy.
