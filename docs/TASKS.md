# EntraGuard — tasks

The single list of what's next. Move an item to **Done** with its release when it ships; keep reasons with the items so priorities can be re-judged later. Context is in [CONTEXT.md](CONTEXT.md), past decisions in [MEMORY.md](MEMORY.md).

## Next up

1. **Run the API container as non-root.** Worker and scheduler already do. Blocker: existing `users_data` volumes are root-owned. Needs an entrypoint that fixes ownership once and then drops privileges, tested against both a fresh and an existing volume.
2. **Alembic migrations** in place of `Base.metadata.create_all`. Every schema change currently needs a hand-written `ALTER TABLE` in UPGRADE-NOTES.
3. **Move users into Postgres** (after 2). Removes the JSON file, gives proper uniqueness and an `updated_at`, and lets API replicas share users.
4. **Server-side exceptions and "fixed" markers.** They live in each browser's `localStorage`, so two admins see different exception lists and nothing is audited.
5. **Scan a P1 and a P2 tenant.** The only real tenant scanned so far is free, so the 53 licence-gated checks (Conditional Access, PIM, Identity Protection, sign-in logs) have never run against real data. Expect bugs like the ones v2.6.0 fixed.
6. **Compare a real scan against Maester or CISA ScubaGear** on the same tenant and reconcile differences, to find checks that are wrong rather than merely different.
7. **Test Microsoft sign-in end to end** against a real app registration with `EntraGuard.Admin` / `EntraGuard.Viewer` assigned (needs an HTTPS `APP_BASE_URL`, or the localhost redirect URI). Unit tests cover the mapping with a fake token endpoint only.
8. **Run the Azure deployment for real once.** The template passes Azure's validation and the installer was run in a container, but no VM has been created from it.
9. **Add a `LICENSE` file.** The README says MIT but the file is missing.

## Backlog

- Split `tasks.py` (~4.8k lines) into one module per domain (CA, MFA, PIM, apps, guests…), keeping `ALL_CHECKS` as the registry.
- Trend for the weighted score: store `weighted_score` on `scan_runs` so the dashboard can chart it.
- Per-finding "impact" on the Findings and Remediation pages (the points are already in `/findings/impact`).
- Session revocation list / shorter tokens with refresh, so logout invalidates a token server-side.
- Move the token from `localStorage` to an HttpOnly cookie for local logins too (needs CSRF protection on writes).
- Account lockout per username, in addition to the per-IP rate limit.
- Optional Redis password and Postgres TLS for deployments where the internal network isn't trusted.
- Scan notifications (email, Teams, Slack). The README used to claim them; they were never built.
- Export findings (CSV/PDF) from the UI.
- Support national clouds (`graph.microsoft.us`, `microsoftgraph.chinacloudapi.cn`) — `GraphClient.GRAPH_ORIGIN` is currently fixed.
- Image scanning (Trivy) in CI and Dependabot; pin base images by digest.
- End-to-end test in CI: bring the example stack up and run the smoke test from RELEASING.md.
- Company-sponsor section in the README once there are sponsors.
- Only 20 checks have a full hand-written remediation guide in the UI (`REM` in `App.tsx`); the other 102 fall back to the engine's one-paragraph remediation text. Write guides for the Critical and High ones first.

## Done

### v2.6.0
- Microsoft sign-in maps Entra app roles (`EntraGuard.Admin` / `EntraGuard.Viewer`) to admin/viewer; `MSAL_REQUIRE_APP_ROLE`; setup script creates the roles
- Graph 403s are `error`, not `failed`; licence-gated checks are `not_applicable` on tenants without P1/P2
- False passes fixed: swallowed per-item errors, role assignments query, role member properties, PIM-001, PIM-004
- False failures fixed: security defaults counted by MFA-002/CA-002/CA-LEGACY; number matching; Microsoft first-party apps; guest admins' MFA
- 3 more read-only Graph permissions in the setup script (terms of use, access packages, risky service principals)
- `SCAN_SCHEDULE_CRON` and `CELERY_CONCURRENCY` implemented; README claims for unbuilt features removed
- Images on GHCR as well as Docker Hub, built by `release.yml` from a version tag
- Deploy to Azure button (`deploy/azure`)
- Notice (fair use of names, project status, contact) and icon in the README and the app
- Checks that passed unconditionally now test something (IDENTITY-003, IDENTITY-004, IDENTITY-014, PRIV-006); CA-016, IDENTITY-007 and IDENTITY-011 test the right thing; a test fails if any check passes while every Graph call is refused

### v2.5.1
- Titles for all 122 checks in the dashboard (generated from the engine); generated `docs/CHECKS.md`
- Coverage ring totals, login page margin, phone top bar overlap
- README screenshots (`docs/images`, regenerate with `scripts/screenshots`)

### v2.5.0
- Accounts are re-checked against the user store on every request (disable/demote/delete is immediate)
- Redis-backed login rate limiter with in-memory fallback
- Uniform login failures (no username enumeration); password policy; atomic user-file writes
- Request validation on every write endpoint and on findings queries; target config validation
- One scan per target at a time; queue failures no longer leak internals
- Audit log (`entraguard.audit`) for logins, user/target changes and scan starts
- Security headers on API and dashboard (CSP, frame, nosniff, referrer, HSTS behind HTTPS); API docs off by default; 1 MB body limit
- Engine: result validation, Graph token pinned to Graph, retry on throttling, tenant/client ID validation
- Impact: severity-weighted score and "Fix first" card
- Containers: worker/scheduler non-root and read-only, `no-new-privileges`, dropped capabilities, API healthcheck, API port on localhost
- Project docs: CONTEXT, MEMORY, TASKS, RELEASING

### v2.4.0
- `docker-compose.example.yml`; `Dockerfile.scheduler` (daily scans now run); `kombu` pin; multi-arch images

### Earlier (PRs #1, #2)
- Security review fixes, test suites, CI
- About page, Sponsor button, mobile menu fix
