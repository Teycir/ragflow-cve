# AGENTS.md

Entry point for agents working with `Teycir/ragflow-cve`. Machine-readable
facts are in [`advisory.json`](advisory.json); this file says where things are
and how to treat them. Facts come from this repository's own files and are
current as of 2026-12-17.

## Summary

- **Title:** RAGFlow: authenticated SSRF in Nace NDI OCR `base_url` (RT-01)
- **Product:** infiniflow/ragflow (main @ `9f68f4f`; `pyproject.toml` 1.1.0; not in release tag `v1.1.0`)
- **Issue:** the Nace NDI OCR driver uses `AssertURLSchemeSafe` instead of the
  strict `AssertURLSafe`. It accepts loopback/private hosts. The tenant owner
  sets `base_url`; a `#` fragment hides the driver path suffix, so the attacker
  controls host, port, path, and query. A 2xx JSON `job_id` triggers follow-up
  GET and DELETE requests.
- **Affected:** main/nightly commits from `e794958` (2026-12-10, PR #23397;
  introduced) onward; independently verified at
  `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5` (2026-12-17); intermediate commits
  were not individually tested. Release tag `v1.1.0` (`43ee1ef`, 2026-12-07)
  does not contain the driver. No fixed commit at the checked HEAD.
- **Fix status:** no fix recorded; vendor notified by email to support@ragflow.io on 2026-12-17.
- **CVE:** none. Do not invent one.
- **Disclosure:** public (`https://github.com/Teycir/ragflow-cve`). Escrow record `RAGFLOW-NDI-SSRF-01` sealed
  2026-12-17 (private local escrow, not in this repository). Vendor notified 2026-12-17 (`support@ragflow.io`); VulnCheck submitted 2026-12-17 (report `552c7e52-38db-4d1f-8961-ea0f8d6fc2b0`).

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| RT-01 | Authenticated SSRF in Nace NDI OCR `base_url` -> arbitrary internal HTTP requests | Medium | 5.0 `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N` | Local model/service/HTTP PoC (HTTP auth middleware stubbed); no CVE |

- Preconditions: any authenticated user (when registration is enabled, the
  default, self-registration gives a personal tenant with role `owner`);
  built-in Nace provider available. Authorization path verified in source
  (`evidence/06_scope_authz_check.txt`) and by a live local Docker deployment
  at the verified commit (`evidence/07_live_deployment_test.txt`); no
  production deployment test. The Go HTTP-level PoC stubs auth middleware.
- CVSS rationale: `PR:L` (authenticated account required; default registration
  is an authentication step), `C:L` (limited 300-rune error readback; no
  sensitive extraction or integrity impact shown), `S:C` (request crosses to
  another security authority).
- Methods: POST (parse submit), plus GET (poll) and DELETE (cleanup) when the
  target returns a 2xx JSON `job_id`.
- Fixed POST body; `Authorization: Bearer <apiKey>` from the attacker's own
  provider instance.
- Error readback: non-2xx JSON `code`/`message` clipped to 300 runes.
- Distinct from CVE-2026-49951 (RAGFlow < 0.27.0 Python backend
  `set_api_key` endpoint) and from issue #22870 (open; provider connection and
  model-list endpoints; proposed fix PR #22933). Also distinct from issue
  #23587 / PR #23591 (Nace saved-key forwarding). No public report of the Nace
  NDI OCR path was found on 2026-12-17; main was still at `9f68f4f`.
- Accepted use: no `SECURITY.md` or published policy. Maintainers state
  private-IP blocking is intentional SSRF protection; `ALLOW_ANY_HOST` is an
  explicit opt-in, off by default. No maintainer statement accepts the Nace
  NDI private-host exception.

## Where to look

Read in this order: `advisory.json`, `README.md`, `PRIORITY.md`.

| Path | Contents |
|---|---|
| `PRIORITY.md` | Authorship / first-disclosure record |
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `cve-submission/` | Pack for the CNA (advisory, PoC copy, manifest, full report) |
| `disclosure/` | Contact log (no contacts yet) |
| `evidence/` | Environment, test output, live deployment test, code excerpts, checksum manifest |
| `pocs/` | Go test PoCs and live Python exploit (authorised lab use only) |
| `reproduce_all.sh` | One-command self-verifying reproduction; prints `ALL POCS PASSED` |

## Integrity

- `evidence/SHA256SUMS.txt` is checked from the repository root with
  `sha256sum -c evidence/SHA256SUMS.txt`.
- `./reproduce_all.sh` runs the three Go tests (model, service, HTTP) and
  exits non-zero unless every evidence marker is present.
- Do not edit files covered by a checksum manifest.
- Do not invent a CVE ID, a GHSA ID or a vendor statement.
- PoCs are for systems you own or may test. Do not run them against third
  parties.
