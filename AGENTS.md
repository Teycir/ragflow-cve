# AGENTS.md

Entry point for agents working with `Teycir/ragflow-cve`. Machine-readable
facts are in [`advisory.json`](advisory.json); this file says where things are
and how to treat them. Facts come from this repository's own files and are
current as of 2026-12-17.

## Summary

- **Title:** RAGFlow: authenticated SSRF in Nace NDI OCR `base_url` (RT-01)
- **Product:** infiniflow/ragflow (`v1.1.0` line, commit `9f68f4f`)
- **Issue:** the Nace NDI OCR driver uses `AssertURLSchemeSafe` instead of the
  strict `AssertURLSafe`. It accepts loopback/private hosts. The tenant owner
  sets `base_url`; a `#` fragment hides the driver path suffix, so the attacker
  controls host, port, path, and query. A 2xx JSON `job_id` triggers follow-up
  GET and DELETE requests.
- **Affected:** commit `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5` (verified
  2026-12-17). Nace NDI driver added in `e794958` (2026-12-10, PR #23397).
- **Fix status:** no fix recorded; no vendor contact made yet.
- **CVE:** none. Do not invent one.
- **Disclosure:** private. Escrow record `RAGFLOW-NDI-SSRF-01` sealed
  2026-12-17 (`/home/teycir/BugBounty/private/RAGFLOW-NDI-SSRF-01`).

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| RT-01 | Authenticated SSRF in Nace NDI OCR `base_url` -> arbitrary internal HTTP requests | High | 7.2 `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | Local service-level PoC; no CVE |

- Preconditions: any authenticated user (self-registration gives a personal
  tenant with role `owner`); built-in Nace provider available.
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
| `evidence/` | Environment, test output, code excerpts, checksum manifest |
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
