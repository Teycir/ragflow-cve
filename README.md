# ragflow-cve — RT-01 proof pack

CVE submission pack for a confirmed authenticated server-side request forgery
(SSRF) vulnerability in the Nace NDI OCR path of
[infiniflow/ragflow](https://github.com/infiniflow/ragflow). Verified on source
checked out at commit `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5` (main; `pyproject.toml` version 1.1.0). The Nace NDI driver is not in release tag `v1.1.0` (`43ee1ef`, 2026-12-07).

The finding is a new engagement (2026-12-17) and replaces the earlier
2026-12-06 audit scaffold. No production RAGFlow deployment was tested. A
local Docker deployment of the official nightly image at the verified commit
was tested live (2026-12-17).

## Contents

- [Contents](#contents)
- [Timeline](#timeline)
- [Vulnerabilities found](#vulnerabilities-found)
- [The bug, simply](#the-bug-simply)
- [Attack path](#attack-path)
- [Potential harm](#potential-harm)
- [Affected](#affected)
- [Severity](#severity)
- [What is proven](#what-is-proven)
- [Repo layout](#repo-layout)
- [Reproduce](#reproduce)
- [Report metadata](#report-metadata)
- [Disclosure status](#disclosure-status)
- [Evidence](#evidence)
- [License](#license)

## Timeline

| UTC | Event | Proof |
|---|---|---|
| 2026-12-10 | Nace NDI OCR driver introduced in commit `e79495805427adb2290ebc330baee2a760119114` (PR #23397) | source history |
| 2026-12-17T16:49:50Z | Environment and HEAD verified (`9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5`) | [evidence/01_environment.txt](evidence/01_environment.txt) |
| 2026-12-17T16:51:36Z | Model-level and service-level PoCs pass against local loopback servers; negative control confirms strict guard rejects loopback | [evidence/02_service_e2e_test.txt](evidence/02_service_e2e_test.txt) · [evidence/03_models_probe_test.txt](evidence/03_models_probe_test.txt) |
| 2026-12-17T16:52:58Z | Initial report generated (v0.1); no vendor contact or CNA submission made yet | [report v0.3.1](cve-submission/report_20261217_182636.md) |
| 2026-12-17T17:05:27Z | HTTP-level PoC added and passes across the real Gin routes (`/api/v1/providers`, `/api/v1/providers/Nace/instances`, `/api/v1/file/ocr`); auth middleware is stubbed; `reproduce_all.sh` prints `ALL POCS PASSED` | [evidence/05_http_e2e_test.txt](evidence/05_http_e2e_test.txt) |
| 2026-12-17 | Duplicate check (GitHub/CVE web search): no public report of Nace NDI OCR SSRF; `origin/main` still at `9f68f4f` (same vulnerable `AssertURLSchemeSafe` transport) | this section |
| 2026-12-17 | Checked CVE-2026-49951 — RAGFlow < 0.27.0 Python `set_api_key` SSRF; different endpoint and version | [CVE-2026-49951](https://www.cve.org/CVERecord?id=CVE-2026-49951) |
| 2026-12-17 | Checked GitHub issue #22870 (open; connection/model-list endpoints; proposed fix PR #22933) and issue #23587 / PR #23591 (saved-key forwarding for Nace) — both distinct from the NDI transport | [#22870](https://github.com/infiniflow/ragflow/issues/22870) · [#23587](https://github.com/infiniflow/ragflow/issues/23587) |
| 2026-12-17 | Checked prior 2026-12-06 engagement (commit `ab0327f`): no Nace or NDI finding | prior engagement report |
| 2026-12-17 | Fixed login route in live exploit script and code line refs in advisory | commit `f7411b3` |
| 2026-12-17 | Accepted-use check: no SECURITY.md or published security policy; maintainers state private-IP blocking is intentional SSRF protection; `ALLOW_ANY_HOST` is opt-in and off by default; no maintainer statement accepts Nace NDI private-host access | issues [#8230](https://github.com/infiniflow/ragflow/issues/8230) · [#20606](https://github.com/infiniflow/ragflow/issues/20606) · [configuration docs](https://ragflow.io/docs/configurations) |
| 2026-12-17 | Assessment review: release tag `v1.1.0` (2026-12-07) does not contain `e794958`; affected range is main/nightly from `e794958`; registration and provider permissions verified in source; CVSS corrected to Medium 5.0 (`C:L`) | [evidence/06_scope_authz_check.txt](evidence/06_scope_authz_check.txt) |
| 2026-12-17 | Iteration-2 review: exploit listener and callback addresses split for Docker; Go toolchain reconciled to 1.27.4; version wording separates introduction (`e794958`) from verification (`9f68f4f`); CVSS `PR:L`/`C:L` rationale added; local paths removed; external package excludes `.git` | this section |
| 2026-12-17T18:06Z | Live local Docker deployment of `infiniflow/ragflow:nightly` (`VERSION v1.1.0-289-g9f68f4f8b` = commit `9f68f4f`) tested: registration, login/token, provider, instance, OCR, and POST/GET/DELETE to attacker listener; exploit exited 0 | [evidence/07_live_deployment_test.txt](evidence/07_live_deployment_test.txt) |
| 2026-12-17T18:14:27Z | v0.3 report generated with live deployment evidence; chronology metadata separated original PoC verification (16:51:36Z) from live verification (18:06Z); superseded by v0.3.1 | commit `d24f1f8` |
| 2026-12-17T18:26:36Z | v0.3.1 report corrects the commit-hash typo in live evidence, regenerates evidence checksums, removes the dangling policy reference, and renames the report to `report_20261217_182636.md`; no vendor contact yet | [report v0.3.1](cve-submission/report_20261217_182636.md) |
| 2026-12-17 | Repository made public at https://github.com/Teycir/ragflow-cve (tag v0.3.1); vendor notice sent to support@ragflow.io; no CVE or CNA submission yet | [disclosure/2026-12-17-vendor-notice.eml](disclosure/2026-12-17-vendor-notice.eml) |
| **2026-12-17** | **VulnCheck CNA submission** — tracker `552c7e52-38db-4d1f-8961-ea0f8d6fc2b0` submitted for RT-01 | [disclosure/contact-log.md](disclosure/contact-log.md) |

**Novelty:** RT-01 is a new Nace NDI OCR SSRF path. No public report, CVE, or issue covers it as of 2026-12-17. The closest reports cover different endpoints or versions.

**Accepted use:** RAGFlow has no `SECURITY.md`; GitHub reports "No security policy detected". Maintainers state that private-IP blocking is intentional SSRF protection (issues #8230 and #20606). `ALLOW_ANY_HOST` is an explicit operator opt-in and is off by default. The Nace NDI code comment says private hosts are allowed because the base URL is "the operator's choice" (commit `e794958`), but the base URL is set by any authenticated tenant owner, and self-registration is enabled by default. No documentation or maintainer reply says this Nace NDI access is allowed or out of scope.

## Vulnerabilities found

| ID | Vulnerability | Severity | CVSS 3.1 | CWE | Status |
|---|---|---|---|---|---|
| RT-01 | Authenticated SSRF in Nace NDI OCR `base_url` allows arbitrary internal HTTP requests | Medium | 5.0 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N` | CWE-918 | Confirmed (local model, service, and HTTP-level PoCs; live local Docker deployment); vendor notified 2026-12-17; VulnCheck submitted 2026-12-17 (`552c7e52-38db-4d1f-8961-ea0f8d6fc2b0`); no CVE yet |

Details, evidence, and PoCs: [`cve-submission/report_20261217_182636.md`](cve-submission/report_20261217_182636.md) · Submission drafts: [`cve-submission/`](cve-submission/) · Disclosure contact log: [`disclosure/contact-log.md`](disclosure/contact-log.md)

## The bug, simply

RAGFlow normally checks outbound model-provider URLs and blocks loopback and
private network addresses. The Nace NDI OCR driver added on 2026-12-10 uses a
weaker check: it accepts any URL with a valid scheme and a host. The check
allows private and loopback hosts on purpose.

Any authenticated user can create a Nace provider instance and set its
`base_url`. The OCR call builds the request by joining `base_url` with a fixed
path suffix such as `documents/parse`. A `#` in `base_url` makes the URL
parser drop everything after it, so the attacker also controls the path and
query of the request.

As a result, the RAGFlow server sends HTTP requests to an internal host of the
attacker's choice. It sends `POST` for the parse request. If the target returns
a 2xx JSON body with `job_id`, the server also sends `GET` (poll) and `DELETE`
(cleanup) to the same path.

## Attack path

```text
authenticated user (self-registered tenant owner)
  -> PUT /api/v1/providers  {"provider_name":"Nace"}
  -> POST /api/v1/providers/Nace/instances
       base_url = "http://127.0.0.1:9381/internal/admin?x=1#"
  -> POST /api/v1/file/ocr
       model = ndi-parse-low@probe2@Nace
  -> NaceModel.ndiClient()  (AssertURLSchemeSafe only; no DNS/IP check)
  -> joinURL(base_url, "documents/parse") + "?wait_seconds=0"
  -> Go URL parser drops "documents/parse?wait_seconds=0" after the '#'
  -> outbound POST /internal/admin?x=1
  -> on 2xx JSON {"job_id":...}: GET /internal/admin?x=1 (poll)
                                DELETE /internal/admin?x=1 (cleanup)
```

## Potential harm

- **Internal reachability:** the server sends requests to loopback, RFC1918,
  link-local, and internal DNS names that are normally blocked by
  `common.AssertURLSafe`.
- **Attacker-chosen path and query:** the `#` fragment trick removes the fixed
  driver suffix from the effective request.
- **Multiple methods:** POST for the parse request, plus GET and DELETE when
  the target returns a 2xx JSON `job_id`.
- **Limited readback:** non-2xx JSON `code`/`message` values are reflected in
  the API error, clipped to 300 runes (`naceNDIMaxErrorText`). Status and timing
  differences are observable.
- **Fixed body:** the POST JSON is fixed except for `source.url`; the
  `Authorization` header is `Bearer <apiKey>` from the attacker's own instance.
- **Affected deployments:** RAGFlow main/nightly builds that contain the Nace
  NDI driver (introduced `e794958`, 2026-12-10; independently verified at
  `9f68f4f`, 2026-12-17; intermediate commits were not individually tested),
  where untrusted users can register or manage provider instances. Release tag
  `v1.1.0` (2026-12-07) predates the Nace NDI driver.

## Affected

- `infiniflow/ragflow` main @ `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5`
  (`pyproject.toml` version 1.1.0; not in release tag `v1.1.0`, `43ee1ef`,
  2026-12-07)
- Nace NDI OCR driver: `internal/entity/models/nace_ndi.go` (introduced in
  `e79495805427adb2290ebc330baee2a760119114`, 2026-12-10, PR #23397)
- Affected range: main/nightly commits from `e794958` onward; independently
  verified at `9f68f4f`; intermediate commits were not individually tested; no
  fixed commit at the checked HEAD.
- API surface: `PUT /api/v1/providers`,
  `POST /api/v1/providers/Nace/instances`, `POST /api/v1/file/ocr`

Distinctness from prior work:

- CVE-2026-49951 affects RAGFlow < 0.27.0 in the Python backend
  (`POST /v1/llm/set_api_key` in `api/apps/llm_app.py`); it is an older,
  separate path.
- GitHub issue #22870 (open) covers provider `base_url` SSRF on the connection
  and model-listing endpoints, with a proposed fix in PR #22933. It does not
  cover the Nace NDI OCR transport or the `/api/v1/file/ocr` path.
- GitHub issue #23587 / PR #23591 cover saved-key forwarding for Nace, not the
  NDI transport.
- No public report of this Nace NDI OCR SSRF path was found on 2026-12-17.
  `origin/main` was still at `9f68f4f` (the reviewed commit).

## Severity

- **Medium 5.0** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N`
- The earlier text said High 7.2. That score was wrong: the old `C:H` vector
  scores 7.7. Confidentiality is set to `C:L` because demonstrated readback is
  limited to 300 runes of non-2xx JSON error fields; no sensitive data
  extraction or integrity impact was demonstrated.
- `PR:L`: the attacker needs an authenticated account. Registration is enabled
  by default and creates a personal tenant with role `owner`, so an account is
  easy to get, but it is still an authentication step. An unauthenticated
  network client cannot set `base_url`. `PR:N` would overstate access.
- `C:L`: the demonstrated capability is an internal HTTP request primitive
  with limited readback (300 runes of non-2xx JSON error fields) and
  status/timing probing. No sensitive data extraction or integrity impact was
  shown. `C:H` would overstate impact.
- `S:C`: the vulnerable RAGFlow component makes requests to another security
  authority (an internal service), so the scope-change element is used.
- `AV:N` (API reachable over the network), `AC:L` (no special conditions),
  `UI:N` (no victim interaction), `I:N`/`A:N` (no integrity or availability
  impact demonstrated).
- Requires any authenticated user; self-registration creates a personal tenant
  with role `owner` when registration is enabled (default).
- Fixed POST body and attacker-supplied bearer key limit immediate data
  extraction.

## What is proven

- Strict guard negative control: `common.AssertURLSafe("http://127.0.0.1:<port>/v1")`
  rejects loopback with `URL resolves to a non-public address (127.0.0.1), which is not allowed`.
- Model-level PoC: Nace NDI client accepts a loopback `base_url` and sends the
  request.
- Service-level PoC (`TestZZProbeNaceNDIServiceE2E`): loopback server observed
  `POST /v1/documents/parse?wait_seconds=0`, then, with a `#` fragment
  `base_url`, `POST /internal/admin?x=1`, `GET /internal/admin?x=1`, and
  `DELETE /internal/admin?x=1`.
- HTTP-level PoC (`TestZZProbeNaceNDIHTTPE2E`): the real provider and OCR
  handlers are mounted on a Gin router at the live routes. Real HTTP requests
  `PUT /api/v1/providers`, `POST /api/v1/providers/Nace/instances`, and
  `POST /api/v1/file/ocr` make the server send `POST`, `GET`, and `DELETE` to
  the loopback target `/internal/admin?x=1`, with `Authorization: Bearer sk-test`.
  The authentication middleware is stubbed: it sets the same identity the real
  middleware sets after token validation. This is not a complete live
  deployment reproduction.
- Error reflection: a 403 JSON error body with marker
  `INTERNAL-ONLY-MARKER-9f3a` was returned in the API error text; the HTTP PoC
  reflects `PROBE-2XX` from the target's error JSON.
- Authorization path: public `POST /api/v1/users` is enabled by
  default; registration creates a personal tenant with role `owner`; provider
  creation checks `OperationCreate`; the owner has that permission. See
  `evidence/06_scope_authz_check.txt` and `evidence/07_live_deployment_test.txt`.
- Live deployment (local Docker): the official nightly image at `9f68f4f`
  (`v1.1.0-289-g9f68f4f8b`) ran with its real stack; public registration,
  login, token validation via `AuthMiddleware`, provider/instance creation, and
  OCR SSRF worked; `exploit_ragflow_ndi_ssrf.py` printed `EXPLOIT PASSED`.
- Note: the Go HTTP-level PoC still uses a stub auth middleware; it is not a
  complete live deployment reproduction. Live deployment proof is separate
  (`evidence/07_live_deployment_test.txt`). No production deployment was tested.

## Repo layout

- `README.md` — this file
- `AGENTS.md` — agent entry point
- `advisory.json` — machine-readable finding facts
- `PRIORITY.md` — authorship and first-disclosure record
- `reproduce_all.sh` — one-command self-verifying reproduction (prints `ALL POCS PASSED`)
- `package_submission.sh` — builds the external archive without `.git`
- `cve-submission/` — submission pack:
  - `advisory.md` — paste-ready advisory
  - `attack-path-simple.md` — plain-language narrative
  - `attacker-cost.md` — effort/exposure analysis
  - `range-verification.txt` — version scope and verification notes
  - `MANIFEST.txt` — submission file list
  - `report_20261217_182636.md` — full report v0.3.1 (authoritative copy)
  - `pocs/` — copies of the PoC test files
- `disclosure/contact-log.md` — contact log (no contacts yet)
- `pocs/` — PoCs:
  - `zz_probe_nace_ndi_ssrf_test.go` — model-level transport check
  - `zz_probe_nace_ndi_chain_test.go` — service-level chain probe
  - `zz_probe_nace_ndi_http_test.go` — HTTP-level probe through the real Gin handlers (auth middleware stubbed)
  - `exploit_ragflow_ndi_ssrf.py` — live exploit script for a running RAGFlow server
- `evidence/` — environment, test output, code excerpts, `SHA256SUMS.txt`

## Reproduce

Prerequisites: Go 1.27.4 (`go.mod` requirement); `CGO_ENABLED=0`.

### One command (local proof, no server or database needed)

```bash
cd /path/to/ragflow-cve
./reproduce_all.sh
```

The script finds a RAGFlow checkout at commit `9f68f4f` (or fetches that commit
automatically), copies the three Go test PoCs into a scratch checkout, runs
them, checks the evidence markers, and prints `ALL POCS PASSED`. Set `SRC=` to
use a specific checkout, or `KEEP=1` to keep the temporary clone.

What it proves, in order:

1. `TestZZProbeNaceNDILoopbackAndErrorLeak` (models package): the Nace NDI
   transport sends a request to a loopback `base_url` and reflects the JSON
   error body (`INTERNAL-ONLY-MARKER-9f3a`).
2. `TestZZProbeNaceNDIServiceE2E` (service package): negative control shows
   strict `AssertURLSafe` rejects loopback; the Nace path accepts the `#`
   fragment `base_url` and sends POST, GET, and DELETE to
   `/internal/admin?x=1`.
3. `TestZZProbeNaceNDIHTTPE2E` (handler package): real HTTP requests to
   `PUT /api/v1/providers`, `POST /api/v1/providers/Nace/instances`, and
   `POST /api/v1/file/ocr` through the real Gin handlers produce the same
   outbound POST, GET, and DELETE. The auth middleware is stubbed.

Expected output is archived in [`evidence/02_service_e2e_test.txt`](evidence/02_service_e2e_test.txt),
[`evidence/03_models_probe_test.txt`](evidence/03_models_probe_test.txt), and
[`evidence/05_http_e2e_test.txt`](evidence/05_http_e2e_test.txt).

### Live exploit against a running RAGFlow server

```bash
python3 pocs/exploit_ragflow_ndi_ssrf.py --target http://127.0.0.1:9380
```

For a Docker deployment, split the bind address from the callback address:

```bash
python3 pocs/exploit_ragflow_ndi_ssrf.py \
  --target http://127.0.0.1:9380 \
  --listen-host 0.0.0.0 --listen-port 19399 \
  --callback-host host.docker.internal --callback-port 19399
```

`--listen-host`/`--listen-port` control where the listener binds.
`--callback-host`/`--callback-port` control the address put in `base_url`.
The script registers a new user (or logs in with `--email`/`--password`, or
uses `--token`), adds the Nace provider, creates an instance with
`base_url=http://<callback>/internal/admin?x=1#`, calls `/api/v1/file/ocr`,
and checks that its local listener received POST, GET, and DELETE. It exits 0
only on full success. It was run against a live local Docker deployment at the
verified commit (`EXPLOIT PASSED`, exit 0); see
[`evidence/07_live_deployment_test.txt`](evidence/07_live_deployment_test.txt).

## Report metadata

| Field | Value |
|---|---|
| Target | https://github.com/infiniflow/ragflow |
| Version / commit | main @ `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5` (`pyproject.toml` 1.1.0; not in release tag `v1.1.0`, `43ee1ef`, 2026-12-07); verified against `origin/main` 2026-12-17T16:49Z |
| Report version | v0.3.1 |
| Generated (UTC) | 2026-12-17T18:26:36Z |
| Original PoC verification (UTC) | 2026-12-17T16:51:36Z (model/service); 2026-12-17T17:05:27Z (HTTP-level; auth stubbed) |
| Live deployment verification (UTC) | 2026-12-17T18:06Z (local Docker, official nightly image at `9f68f4f`; not production) |
| Scope | Source audit of commit `9f68f4f`; model-level, service-level, and HTTP-level Go PoCs; live local Docker deployment test on the official nightly image at `9f68f4f` |
| Status | FINAL — public advisory; vendor notified 2026-12-17; no CVE assigned yet |
| Disclosure | Vendor notified by email to support@ragflow.io on 2026-12-17; no CNA submission yet; escrow record `RAGFLOW-NDI-SSRF-01` sealed 2026-12-17 |

## Disclosure status

Public. Vendor notification was sent to support@ragflow.io on 2026-12-17. No CVE or GHSA is assigned yet. See [`disclosure/contact-log.md`](disclosure/contact-log.md).

## Evidence

- `evidence/01_environment.txt` — UTC time, HEAD and `origin/main`, commit metadata
- `evidence/02_service_e2e_test.txt` — service-level PoC output (POST/GET/DELETE observed)
- `evidence/03_models_probe_test.txt` — model-level PoC output
- `evidence/04_root_cause_code_excerpts.txt` — vulnerable code excerpts with line numbers
- `evidence/05_http_e2e_test.txt` — HTTP-level PoC output through the real Gin handlers
- `evidence/06_scope_authz_check.txt` — version scope, registration/permission path, and CVSS check
- `evidence/07_live_deployment_test.txt` — live local Docker deployment test (registration, login, OCR SSRF, POST/GET/DELETE)
- `evidence/SHA256SUMS.txt` — integrity manifest for `evidence/`

## License

[MIT License](LICENSE) — Copyright (c) 2026 Teycir
