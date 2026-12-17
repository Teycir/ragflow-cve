# Priority record — RAGFlow Nace NDI OCR SSRF

Citation-ready statement of authorship and first disclosure. Cite this file
with the repository URL once the repository is public.

| Field | Value |
|---|---|
| Finding | Authenticated SSRF in Nace NDI OCR `base_url` (attacker-chosen host, port, path, query) |
| Finding ID | RT-01 / RAGFLOW-NDI-SSRF-01 |
| Affected | `infiniflow/ragflow` main/nightly from `e794958` (2026-12-10; introduced) onward; independently verified at `9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5` (2026-12-17); intermediate commits not individually tested; not in release tag `v1.1.0` (`43ee1ef`, 2026-12-07) |
| Reporter | Teycir (<https://github.com/Teycir>) |
| Public report | not yet public (private repository) |
| Vendor notified | not yet |
| CVE | none assigned |
| GHSA | none |
| CNA | none yet |
| Priority escrow | `RAGFLOW-NDI-SSRF-01`, sealed 2026-12-17 with GPG signature and OpenTimestamps receipt (private local escrow, not in this repository) |
| Report | `cve-submission/report_20261217_182636.md` — current sha256 `52a1ba77ee59b52a801aecdb05b94cedea9318d8b8c540a37ded404ea8d8b4a7` (v0.3.1: commit-hash typo fix in evidence 07, checksum regen, dangling policy reference removed); prior v0.3 report `report_20261217_181427.md` sha256 `77ca8981193e1d8d89a7203350390c9fef1fcd6c944958ff58fbb19f822c56a3`; prior iteration-2 report `report_20261217_164937.md` sha256 `5703ad13701dde7c4fa3699b430c368ee5f335ca93c83519e012b2c6de177f65`; prior assessment-review sha256 `0ddec0d92f1b4036da6f368f872511be6c7b8e273ad5be4a8af58eea6ef924fe`; prior post-errata sha256 `1bf3c6d388a5a65a7510abd16042e1c2cbbeef4ace678bade86bb816dd4de1a0`; sealed pre-errata escrow copy sha256 `40c81d498f68929d5801c2b25d1da1e0d68fc1c10d131b2954d79a853d448cd2` |

## Basis for priority

- The full report and evidence were generated and timestamped on 2026-12-17
  before any vendor contact or public disclosure.
- The escrow record holds SHA-256 hashes, a GPG signature and an
  OpenTimestamps receipt over the signed manifest.
- The Nace NDI driver was introduced on 2026-12-10 in commit
  `e79495805427adb2290ebc330baee2a760119114`.

## Independent timestamps

- OpenTimestamps receipt: `priority/timestamps/manifest-v1.json.ots`
  (pending Bitcoin confirmation; manifest sha256
  `0ac167973de2633e3ca35863d08c24843af6768bbb0cb83fbce83d0a0161c0fe`).

## Not claimed

- No CVE ID, no GHSA, and no vendor acknowledgement.
- Severity is the reporter's own estimate.
- Credit for the finding; this is not a claim that no one else found it earlier.
