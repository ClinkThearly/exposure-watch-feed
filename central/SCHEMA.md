# Exposure Watch feed contract v1 (draft, cheap version)

The central job publishes; every install downloads all files and matches locally. Nothing user-specific is ever published.

## Layout (served over HTTPS from one origin; GitHub Pages for the cheap version, R2 + Cloudflare later)
- `v1/manifest.json` — small, re-fetched often (ETag). Fields: `schema: 1`, `version` (monotonic integer), `generated_at`, `expires_at` (generated_at + 24 h; clients refuse an expired or lower-version manifest), `files: [{path, sha256, bytes, kind}]`, `sources: {id: {status, last_ok_at}}` (a source may add what it left undone or, for `cve-program` on a history run, `history`).
- `v1/events/<yyyy>/<mm>/<dd>/<sha256-prefix>.jsonl.gz` — immutable daily-or-finer bundles of statements, never rewritten; a new bundle per publish.
- `v1/snapshot/current-<sha256-prefix>.jsonl.gz` — all statements whose status is not withdrawn/deprecated, for new installs; rebuilt daily.
- `v1/vendors/vendors-<sha256-prefix>.json` — vendor/product catalogue (identity, aliases, signals, credential types, channels, sub-processors).
Clients verify every file's sha256 against the manifest. Clients always fetch every listed file (never a subset), so traffic never reveals an inventory.

## Statement (one JSON object per line)
- `id`: stable content id (`ew:` + sha256 of source + subject + claim, 16 hex).
- `kind`: `exploited` | `edge_advisory` | `vendor_advisory` | `saas_incident` | `malware` | `extension_takedown` | `mcp_advisory` | `withdrawal`.
- `subject`: one of
  - `{"type": "purl", "purl": "pkg:npm/x", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.3"}] | null, "versions": [..] | null}`
  - `{"type": "product", "vendor": "<vendor slug>", "product": "<product slug>", "ranges": [{"train": "7.4", "introduced": "7.4.0", "fixed": "7.4.6"}] | null, "versions": [..] | null}`
  - `{"type": "vendor", "vendor": "<vendor slug>"}` (SaaS/IdP incident; no versions); for an organisation no catalogue lists, also `"names": [..]` (1-8 display names) and `"domains": [..]` (0-8)
  - `{"type": "extension", "store": "chrome"|"edge"|"vscode"|"openvsx", "id": "<extension id>"}`
- `refs`: ids (CVE-, GHSA-, MAL-, vendor advisory id), list.
- `exploited`: true | false | null (null = not checked).
- `severity`: `critical|high|medium|low|unknown` (from the source; never a composite score).
- `credential_types`: list of credential-type slugs from the vendor catalogue when the source names them, else [].
- `status`: `pending` (single source / automated / LLM-extracted, not yet confirmed) | `normal` | `withdrawn` | `deprecated`; `reason` when not normal.
- `sources`: `[{url, tier: "authoritative"|"vendor"|"research"|"news"|"social", fetched_at, quote}]` — `quote` ≤ 300 chars, verbatim from the source, checked by code to appear in it.
- `method`: `structured` (parsed from a machine-readable feed) | `rules` | `rules:named-org` (an organisation named in a news headline; always `pending`) | `rules:corroborated` | `llm:<model>:<prompt-version>`.
- `first_seen_at`, `updated_at`: when the feed first recorded the statement and when it last changed it.
- `published_at` (optional): when the statement's source says it published this. Statements from CVE records carry it (the
  record's `datePublished`; a time in the future is left out). Where a rule compares times it goes by `published_at` when there
  is one, else by `first_seen_at`: a record read years after it was published is first seen today and is not today's news.

A later statement with the same `id` supersedes the earlier one (latest `updated_at` wins); a `withdrawal` statement names the withdrawn `id` in `refs`.

## CVE Program records (source `cve-program`)
- Input: cvelistV5 records changed since the last run, all through api.github.com, one request at a time. Normal path: the commits
  API (newest 30 commits on main; those after the cursor commit, oldest first, at most 12 a run; each commit's changed
  `cves/<year>/<n>xxx/CVE-*.json` files), then each record from the contents API. `cves/deltaLog.json` (26 MB) only when there is no
  cursor, the cursor is older than the commit window or a commit had more files than 3 pages list, and at most once a day. Ids queue
  newest first; at most 150 records and 120 s a run (`LIMITS["cve_*"]`). The manifest's `sources["cve-program"]` carries `requests`,
  `path` (commits | deltalog), `backlog`, `skipped` (first 20 ids left), `left_to_osv`, `unresolved_names` and `unresolved`.
- A record with vendor n/a resolves only by a product name exactly one catalogue product carries (not a generic word, 4+ characters);
  such statements are always `pending` and never `exploited`.
- Each CNA `affected` entry resolves to a catalogue product by repository, then package (collectionURL ecosystem + packageName), then
  vendor + product with the vendor (or its GitHub org) agreeing, then CPE vendor:product. One `vendor_advisory` / `edge_advisory`
  product (or purl) statement per product, `ranges` from `version` + `lessThan` / `lessThanOrEqual` rows with status `affected`.
  `normal` when the CNA is the vendor/project or the ranges are structured, else `pending`. Not written when another source (OSV/GHSA,
  repository advisories, a vendor channel) already states the CVE for that product or its package; deprecated when one does later.
  For such a product the record still says where a repository advisory's open-ended range stops (see Repository advisories).
  A `pending` statement of another source does not count as stating the CVE: the record is what confirms it. The CVE ids that
  pending advisories name are asked for once each, `LIMITS["cve_pending_per_run"]` a run (`sources["cve-program"]` state `asked`), behind the
  records that changed.
- An open-ended row (`lessThan: *`) that starts exactly where a closed row of the same entry starts is left out: the closed row
  names the fix. An open-ended row that starts elsewhere, at a dotted version, is closed by the fixes the entry's closed rows name
  (`open_rows_closed`, the reading of `close_open` below): "from 1.23.0, before *" beside "1.30.0 before 1.30.9" and "1.31.0 before
  1.31.11" is 1.23.0 before 1.30.9, and each maintained line to its own fix. A row from 0 or from a name (R36) is kept as written.
  The re-check restates a statement published by the earlier reading (last changed before 2026-12-13 09:00 UTC); what the
  reader states since is left as stated, because its rows may come from several entries of one record.
- CISA ADP SSVC `Exploitation: active` adds an `exploited` statement with the id a CISA KEV statement for the same product would have;
  when KEV states it, KEV's statement stands. A REJECTED record withdraws what the record stated.
- History run (ADR-0011): once a week, and when the workflow is dispatched with `job: history`, the workflow makes a shallow,
  sparse, anonymous git checkout of CVEProject/cvelistV5 holding the two newest years (`cves/<year>/`), and the run is given it
  (`--cve-list`). After its usual work the source reads every record file there by the same rules: same statements, same ids,
  same withdrawals. It reads regular files named like that year's records, at most `LIMITS["cve_record_bytes"]` each, never
  through a link. `sources["cve-program"].history` is `{records, skipped}`, with `failed` when the reader could not take a
  record (counted, the read goes on) and `stopped` when it ran short of time (the block it stopped before); with either the
  status is `partial`. Every other run reads changes only.
- A statement is the CVE source's own when its first source is the record. A repository advisory that a record closed names the
  record second and still covers its CVE for its product.

## Repository advisories (sources `edge:<vendor>:ghsa_repo`, `software:<slug>:ghsa_repo`)

A row of an advisory gives the affected range and the patched versions in two fields (`>= 32.0.0` and `32.0.9`). A
statement's ranges are the first closed by the second, row by row (`patched_close`): one patched version ends the range
there, also across release lines (`>= 7.2` and `8.6.3`). Several (`16.10.17, 17.4.9, 17.10.3`) each close their own line:
the range runs from its start to the first fix, then from the line after each fix's own line to the next fix, so a line
between two fixes stays affected, as the range says, and a release at or after the last fix is not. Lines are minors when
two patched versions share a major or the major is 0 or 1, else majors. A range that is already closed is kept as
written. An open range stays open when the field is empty, is a sentence, or names only versions at or below the range's
start: nothing then says where it stops (`close_open`). `GHSA_REPO_RULE` in `central/feed.py` is raised when this reading changes: each
list is then asked for once without its stored validator, at most `LIMITS["rule_rereads"]` lists a run, and its statements
are restated under their own ids. A statement of an advisory that has left the newest 30 of its repository is not read
again.

A range the advisory's own fields leave open is closed by the fixed versions the CVE record of the same advisory names
(ADR-0010), when that record was numbered by GitHub or by the vendor's own authority. The statement keeps its id and
names the record as its second source (tier `research` for GitHub, `vendor` for the vendor's authority). The CVE source
asks for the records such advisories name, `LIMITS["cve_open_per_run"]` a run and once each (state `asked_open`), keeps
the fixes by CVE and subject (state `fixes`), and restates the advisory when the record is read; the advisory's reader
states the same on its next read. A third party's record, and one that names no fix, close nothing.

## Node.js core records (source `nodejs-security-wg`)

A record is a numbered file of `vuln/core/` (the directory's `index.json` is not one). It names the lines it calls vulnerable (`22.x || 24.x`) and, in another field, the first patched
release of each (`^22.24.0 || ^24.24.0`). A statement's ranges are the first field without the second: one range per
line, from the line's first release to its first patched one. A line with no patched release stays whole. A `patched`
field that cannot be read gives no range, and the statement is pending.

A package record (`vuln/npm/`) gives `vulnerable_versions` and `patched_versions`. A closed range is kept as written. An
open-ended one (`>=2.0.0`) stops at the patched version (`>=2.15.0`), as for repository advisories; `<0.0.0` there means
no fix, and the range stays open.

`NODEJS_RULE` in `central/feed.py` is raised when a reading changes, and `NODEJS_REREAD` names the directory it changed:
the next runs then read that directory's records again and restate them under their own ids.

## Matching rules (client side)
- purl subjects: delegate to OSV-equivalent range logic already in the collector.
- product subjects: match against the declared inventory (`inventory/declared.txt` or `.json`) by vendor + product slug (aliases from the catalogue), then version against ranges per train; no version declared → `possible`.
- vendor subjects: match against SSO app list / OAuth grants / repo integrations via catalogue aliases and domains.
  A vendor subject that carries `names`/`domains` and is not in the catalogue matches a repository only when one of its whole names or domain labels equals a token of a vendor-looking signal no catalogue vendor claims (npm scope, SDK-like package stem, Go org, Maven group, credential env-name stem, host, config hint); computed on the runner, never sent. `possible` while pending.
- extension subjects: match against osquery/MDM extension exports by exact id.
- `pending` statements never open an issue on their own; they show in the digest as unconfirmed.
- A possible match (the version is not known, or the statement has none) is listed while the advisory is news: at most 14 days
  after `published_at`, or after `first_seen_at` when the statement has no `published_at`. An older one is not listed and not
  remembered as told; it is counted by asset (`old_possible` in the client's coverage). An exact match and an urgent one are
  listed whatever the age, and a counted one is listed the run it becomes exact or urgent.
- A `pending` statement is left out by a client when a `normal` one with versions answers it: every CVE it names is stated, with
  versions, for the same subject (for an advisory that names only a vendor: for a product of that vendor). An advisory answers an
  advisory, an `exploited` statement answers an `exploited` statement.
- `exploited` with a purl subject and no versions is `pending` (reason: the exploited list names the product, not its versions):
  KEV never says which releases. The same CVE with OSV's ranges is a second, `normal` statement (source `kev-osv`).
- An entry of an HTML advisory page is stated only when it names one advisory (an id, a version next to a security word, a date).
