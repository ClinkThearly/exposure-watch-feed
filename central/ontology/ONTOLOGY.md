# Exposure Watch ontology v2

One model shared by the catalogue (`central/data/*.json`), the collector snapshot (`shared/collector-files.md`), the feed (`central/SCHEMA.md`) and the category sweeps (coverage-loop CHARTER, "Category sweeps"). It extends cycle-16 v1 (Vendor, Product, Signal, Credential type, Channel, Sub-processor link, Incident) with Category, Identifier, Statement and provenance. The shared model holds no user data. Joins to a user's repositories are computed on the runner and never stored.

`categories.json` holds the category tree. `validate.py` checks the live catalogue against this document: `python3 -I central/ontology/validate.py [--strict] [--json]`.

## 1. Classes

| Class | Key | Fields | Standard |
|---|---|---|---|
| **Category** | `id` path (`saas/messaging/email`) | name, parent, description, `members_source`, `members` (inline, outside the catalogue), `detected_by` (signal kinds), `advisory_by` (channel kinds), `signal_free_reason`, `seeded_from` | none. Local taxonomy. |
| **Organisation** | `slug` | name, aliases, parent, acquisitions, kind (coarse, legacy), domains | STIX `identity` (organization). CycloneDX `service.provider`. CSA NHI "provider". |
| **Product** | `<org>/<slug>` | name, aliases, `product_kind` ∈ {saas-service, self-hosted-software, library, runtime, appliance, extension, action}, version_scheme, `emitted_as` (the subject the feed uses) | STIX `software`. CycloneDX `component` or `service`. |
| **Identifier** | (kind, value) | kind ∈ {purl, cpe, kev_name, image, github_repo, github_org, domain, advisory_domain} | purl (type + namespace + name; a wildcard keeps only the namespace). CPE 2.3 vendor:product. KEV `vendorProject`/`product`. |
| **Signal** | (kind, value) → Product | kind ∈ {sdk_package, oauth_package, env_name, env_prefix, env_token, credential_name, host, config_file, deploy_file, image, action_org, action_ref, source_repo, lockfile, install, toolchain_pin, extension_id, mcp_server, vendored_file, declared_inventory}, confidence (exact, prefix, owner_unconfirmed) | CycloneDX evidence. A signal usually points at an Identifier, but the two are kept apart: an identifier names a thing, a signal is evidence that a repository uses it. |
| **CredentialType** | `<org>/<slug>` | kind (vocabulary below), env_names, token_prefix + basis, rotate_url, revoke_verify | CSA NHI types. OCSF `credential_uid` when exported. |
| **Channel** | (org, kind, url) | kind, **role** ∈ {advisory, status, news, trust, subprocessors}, parsed_as, url, auth, verified, verified_by, checked_at, authoritative (`official`), product | STIX `x-ew-channel`. |
| **SubprocessorLink** | from → to | purpose, data_categories, listed_at, removed_at | STIX `relationship`. |
| **Statement** | `ew:<hash>` | as in `central/SCHEMA.md` (kind, subject, refs, status, sources, method) | OSV/CSAF in, STIX out. |
| **Incident** | `<org>/<date>-<slug>` | products, via_subprocessor, window, exposed credential types, status + revisions | STIX `incident`. OCSF Detection Finding. |
| **Provenance** | on every fact | `basis` ∈ {docs, registry, memory, channel-report, research, derived}, checked_at, note | Wikidata-style reference. |

## 2. Relations

- Category `parent` Category (a tree with no cycles). An Organisation or Product is a **member of** a Category through `categories[]` on the entry (explicit) or a `members_source` rule (file + vendor `kind` and/or `slugs`). An entry counts only at its most specific category.
- Organisation `owns` Product. Organisation `parent`/`acquired` Organisation (dated).
- Product `identified_by` Identifier. Product `revealed_by` Signal. Product `issues` CredentialType.
- Organisation `publishes` Channel. A Channel can be scoped to a Product.
- Organisation `uses_subprocessor` Organisation (SubprocessorLink, time-bounded).
- Statement `about` subject: a purl, a product, a vendor or an extension. Statement `from` Channel or a global source.
- Incident `affects` Product, `exposed` CredentialType, `via` Organisation.
- Computed on the runner, never published: Repository `uses` Product (a matched Signal with file evidence). Repository `holds` CredentialType (secret or env name). Alert = Statement × uses.

## 3. Channel kinds

| Written kind | Role | Parsed as |
|---|---|---|
| rss, atom, csaf, ghsa_repo, osv_list, jsonfeed (json_feed), cve5 (json_api, cve5_json, cve_json, paloalto_json), security_bulletin_rss, bulletin_rss, security_release_rss, ghsa_repo(sitory)_advisories, osv_json, osv_array | advisory | same family |
| html | advisory | html (change detection, pending only) |
| status_rss, status_statuspage_json, statuspage(_json), atlassian(_statuspage), status_page | status | rss / statuspage |
| trust_portal | trust | not parsed |
| subprocessors_page | subprocessors | not parsed |
| news_rss | news | rss |

Global sources (allowed in `advisory_by`, with no per-vendor row): `osv`, `ghsa_global`, `kev`, `vscode_marketplace`. An entry is **alertable** when it has a verified channel with role advisory and a structured parse (not html). A channel of any other kind is a hard error.

## 4. Credential kinds

api_key, api_token, api_secret, personal_access_token, oauth_client, oauth_client_secret, oauth_access_token, oauth_refresh_token, oauth_grant, app_installation_token, service_account_key, cloud_access_key, signing_key, signing_secret, webhook_secret, webhook_url, db_password, password, certificate, ssh_key, session_secret, bot_token, scim_token, deploy_token. These follow the CSA NHI split between keys, tokens, OAuth, certificates and service accounts. Free text goes in `note`.

## 5. Provenance basis

`*_basis` and channel `origin` strings normalise as follows:

- `memory`, `recalled*` → **memory**
- `registry*`, `fetched_registry*` → **registry**
- `vendor_doc*`, `docs*`, `draft-cycle-16` → **docs**
- `channel-report` → **channel-report**
- `websearch*`, `fetched-this-run*`, `git ls-remote*` → **research**
- `derived*`, `registrable domain*`, `host-pattern*` → **derived** (an extension: derived from another fact and inherits that fact's basis)

`null` means unknown and is allowed. Any other string is reported as `basis_unmapped` (today: `example_only` on token prefixes).

## 6. Collector snapshot keys → Signal kinds

`packages`, `dev_packages`, `manifests[]` → lockfile and sdk_package. `actions[]` → action_ref and action_org. `images` → image. `secrets_referenced` → credential_name. `env_names` → env_name. `hosts` and `mcp.remote.host` → host. `config_vendors` → config_file. `deploy_files`, `homepage` → deploy_file. `toolchains` → toolchain_pin. `installs` → install. `extensions` → extension_id. `mcp` → mcp_server. `upstream_repos` → source_repo. `inventory/declared.*` → declared_inventory.

## 7. Catalogue key mapping

| Key (file) | Class.property |
|---|---|
| slug, name, aliases | Organisation id, name, aliases (also Product at product level) |
| kind | coarse CategoryMembership (saas: idp, comms, data, …; edge: edge, enterprise, os, …; oss: software) |
| domains (saas) | Identifier(domain) + Signal(host) |
| parent, acquisitions (saas) | Organisation.parent / acquired (free text, not slugs) |
| products[] | Product. Edge and oss products: aliases, version_scheme, packages → Identifier(purl) + Signal(sdk_package). images, image_prefixes → Identifier(image) + Signal(image). github_repo(s) → Identifier(github_repo) + Signal(source_repo). emitted_as → Product.same_as. purl → Identifier(purl) |
| signals.sdk_packages, oauth_packages (saas) | Signal(sdk_package / oauth_package) + Identifier(purl) |
| signals.env_vars, env_prefixes, env_tokens | Signal(env_name / env_prefix / env_token) |
| signals.*_basis, sdk_packages_check, sdk_packages_checked_at | Provenance |
| credential_types[] (slug, kind, env_vars, token_prefix, rotate_url, prefix_basis, draft_text) | CredentialType (env_vars → Signal(credential_name)) |
| channels[] (kind, url, auth, verified, verified_by, checked_at, product, notes/note, repo_checked, origin, official) | Channel + Provenance |
| github_orgs (+_basis) | Identifier(github_org) + Signal(action_org) |
| github_repo, images (oss, edge vendor level) | Identifier + Signal |
| advisory_domains (+_basis) | Identifier(advisory_domain) |
| csaf, csaf_provider_metadata_url, terms_note | Channel(csaf) flag (redundant) / url / terms |
| notes, aliases_note, draft_import | Provenance (draft_import is never published) |
| kev_names[] (edge, file level) | Identifier(kev_name) on the `to` product |
| categories, signal_free, product_kind | new in v2 (optional) |

## 8. Standards

- Packages: purl.
- Appliances and OS: CPE 2.3 (vendor:product), plus KEV strings.
- Organisations and incidents: STIX 2.1 (`identity`, `software`, `incident`, `relationship`, and `x-ew-channel` / `x-ew-credential-type`).
- "What this repository depends on beyond code": CycloneDX `services[]` (SaaSBOM).
- Findings: OCSF (Vulnerability Finding, Detection Finding).
- Credentials: CSA NHI.

Vendor and product IDs are resolved deterministically against purl and the alias table. A model never resolves them.

## 9. Gaps (the validator reports each)

1. **No CPE anywhere.** Appliances and OS are identified only by KEV names derived from name and aliases. Add a `cpe` field per product.
2. **No explicit category field.** Membership is inferred from `kind` plus slug lists in categories.json. The 215 oss and edge entries left at the `self-hosted-software` root need a sub-kind.
3. **`kind` vocabulary drifts** (devtool / devtools / developer-tool; saas 89 entries). Replace it with category membership.
4. **SaaS products are bare** (slug and name only). Signals, credentials and channels hang on the organisation, so an incident naming one product cannot be narrowed.
5. **Credential kinds:** 39 non-standard free-text values (for example Salesforce, Clay, Snowflake). Normalise them to section 4 and move the text to a note.
6. **Channel role is implicit in the kind name.** `note` and `notes` both occur. `auth` is missing on most SaaS channels. `checked_at` is missing on 217 channels.
7. **`verified` means "the repo exists" for many ghsa_repo channels** (t7:G6), not "an advisory list was observed". Add `verified_how`.
8. **No Incident or SubprocessorLink records exist.** There are only 11 subprocessors_page channels.
9. **`parent` and `acquisitions` are free text**, not organisation slugs.
10. **Several categories live outside the catalogue.** ecosystem/package-manager (7 of 21 members have no advisory source: cocoapods, clojars, conda, nix, helm, terraform-registry, os packages), ci-system (no reader beyond GitHub Actions), protocol-client, skills-rules and most status platforms are inline `members` only.
11. **The sweep research folder `coverage-loop/categories/` was empty** when this was built. categories.json is seeded from the r1–r13 and t1–t8 gap lists instead.
