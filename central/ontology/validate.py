#!/usr/bin/env python3
"""Check the live vendor catalogue against the Exposure Watch ontology v2 and print a coverage matrix per category.

  python3 -I central/ontology/validate.py [--data DIR] [--categories FILE] [--json] [--strict]

A report, not a gate: exit 0 always, except --strict returns 1 when there is a hard error (an entry with no
identifier, a channel of unknown kind, a broken category tree). Stdlib only. Reads central/data/*.json; writes nothing.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "data"
CATALOGUE_FILES = ("saas_vendors.json", "edge_vendors.json", "oss_software.json")

# ---- vocabularies (ONTOLOGY.md sections 3-6) ------------------------------------------------------------
# Channel kind as written in the catalogue -> (role, parsed_as). parsed_as None = not machine-read by feed.py.
CHANNEL_KINDS = {
    "rss": ("advisory", "rss"), "atom": ("advisory", "atom"), "csaf": ("advisory", "csaf"),
    "cve5": ("advisory", "cve5"), "json_api": ("advisory", "cve5"), "cve5_json": ("advisory", "cve5"),
    "cve_json": ("advisory", "cve5"), "paloalto_json": ("advisory", "cve5"),
    "jsonfeed": ("advisory", "jsonfeed"), "json_feed": ("advisory", "jsonfeed"),
    "ghsa_repo": ("advisory", "ghsa_repo"), "ghsa_repository_advisories": ("advisory", "ghsa_repo"),
    "ghsa_repo_advisories": ("advisory", "ghsa_repo"),
    "osv_list": ("advisory", "osv_list"), "osv_json": ("advisory", "osv_list"), "osv_array": ("advisory", "osv_list"),
    "security_bulletin_rss": ("advisory", "rss"), "bulletin_rss": ("advisory", "rss"),
    "security_release_rss": ("advisory", "rss"),
    "html": ("advisory", "html"),
    "status_rss": ("status", "rss"), "status_statuspage_json": ("status", "statuspage"),
    "statuspage_json": ("status", "statuspage"), "statuspage": ("status", "statuspage"),
    "atlassian": ("status", "statuspage"), "atlassian_statuspage": ("status", "statuspage"),
    "status_page": ("status", "statuspage"),
    "trust_portal": ("trust", None), "subprocessors_page": ("subprocessors", None),
    "news_rss": ("news", "rss"),
}
# Feed-wide sources (no per-vendor channel row). Valid in categories.json advisory_by.
GLOBAL_SOURCES = {"osv", "ghsa_global", "kev", "vscode_marketplace"}
ADVISORY_BY = {p for _, p in CHANNEL_KINDS.values() if p} | {"trust_portal", "subprocessors_page"} | GLOBAL_SOURCES
STRUCTURED = {"rss", "atom", "csaf", "cve5", "jsonfeed", "ghsa_repo", "osv_list", "statuspage"}

SIGNAL_KINDS = {"sdk_package", "oauth_package", "env_name", "env_prefix", "env_token", "credential_name", "host",
                "config_file", "deploy_file", "image", "action_org", "action_ref", "source_repo", "lockfile",
                "install", "toolchain_pin", "extension_id", "mcp_server", "vendored_file", "declared_inventory"}
IDENTIFIER_KINDS = {"purl", "cpe", "kev_name", "image", "github_repo", "github_org", "domain", "advisory_domain"}
BASES = {"docs", "registry", "memory", "channel-report", "research", "derived"}
CREDENTIAL_KINDS = {"api_key", "api_token", "api_secret", "personal_access_token", "oauth_client", "oauth_client_secret",
                    "oauth_access_token", "oauth_refresh_token", "oauth_grant", "app_installation_token",
                    "service_account_key", "cloud_access_key", "signing_key", "signing_secret", "webhook_secret",
                    "webhook_url", "db_password", "password", "certificate", "ssh_key", "session_secret",
                    "bot_token", "scim_token", "deploy_token"}
PURL_TYPES = {"npm": "npm", "pypi": "pypi", "go": "golang", "rubygems": "gem", "maven": "maven", "nuget": "nuget",
              "composer": "composer", "crates": "cargo", "cocoapods": "cocoapods", "swift": "swift", "hex": "hex",
              "pub": "pub"}

# Every catalogue key and the ontology class.property it maps to (ONTOLOGY.md section 7). Not listed = unknown.
VENDOR_KEYS = {
    "slug": "Organisation.id", "name": "Organisation.name", "aliases": "Organisation.aliases",
    "kind": "CategoryMembership (coarse)", "products": "Product[]", "channels": "Channel[]",
    "domains": "Identifier(domain)", "parent": "Organisation.parent (free text)",
    "acquisitions": "Organisation.acquired (free text)", "signals": "Signal[]",
    "credential_types": "CredentialType[]", "notes": "Provenance.note", "github_orgs": "Identifier(github_org)+Signal(action_org)",
    "github_orgs_basis": "Provenance.basis", "github_repo": "Identifier(github_repo)",
    "github_repos_basis": "Provenance.basis", "images": "Identifier(image)+Signal(image)",
    "advisory_domains": "Identifier(advisory_domain)", "advisory_domains_basis": "Provenance.basis",
    "csaf": "Channel(csaf) flag (redundant)", "csaf_provider_metadata_url": "Channel(csaf).url",
    "terms_note": "Channel.terms", "aliases_note": "Provenance.note (aliases)",
    "draft_import": "Provenance (unpublished draft; feed.py strips it)", "categories": "CategoryMembership (explicit)", "signal_free": "Signal-free reason",
}
PRODUCT_KEYS = {
    "slug": "Product.id", "name": "Product.name", "aliases": "Product.aliases", "version_scheme": "Product.version_scheme",
    "packages": "Identifier(purl)+Signal(sdk_package)", "purl": "Identifier(purl)", "github_repo": "Identifier(github_repo)",
    "github_repos": "Identifier(github_repo)", "images": "Identifier(image)+Signal(image)",
    "image_prefixes": "Identifier(image prefix)+Signal(image)", "emitted_as": "Product.same_as (statement subject)",
    "categories": "CategoryMembership (explicit)", "product_kind": "Product.kind",
}
CHANNEL_KEYS = {
    "kind": "Channel.kind", "url": "Channel.url", "auth": "Channel.auth", "verified": "Channel.verified",
    "checked_at": "Provenance.checked_at", "notes": "Provenance.note", "note": "Provenance.note (alias of notes)",
    "verified_by": "Channel.verified_by", "repo_checked": "Provenance.note", "product": "Channel.product",
    "origin": "Provenance.basis (channel)", "official": "Channel.authoritative",
}
SIGNAL_KEYS = {
    "sdk_packages": "sdk_package", "oauth_packages": "oauth_package", "env_vars": "env_name",
    "env_prefixes": "env_prefix", "env_tokens": "env_token",
    "sdk_packages_basis": None, "env_vars_basis": None, "env_prefixes_basis": None, "oauth_packages_basis": None,
    "sdk_packages_check": None, "sdk_packages_checked_at": None,
}
CREDENTIAL_KEYS = {"slug", "kind", "env_vars", "token_prefix", "rotate_url", "prefix_basis", "draft_text"}
FILE_KEYS = {"schema", "generated_at", "method_note", "sources", "blocked_fetches", "vendors", "kev_names",
             "kev_names_note", "count", "notes"}
HARD = {"no_identifier", "unknown_channel_kind", "category_tree", "category_vocab", "members_source"}


def norm_basis(value):
    """Map a free-text *_basis / origin string to the provenance vocabulary, or None when it fits none."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().lower()
    if v.startswith(("memory", "recalled")) or "recalled" in v:
        return "memory"
    if v.startswith(("registry", "fetched_registry")):
        return "registry"
    if v.startswith(("vendor_doc", "docs", "the org the vendor publishes")) or v.startswith("draft-cycle"):
        return "docs"
    if v.startswith("channel-report"):
        return "channel-report"
    if v.startswith(("research", "websearch", "fetched-this-run", "git ls-remote")):
        return "research"
    if v.startswith(("derived", "registrable domain", "host-pattern")):
        return "derived"
    return None


# ---- extraction -----------------------------------------------------------------------------------------
def entries_from(fname, doc, problems):
    out = []
    for key in doc:
        if key not in FILE_KEYS:
            problems.append(("unknown_key", f"{fname}:{key}", "top-level key not in the ontology"))
    kev_targets = {}
    for row in doc.get("kev_names") or []:
        to = row.get("to") or {}
        kev_targets.setdefault(to.get("vendor"), []).append(f"{row.get('vendor')}/{row.get('product')}")
    for v in doc.get("vendors") or []:
        if not isinstance(v, dict):
            continue
        e = {"file": fname, "slug": v.get("slug"), "kind": v.get("kind"), "ids": set(), "signals": set(),
             "channels": [], "explicit_categories": list(v.get("categories") or []),
             "signal_free": v.get("signal_free"), "bases": []}
        ref = f"{fname}:{e['slug']}"
        for k in v:
            if k not in VENDOR_KEYS:
                problems.append(("unknown_key", ref, k))
        for d in v.get("domains") or []:
            e["ids"].add(("domain", d)); e["signals"].add(("host", d))
        for d in v.get("advisory_domains") or []:
            e["ids"].add(("advisory_domain", d))
        if v.get("github_repo"):
            e["ids"].add(("github_repo", v["github_repo"])); e["signals"].add(("source_repo", v["github_repo"]))
        for o in v.get("github_orgs") or []:
            e["ids"].add(("github_org", o)); e["signals"].add(("action_org", o))
        for img in v.get("images") or []:
            e["ids"].add(("image", img)); e["signals"].add(("image", img))
        for t in kev_targets.get(e["slug"], []):
            e["ids"].add(("kev_name", t))
        if fname == "edge_vendors.json":   # feed.py's KEV resolver derives vendorProject strings from name + aliases
            for n in [v.get("name")] + list(v.get("aliases") or []):
                if n:
                    e["ids"].add(("kev_name", n))
        for p in v.get("products") or []:
            pref = f"{ref}/{p.get('slug')}"
            for k in p:
                if k not in PRODUCT_KEYS:
                    problems.append(("unknown_key", pref, k))
            for pk in (p.get("packages") or []) + ([p["purl"]] if p.get("purl") else []):
                e["ids"].add(("purl", pk)); e["signals"].add(("sdk_package", pk))
            for img in (p.get("images") or []) + (p.get("image_prefixes") or []):
                e["ids"].add(("image", img)); e["signals"].add(("image", img))
            for r in ([p["github_repo"]] if p.get("github_repo") else []) + (p.get("github_repos") or []):
                e["ids"].add(("github_repo", r)); e["signals"].add(("source_repo", r))
        sig = v.get("signals")
        if isinstance(sig, dict):
            for k, val in sig.items():
                if k not in SIGNAL_KEYS:
                    problems.append(("unknown_key", f"{ref}/signals", k))
                    continue
                kind = SIGNAL_KEYS[k]
                if k.endswith("_basis"):
                    e["bases"].append((k, val))
                if kind is None or not val:
                    continue
                if isinstance(val, dict):   # ecosystem -> names
                    for eco, names in val.items():
                        for n in names or []:
                            e["signals"].add((kind, f"{eco}:{n}"))
                            if kind == "sdk_package":
                                e["ids"].add(("purl", f"pkg:{PURL_TYPES.get(eco, eco)}/{n}"))
                else:
                    for n in val:
                        e["signals"].add((kind, n))
        for c in v.get("credential_types") or []:
            cref = f"{ref}/cred:{c.get('slug')}"
            for k in c:
                if k not in CREDENTIAL_KEYS:
                    problems.append(("unknown_key", cref, k))
            if c.get("kind") not in CREDENTIAL_KINDS:
                problems.append(("credential_kind_nonstandard", cref, str(c.get("kind"))[:60]))
            for n in c.get("env_vars") or []:
                e["signals"].add(("credential_name", n))
            if c.get("prefix_basis"):
                e["bases"].append(("prefix_basis", c["prefix_basis"]))
        for k in ("github_orgs_basis", "advisory_domains_basis", "github_repos_basis"):
            if v.get(k):
                e["bases"].append((k, v[k]))
        for c in v.get("channels") or []:
            cref = f"{ref}/channel:{c.get('kind')}"
            for k in c:
                if k not in CHANNEL_KEYS:
                    problems.append(("unknown_key", cref, k))
            kind = c.get("kind")
            if kind not in CHANNEL_KINDS:
                problems.append(("unknown_channel_kind", cref, str(kind)))
                role, parsed = None, None
            else:
                role, parsed = CHANNEL_KINDS[kind]
            if not isinstance(c.get("verified"), bool):
                problems.append(("channel_verified_missing", cref, "verified is not true/false"))
            if not c.get("url"):
                problems.append(("channel_url_missing", cref, ""))
            if c.get("origin"):
                e["bases"].append(("origin", c["origin"]))
            e["channels"].append({"kind": kind, "role": role, "parsed": parsed, "verified": c.get("verified") is True})
        for k, val in e["bases"]:
            if val is not None and norm_basis(val) is None:   # null = unknown, which the catalogue allows
                problems.append(("basis_unmapped", ref, f"{k}={str(val)[:50]}"))
        out.append(e)
    return out


def load_catalogue(data_dir, problems):
    entries, present = [], {}
    for fname in CATALOGUE_FILES:
        path = Path(data_dir) / fname
        if not path.exists():
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        es = entries_from(fname, doc, problems)
        present[fname] = {e["slug"] for e in es}
        entries.extend(es)
    return entries, present


# ---- categories -----------------------------------------------------------------------------------------
def check_tree(cats, present, problems):
    ids = {}
    for c in cats:
        cid = c.get("id")
        if not isinstance(cid, str) or not re.match(r"^[a-z0-9][a-z0-9/-]*$", cid or ""):
            problems.append(("category_tree", str(cid), "bad id")); continue
        if cid in ids:
            problems.append(("category_tree", cid, "duplicate id"))
        ids[cid] = c
    for cid, c in ids.items():
        par = c.get("parent")
        if par is not None and par not in ids:
            problems.append(("category_tree", cid, f"parent {par} missing"))
        seen, cur = set(), cid
        while cur is not None and cur in ids:
            if cur in seen:
                problems.append(("category_tree", cid, "parent cycle")); break
            seen.add(cur); cur = ids[cur].get("parent")
        for s in c.get("detected_by") or []:
            if s not in SIGNAL_KINDS:
                problems.append(("category_vocab", cid, f"detected_by {s} is not a signal kind"))
        for a in c.get("advisory_by") or []:
            if a not in ADVISORY_BY:
                problems.append(("category_vocab", cid, f"advisory_by {a} is not a channel kind"))
        for ms in c.get("members_source") or []:
            f = ms.get("file")
            if f not in present:
                problems.append(("members_source", cid, f"file {f} not in catalogue")); continue
            for s in ms.get("slugs") or []:
                if s not in present[f]:
                    problems.append(("members_source_slug", cid, f"{f}:{s} not in catalogue"))
    return ids


def assign(cats, entries):
    members = {c["id"]: [] for c in cats if isinstance(c.get("id"), str)}
    for e in entries:
        e["categories"] = set(x for x in e["explicit_categories"] if x in members)
    for c in cats:
        for ms in c.get("members_source") or []:
            kinds, slugs = ms.get("kind"), ms.get("slugs")
            for e in entries:
                if e["file"] != ms.get("file"):
                    continue
                if kinds and e["kind"] not in kinds:
                    continue
                if slugs and e["slug"] not in slugs:
                    continue
                e["categories"].add(c["id"])
    for e in entries:   # report membership at the most specific level; roots keep entries no child claims
        specific = {x for x in e["categories"] if not any(y != x and y.startswith(x + "/") for y in e["categories"])}
        e["categories"] = specific
        for x in specific:
            members[x].append(e)
    return members


# ---- report ---------------------------------------------------------------------------------------------
def coverage(es, signal_free_ok):
    det = sum(1 for e in es if e["signals"] or e["signal_free"] or signal_free_ok)
    adv = sum(1 for e in es if e["channels"])
    ver = sum(1 for e in es if any(c["verified"] and c["parsed"] for c in e["channels"]))
    alert = sum(1 for e in es if any(c["verified"] and c["parsed"] in STRUCTURED and c["role"] == "advisory"
                                     for c in e["channels"]))
    return {"members": len(es), "detect": det, "advisory_any": adv, "advisory_verified": ver, "alertable": alert,
            "identified": sum(1 for e in es if e["ids"])}


def build_report(data_dir, cat_path):
    problems = []
    entries, present = load_catalogue(data_dir, problems)
    cdoc = json.loads(Path(cat_path).read_text(encoding="utf-8"))
    cats = cdoc.get("categories") or []
    ids = check_tree(cats, present, problems)
    members = assign([c for c in cats if isinstance(c.get("id"), str)], entries)
    for e in entries:
        ref = f"{e['file']}:{e['slug']}"
        free = e["signal_free"] or any(ids.get(x, {}).get("signal_free_reason") for x in e["categories"])
        if not e["categories"]:
            problems.append(("uncategorised", ref, f"kind={e['kind']}"))
        if not e["ids"]:
            problems.append(("no_identifier", ref, ""))
        if not e["signals"] and not free:
            problems.append(("no_signal", ref, "no signal and not marked signal-free"))
        if not e["channels"]:
            problems.append(("no_channel", ref, ""))
        elif not any(c["verified"] for c in e["channels"]):
            problems.append(("no_verified_channel", ref, ""))
    matrix = []
    for cid in sorted(ids):
        c = ids[cid]
        row = {"id": cid, **coverage(members.get(cid, []), bool(c.get("signal_free_reason")))}
        inline = c.get("members") or []
        row["inline"] = len(inline)
        row["inline_advisory"] = sum(1 for m in inline if m.get("advisory_by") or m.get("kind"))
        matrix.append(row)
    counts = {}
    for kind, _, _ in problems:
        counts[kind] = counts.get(kind, 0) + 1
    head = coverage(entries, False)
    head["signal_free"] = sum(1 for e in entries if not e["signals"])
    head["categorised"] = sum(1 for e in entries if e["categories"])
    head["categories"] = len(ids)
    head["hard_errors"] = sum(v for k, v in counts.items() if k in HARD)
    return {"headline": head, "matrix": matrix, "problem_counts": counts,
            "problems": [{"kind": k, "ref": r, "detail": d} for k, r, d in problems]}


def print_report(rep, out=None, limit=12):
    out = out or sys.stdout
    h = rep["headline"]
    print(f"ontology v2: {h['members']} catalogue entries, {h['categories']} categories; categorised {h['categorised']}, "
          f"identified {h['identified']}, detectable {h['detect']} (no repo signal {h['signal_free']}), "
          f"any channel {h['advisory_any']}, verified parsed channel {h['advisory_verified']}, "
          f"alertable advisory channel {h['alertable']}; hard errors {h['hard_errors']}", file=out)
    print(f"{'category':44} {'mem':>4} {'det':>4} {'adv':>4} {'ver':>4} {'alrt':>4} {'inl':>4}", file=out)
    for r in rep["matrix"]:
        depth = r["id"].count("/")
        name = ("  " * depth + r["id"].rsplit("/", 1)[-1])[:44]
        inl = f"{r['inline_advisory']}/{r['inline']}" if r["inline"] else "-"
        print(f"{name:44} {r['members']:>4} {r['detect']:>4} {r['advisory_any']:>4} {r['advisory_verified']:>4} "
              f"{r['alertable']:>4} {inl:>4}", file=out)
    print("columns: mem members; det detectable (signal or signal-free); adv any channel; ver verified parsed channel; "
          "alrt verified structured advisory channel; inl members outside the catalogue with an advisory source", file=out)
    print("problems: " + ", ".join(f"{k}={v}" for k, v in sorted(rep["problem_counts"].items())), file=out)
    shown = {}
    for p in rep["problems"]:
        if shown.get(p["kind"], 0) < (limit if p["kind"] in HARD else 3):
            shown[p["kind"]] = shown.get(p["kind"], 0) + 1
            print(f"  {'HARD' if p['kind'] in HARD else 'warn'} {p['kind']}: {p['ref']} {p['detail']}", file=out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", default=str(DATA))
    ap.add_argument("--categories", default=str(HERE / "categories.json"))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    rep = build_report(a.data, a.categories)
    if a.json:
        json.dump(rep, sys.stdout, indent=1)
        print()
    else:
        print_report(rep)
    return 1 if (a.strict and rep["headline"]["hard_errors"]) else 0


if __name__ == "__main__":
    sys.exit(main())
