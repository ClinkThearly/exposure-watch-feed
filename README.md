# Exposure Watch public feed

Public security facts for [Exposure Watch](https://github.com/ClinkThearly) clients: exploited vulnerabilities (CISA KEV), edge and enterprise vendor advisories, malicious packages, extension takedowns and SaaS/identity security incidents, normalized to one statement format (`central/SCHEMA.md`).

- Served from GitHub Pages under `v1/`: a small `manifest.json` (24 h expiry, sha256 per file), immutable event bundles, a daily snapshot and the vendor catalogue.
- Clients download every file and match against their own inventory locally. Nothing about any user is ever published here.
- Single-source or automatically extracted statements are `pending` and never alert on their own.
- Rebuilt every 30 minutes by `.github/workflows/central.yml`; feed channels are re-verified daily. Once a week a run also reads every record of the two newest years of the public CVE list (CVEProject/cvelistV5), from an anonymous git checkout.

MIT licensed.
