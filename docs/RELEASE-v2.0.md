# OBSIDIAN 2.0

The release where OBSIDIAN stops being a pile of lookups and starts thinking like an
attacker — and like the defender who has to fix it.

## Highlights

- **Recon that chains itself.** Give it a domain; it pivots onto everything new and
  in scope, hop after hop, inside a hard budget. Passive by default. A 2-hop recon of a
  domain now takes ~20 s and maps ~1000 entities.
- **Attack paths with MITRE ATT&CK.** Findings carry their ATT&CK techniques and are
  chained into plausible paths: *spoofable domain → leaked accounts → exposed login*.
- **Pentest-ready report.** Executive summary, attack paths, evidence per finding (which
  transform found it), a fix for every issue and a prioritized remediation plan.
- **144 transforms**, including SpiderFoot-parity modules (defense posture, reputation,
  identity) plus cloud/CDN detection, SPF chain analysis, commit-email discovery, npm,
  Bluesky — and active checks (CORS, risky HTTP methods, WordPress user enumeration)
  that the passive profile never runs.
- **Bring your cases.** Import Maltego (`.mtgx` / GraphML) and SpiderFoot (CSV / JSON);
  export back to Maltego losslessly, or to STIX 2.1, MISP and GraphML.
- **Make it yours, no fork needed.** YAML correlation rules (neighbour conditions,
  aggregation), YAML playbooks, and Python plugins in `~/.obsidian/plugins/`
  (`obsidian plugin new NAME`, guide in `docs/PLUGINS.md`).
- **Identity resolution.** Groups the user / email / name that look like one person,
  with evidence and confidence — and only links them, never merges behind your back.
- **A monitor that survives restarts** and pages you (ntfy) about *new* critical
  findings first, not about noise.
- **Graph editing like Maltego**: link and delete nodes by hand; deletions persist.

## Breaking changes

- Legacy v1 API removed (everything lives in `/api/v2/*`).
- Recon is passive by default: active scans need `--activo` / unticking "passive only".
- Some keyless-looking modules that actually need a key are now marked `requires_key`.

Full list: [CHANGELOG.md](../CHANGELOG.md).

## Numbers

144 transforms · 18 built-in + 22 YAML correlation rules · 8 playbooks · 742 tests ·
browser end-to-end suite green.
