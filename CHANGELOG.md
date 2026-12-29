# Changelog

All notable changes to OBSIDIAN are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/); this project aims
to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.3.1] - unreleased

### Fixed
- After logging in, some browsers landed on "Not Found": the icon they ask for on their own was saved
  as the page to go back to. Only real pages are remembered now.
- `pastes_github` never worked: GitHub rejected its query. It asks one word at a time now.
- Scope: `::ffff:1.2.3.4` is the same address as `1.2.3.4`, and a tool that goes out to the network no
  longer runs on a target the scope cannot read (`127.1`, `localhost`).
- With a `socks5://` proxy, or the repeater over Tor, the names you look up no longer go through your own DNS.
- A username that starts with `-` could be read as an option by the tools it was sent to.
- One broken character in the log of contacts stopped the whole case from being saved.
- Names inside boxes (companies, breaches, countries) were light text on a light color; now they can be read.

## [2.3.0] - 2026-12-26

### Added
- **The mirror** (`◈ mirror`, key `m`, `mirror` in the CLI, a section in the report): the case
  weighs itself. Every transform declares its real origin, so three modules that read the same
  database count as one voice. It shows what is corroborated, what hangs from a single source,
  what falls if a datum or a source is false, which sources contradict each other, which test
  to run next, who did not answer and who knows what you are investigating. **Strengthen**
  runs those tests one by one, without contacting the target, and says how much the case
  firmed up. No AI.
- **22 keyless passive transforms** that work as second opinions:
  `subdomain_center`, `mnemonic_pdns`, `mnemonic_ip`, `dns_consensus`, `geo_ipwhois`,
  `geo_maxmind`, `asn_info`, `peeringdb_asn`, `netblock_info`, `gleif_org`, `wikidata_org`,
  `orcid_person`, `crates_user`, `codeberg_user`, `devto_user`, `chesscom_user`,
  `codeforces_user`, `huggingface_user`, `minecraft_user`, `repo_info`, `cve_record`,
  `mempool_balance`.
- **The scope** (`⛨ scope`, `scope` in the CLI, a section in the report): optional, per case. Load the
  hosts, networks and exclusions you were authorized to touch, and whatever contacts a target outside
  them does not run (transforms, chained recon, playbooks, monitor, repeater, host tools, redirects).
  Passive sources are never blocked, and you can override a block by giving a reason. With the mirror,
  it says how proven each asset is before you touch it.
- **The map is now the graph seen by place.** Side by side, with a shared selection. Domains, ports,
  technologies and CVEs take the place of the IP they hang from; each point says how certain it is
  (three databases compared, an uncertainty circle, shared IPs hollow); alerts for quakes, disasters
  and fires that reach the case; a timeline that moves map and graph; box selection; points you mark
  (new `place` type); satellite view; sun and shadows to check a photo; colours by risk, certainty,
  scope, mirror or type. Also a section in the report and `map` in the CLI.
- **`triangulate`**: where a server can really be, from its ping to about 30 public probes. It
  exposes false locations and anycast, and the mirror counts it as a contradiction. Never runs in an
  automatic recon.
- `place_name` and `place_photos` (OpenStreetMap, Wikimedia Commons). 170 transforms in total.
- CVEs can be added by hand from the type menu, not only from the CLI.
- **Log of contacts**: what contacted a target, when and with what result, with or without a scope.
- The case remembers which sources did not answer, and which data you typed yourself.

### Changed
- Basemap tiles go through the server, so Tor or the proxy covers what area you look at. Before, the
  browser asked the tile provider directly.
- `metadata` keeps the time of the photo; `chronolocation` computes the sun instead of only linking.
- **A slow source no longer holds the recon.** Each transform has its own time limit, counted from
  its own start, and a hung one gives its place to the next. Before, one could hold the whole
  batch for minutes.
- **When the local DNS stays silent** (some routers and DNSSEC resolvers never answer "does not
  exist"), names are asked over HTTPS to Cloudflare. It goes through Tor or the proxy when they
  are on, and never goes out with the kill-switch on and no Tor.
- `Ctrl+C` during a CLI recon saves what had already arrived.
- The graph stays in view while you read the side panel.
- **Technologies keep their version** (`nginx 1.18.0`, not `nginx`) when the server, nmap, Shodan or
  InternetDB give it.
- The node panel no longer hides data after the eighth property: the rest folds under a counter,
  and what could not be checked goes first.
- The Tools view and `run` in the CLI show what a transform learned about the target itself
  (end of life, EPSS, reputation...). It used to read "0 results".
- The same alias on another platform counts as a guess in the mirror until two platforms agree.
- `buckets` takes seconds instead of a minute.

### Fixed
- **False "nothing found"**, the worst kind of bug here. Each was found by asking for something
  with a known answer:
  - `hashlookup` tagged known malware (WannaCry) as a known, legitimate file. It is now
    `malicious` and a critical finding.
  - `cve_lookup` returned nothing for `nginx 1.18.0` or `OpenSSH 8.2`, and read only the newest 200
    CVEs of a product. It now reads up to 2,000, keeps those whose range covers the version, puts
    exploited ones first, and says how many it checked.
  - `eol` ignored the version written in the name.
  - `urlscan` was always empty: the service answers "0 results" to a browser User-Agent.
  - `wayback` spent its 300 rows on the home page and hardly ever reached a subdomain.
  - `tech`, `http_probe`, `favicon_hash`, `exposed_files` and the screenshot reported sites that only
    speak plain HTTP as down.
  - `transliterate` left Latin letters inside Cyrillic names.
  - `wikidata_org` did not know that "Google LLC" is Google.
  - `sherlock` did not mention the sites it could not reach; without a network it read "no accounts".
    It now says what share of the sites was not checked. `maigret` did the opposite: with 1 site in
    10 blocked it threw away the other nine.
  - `theharvester` prints the same thing with no network as with no data.
  - A source that answers with a **web page instead of data** (notice, challenge, moved feed) counted as an
    empty list: `ip_blocklist`, `tor_exit`, `openphish`, `disposable_email`, `breaches`, `pgp_keys`,
    `reverse_ip`, `subdomains_ht` and `rapiddns` read "clean". `buckets` even listed ten that did not
    exist, and took a 429 or a 500 for "there is none".
  - An answer `200` that only carries an error message counted as "no data". And `hashlookup` tagged a file
    as known and legitimate with any `200`, even if the answer was not about that file.
- **Accounts that do not exist.** Some sites answer "yes" to any username: a made-up one had 11 profiles
  in `sherlock`. `sherlock` and `maigret` now ask those sites again for a random name and discard the
  ones that also say yes, and tell you which.
- A tool that ran out of time threw away everything it had found. What arrived is kept, and the rest is
  reported as not checked.
- A domain that does not exist was reported as "spoofable".
- `breaches` counted the same breach twice when two sources wrote it differently (`500px`, `500px.com`).
- Names that do not exist took 30 seconds or more each on a slow local DNS. They take a few.
- Page titles and text with accents came out broken (`MÃ©xico`) when the server does not declare its
  encoding. Pages are now read like a browser does. Titles no longer show `&iacute;`.
- A URL whose domain does not exist said "blocked (SSRF)" after up to two minutes. It says the name does not
  resolve, in seconds.
- `wayback_urls` brought scraps of broken HTML as if they were addresses.
- **Silent cuts.** Transforms that show only the first results now say so (`30 of 323`), and always pick the
  same ones: some chose 15 at random on each run. `github_sec` states its scope (last commits of up to 10
  repos), because its "nothing found" read as "no secrets on their GitHub".
- `mnemonic_ip` returned pieces of SPF macros as if they were domains.
- **Names made up by wildcard DNS** counted as evidence: in a real recon, 358 of 375 "subdomains"
  answered only because the domain answers to anything. Every source is now checked, the mirror
  treats those names as a guess unless a certificate was issued for them, and they no longer
  show up as shared points.
- The local AI answered 404 when the default model was not installed. It now uses one that is,
  or says which command to run.
- **Terminal injection**: control codes and bidi marks inside target data (page titles, TXT,
  WHOIS) reached the terminal from the CLI. They are now replaced.
- `wayback_since` held the most recent capture instead of the first one.
- The same GitHub repository and the same ASN appeared as two nodes under different names.
- A datum no longer links to itself.
- New nodes with no link to what was on screen piled up in the center of the graph.
- The password checker speaks Spanish in the Spanish interface.

## [2.2.0] - 2026-12-25

### Added
- **Undo / redo** (`Ctrl+Z`, `Ctrl+Shift+Z`) for edits, transforms, recon runs and imports: up
  to 50 steps per case, kept in memory until the server restarts.
- **One case per browser tab**: a recon in one case no longer blocks or mixes with another. A
  deleted case answers 410 instead of falling back to the active one.
- **Graph**: box selection (Shift+drag), actions on many nodes, sortable and filterable table,
  and tree, radial and by-type layouts.
- **Interface in Spanish and English** (header selector; follows the browser by default).
  Findings, case data and exports stay in English.
- **Search in all saved cases** (values, notes and tags), free Shodan / Netlas queries, a
  local password checker with an optional k-anonymity breach check, and a phishing-exposure
  report. All four are also in the CLI: `search`, `query`, `password`, `phishing`.
- Website in `docs/`: two languages, no third-party requests, no analytics.
- `--contact` and `--active` as English names of `--contacto` and `--activo`.

### Changed
- DNS lookups in bulk go through one UDP socket instead of one `dig` process per name.
- Autosave writes only the rows that changed.
- Deleting nodes no longer asks twice: it can be undone.
- The OPSEC profile is reserved while a case uses the network; a case with a different
  profile waits.

### Fixed
- Opening a case leaves the whole graph in view (it was cut at the top and bottom).
- Labels no longer touch the icon below in the by-type and tree layouts, and the buttons of
  the Findings panel wrap instead of overflowing.

### Removed
- The unused `casos.db` database that the old version left behind.

## [2.1.0] - 2026-12-25

Fixes from an external review (8 independent reviewers: two competitive analyses,
old-vs-new comparison, core/web/transforms code review, AppSec audit, product/UX/docs).

### License

- Changed from PolyForm Noncommercial 1.0.0 to **PolyForm Internal Use 1.0.0**: commercial
  use (paid pentests, bug bounty, consulting) is now allowed; distributing OBSIDIAN or any
  fork/modified version, or offering it as a hosted service, still needs written permission.

### Security / OPSEC
- **Passive means passive**: 22 transforms that connect to the target (HTTP probe,
  TLS, headers, screenshot, favicon, takeover, web links...) are flagged
  `toca_objetivo` and skipped by the default profile. New **light contact** profile
  (`--contacto`) allows them without scans.
- **No DNS leak with Tor/proxy**: no local resolution when traffic is proxied; the
  headless browser uses the same proxy and filters every request (SSRF); tools that
  can't be proxied (nmap, dig, raw TLS) are blocked instead of going out directly.
- The case's OPSEC profile is applied on every case switch (web, resumed monitor,
  CLI); a profile that requires anonymity without Tor fails closed; invalid profiles
  are rejected; switching case during a running recon returns 409.
- Unauthenticated memory DoS closed (`MAX_CONTENT_LENGTH`, login checked before the
  body is read); `/static/./ela` login bypass closed; DNS-rebinding Host guard
  (`OBSIDIAN_ALLOWED_HOSTS`); terminal/PTY/Metasploit gated on the real connection
  (loopback, no proxy headers); ReDoS-prone YAML rules rejected; XXE filter covers
  UTF-16/32; webhook token >= 16 chars, proxy/jitter hygiene, active playbooks need
  `"activo": true`; vault key created 0600 atomically; no `changeme` default in
  docker-compose.

### Data quality
- `dns_resolve_sub` (new, 145 transforms): stale names -> `no-dns`, wildcard DNS ->
  `wildcard`.
- Evidence-based tags: `takeover` only with a dangling CNAME or fingerprint (else
  `takeover-candidate`); same-NS typosquat variants -> `same-owner`; `dns_posture`
  no longer calls a domain spoofable when DNS failed; IntelX waits for the search;
  `ip_blocklist` errors when most feeds are down; BTC addresses checksum-validated;
  phone numbers without a country code are not guessed; cert pivots on shared CDN
  certs are dropped; generated search links are tagged `search-link` and never pivoted.
- Private public suffixes (github.io, herokuapp.com, s3.amazonaws.com...) bound the
  chained recon's scope.
- `github_sec` no longer stores the secret in clear text.

- crt.sh and theHarvester subdomains are bulk-resolved (via your resolver, never the
  target; skipped under Tor/proxy): on example.com 996 of 1000 were dead names, now
  tagged `no-dns`, dimmed in the graph and never pivoted.

### UI
- Leaf nodes are grouped by type from 600 nodes (`⊞ group`), the transform menu
  scrolls and filters, deleting a selection is one request.

### Core
- Autosave no longer replays every deletion (17.8 s -> 0.6 s with 3000 deletions).
- JSON/GraphML/MTGX export -> import keeps every entity, link, property, provenance
  and confidence; untrusted JSON imports are validated field by field.
- STIX: IPv6 as `ipv6-addr`, every `note` has `object_refs`.
- Deleting a case deletes its snapshots and an in-flight autosave can't recreate it;
  recon merges never resurrect entities deleted meanwhile; a failing plugin is
  rolled back.
- Vault export escapes target text (Markdown injection); internal errors return 500
  again instead of 422.

### Docs
- README claims corrected (key count, PDF, OPSEC scope, missing tools, round trip).

## [2.0.0] - 2026-12-25

Foundations pass ("cimientos"): fixing what a 4-agent audit found before adding new
capabilities. Every change ships with tests.

### Breaking
- **Legacy v1 API removed**: `/api/case*`, `/api/find`, `/api/run`, `/api/report`,
  `/api/darkweb`, `/api/shodan`, `/api/netlas`, `/api/kali|parrot|remnux|blackarch`,
  `/api/apikeys`, `/api/timeline`, `/api/monitor`, `/api/grafo`, `/api/data`, `/report_pdf`.
  Everything they did lives in `/api/v2/*` (the v2 UI never used them). `/api/status`
  stays, now `{ok, workspace, entities}`.
- **Recon is passive by default**: port scans, nuclei and sensitive-path probes only run
  with `{"activo": true}` (web), the unticked "passive only" box (UI) or `--activo` (CLI).
- `pastes_github`, `pastes_github_email`, `url_check` are marked `requires_key` and no
  longer run in keyless recon.

### Added
- STIX 2.1 export now carries MITRE ATT&CK: one `attack-pattern` per technique (standard
  `mitre-attack` external reference + kill-chain phase), referenced from each finding's note.
- **3 identity transforms (t12, keyless)**: `keybase_user` (cryptographically *verified* proofs
  that the same person owns Twitter / GitHub / Reddit / HN accounts and domains — they feed
  identity resolution), `wikipedia_user` (edits, registration, blocks; exact case-sensitive
  name recorded), `lichess_user` (real name, bio links). Total: 144.
- `ip_blocklist` checks 5 keyless feeds instead of 1: Feodo C2, Spamhaus DROP, Emerging
  Threats compromised (-> `threat-listed`) and CINS Army, blocklist.de (attacking honeypots,
  noisier -> `abusive`). ~44k entries, O(1) lookup for single IPs; feeds that failed are
  recorded on the entity (`blocklist_feeds_caidos`) so a "clean" result says what it covers.
- **Pentest-ready report**: executive summary (counts, worst attack path, what to fix first),
  per-finding **fix** and **evidence** (entity + the transform that found it), and a
  **remediation plan** (one row per issue, priority and deadline: critical now / high 1-2
  weeks / medium 30 days). `core/remediacion.py` covers every known rule (enforced by a test).
  Built-in YAML rule messages are now in English like the rest of the report.
- **YAML playbooks** (`core/playbooks.py`, `~/.obsidian/playbooks.yaml`): your own transform
  chains, validated up front (an unknown step rejects the playbook instead of being skipped
  silently). Editor in Playbooks, `/api/v2/playbooks/yaml`, CLI `obsidian playbooks` /
  `obsidian playbook NAME VALUE` (playbooks with active steps need `--activo`; the UI marks
  them ACTIVE). New built-ins: `bug_bounty`, `defense_posture`, `developer`.
- **User plugins** in `~/.obsidian/plugins/*.py`: loaded after the built-ins (cannot replace
  one), each transform marked with its file (`plugin` field in `/api/v2/transforms`),
  failures listed with the reason (`/api/v2/plugins`, `obsidian plugins`). Files or a
  directory writable by other users are refused. `obsidian plugin new NAME` writes the
  template (`plantillas/plugin.py`, 0600 in a 0700 dir); guide in `docs/PLUGINS.md`.
- **CLI parity**: `findings` (ATT&CK ids + attack paths, `--json`), `identities [--link N]`,
  `rules list|check|install` (install backs up the previous file to `.bak`),
  `monitor -w ws [--interval S] [--once]` (foreground / cron), and `export mtgx|stix|misp|graphml`.
- **Attack paths + MITRE ATT&CK** (`core/ataque.py`): every finding carries its ATT&CK
  technique ids (YAML rules can add `mitre:`), and findings are chained into 5 attack-path
  templates (phishing -> credentials -> access, leaked creds -> valid account, fingerprint ->
  CVE -> foothold, dangling DNS -> takeover, exposed data). Shown in the findings panel
  (`PATH` rows), the HTML report ("Attack paths" + ATT&CK column) and `/api/v2/attack_paths`.

### Fixed
- Risk score calibration (found on a real recon): repeats of the same rule now add a quarter
  each, capped at 2x — example.com went from 100/100 (28 look-alike domains) to 22/100. An
  attack path made only of low findings is `medium`, not `high`, even when complete.
- **API never answers 500 to bad input** (found by fuzzing all 57 mutating routes: 42 crashed):
  a JSON body that is not an object -> 400 (one `before_request`); core primitives
  (`valid_type`, `Store.get`, `_case_slug`, text extraction, language detection) tolerate
  wrong types; a wrong field type anywhere else -> 422 with the traceback logged; AI
  upstream failures -> 502. `test_fuzz_api.py` keeps it that way.
- Import hardening (2nd review): hostile/corrupt files (non-dict rows, deep nesting, broken
  deflate, encrypted zip) return 400 instead of 500; imported tags must look like tags
  (`[a-z0-9:_-]`, <=40 chars, <=20 per entity) since they drive findings; the OBSIDIAN-JSON
  path now drops malformed values (e.g. `-oG …`) and dangling relations. A node deleted
  while a recon on it was running no longer reappears. Lone surrogates are stripped at
  normalization (they crashed the id hash) and from XML exports.
- Review findings: a dangling symlink in `~/.obsidian/plugins` crashed web + CLI at start
  (now skipped; symlinked plugins are refused); analyst-marked false positives no longer
  count toward `min_count` / `related`; `contains` works on lists of numbers; identity
  linking never stamps an existing person as synthetic; a partial blocklist load is retried
  after 10 min instead of 6 h.
- **Recon 3x faster, 2x more data** (measured: passive 2-hop recon of example.com 62 s / 552
  entities -> 21 s / 1047). HTTP read timeouts are no longer retried (a slow server stays
  slow: Wayback CDX went 20 s -> 62 s); theHarvester now queries only sources OBSIDIAN does
  not already have (subdomaincenter, thc, duckduckgo, arquivo) instead of repeating crtsh /
  certspotter / hackertarget / rapiddns.
- OPSEC panel opened only after the exit-IP check returned (seconds on a slow network);
  it now opens instantly with "checking…" and ignores stale responses. Was also the
  intermittent e2e failure.
- **Persistent monitor**: the running monitor is saved to `~/.obsidian/monitor.json` and resumes
  on server start (re-opening its workspace); stopping it or switching case clears it.
  Alerts put NEW high/critical findings first (`[HIGH] subdomain vulnerable to takeover…`)
  with ntfy priority `urgent` for critical; already-alerted findings are not repeated.
  `tasks` are validated (registered transforms only).
- **Identity resolution** (`core/identidad.py`, Insights → IDENTITIES): groups user / email /
  person that are probably one person (email local part = username, name = username,
  graph links...), with evidence and a confidence (weakest link). `▶ link` ties the group
  under one person with `same identity` edges — nothing is merged or deleted. API:
  `GET /api/v2/identities`, `POST /api/v2/identities/link`.
- **7 transforms (t11, keyless)**: `cloud_provider` (IP in AWS / Google Cloud / Cloudflare /
  Fastly published ranges -> tags `cloud` / `cdn`, provider, service, region),
  `abuse_contact` (RIPEstat), `spf_includes` (expands the SPF chain, flags >10 lookups =
  permerror), `github_commit_emails` (author emails from the user's own repos' commits),
  `bluesky_user`, `npm_user` (packages + publisher email), and the active `wp_users`
  (WordPress REST user enumeration; skipped by the passive profile). Total: 141.
- **Maltego export (`/api/v2/export/mtgx`)**: native `.mtgx` with standard Maltego entity
  types; OBSIDIAN type and tags ride along as `obsidian.type` / `obsidian.tags`, so
  exporting and re-importing is lossless (types Maltego lacks, like `port`, survive).
- **YAML correlation engine v2**: `type` lists, `tags_all` / `tags_any` / `not_tags`,
  `value_regex`, `properties` with `eq ne contains regex exists gte lte`, `related:`
  (neighbour conditions with `min`), `group_by` + `min_count` aggregation with
  `{count}` / `{values}`. Built-in pack `reglas/default.yaml` (22 rules: KEV/EPSS CVEs,
  exposed secrets/files, spoofable domain + leaked accounts, mass leak, dangling DNS,
  bad-reputation hosting, typosquats, leak channels...). Rules editor in Playbooks;
  `/api/v2/rules` reports per-rule errors and refuses to overwrite a good file with an
  unreadable one. The CLI now loads `~/.obsidian/reglas.yaml` too.
- Recon that chains itself: `profundidad` / `presupuesto` (web), `--depth` / `--budget`
  (CLI), "chain hops" selector (UI); scope = same registrable domain, identities never
  jump to freemail domains.
- Import of Maltego (`.mtgx`, GraphML) and SpiderFoot (CSV / JSON) cases:
  `POST /api/v2/import/file`, `obsidian import`, file picker in Playbooks.
- 22 SpiderFoot-parity transforms (defensive posture, passive web recon, reputation,
  identity, 2 active checks) and correlation findings for their tags.
- Manual graph editing: link two nodes, delete nodes/links (persisted).

### Security
- Gate host/distro tool execution (`/api/v2/distro/run`, `/api/kali|parrot|remnux|blackarch`)
  behind the same loopback check as the web terminal, and block absolute-path /
  traversal args in `_host_tool_run` so a request can no longer read the vault key.
- Harden the session cookie (`SameSite=Strict`, explicit `HttpOnly`, `Secure` when
  served over HTTPS) and add an `Origin`-based CSRF guard on state-changing requests.
- Add security headers on every response (CSP that blocks external scripts / framing /
  object / base-hijack, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
- Escape OSINT data (`caso` / `target`) in the legacy classic UI before `innerHTML`
  (stored-XSS class), and reject control characters in `/api/run` arguments.
- Prune the per-IP login-attempt map so it can't grow unbounded.
- Close indirect XSS in the v2 UI: AI summaries / second-shield reviews render as text,
  workspace names and API notes are escaped, and external links / webcam iframes only
  accept `http(s)` URLs (`safeUrl`), blocking `javascript:` / `data:`.
- File-analysis tools (host, distrobox, Kali) only read files inside `~/obsidian-samples`
  (`OBSIDIAN_SAMPLES_DIR`), resolved with `realpath`. Distrobox mounts `$HOME`, so before
  this a container tool could read the vault key; relative paths also slipped past the
  old host guard.
- The `/ws/terminal` WebSocket now requires a same-origin `Origin` header and is
  rejected with 403 before the upgrade (Cross-Site WebSocket Hijacking).
- **Breaking:** the token-in-URL webhook `POST /api/v2/webhook/<token>` now returns
  `410 Gone` (the token leaked to access logs). Use `POST /api/v2/webhook/run` with the
  `X-OBSIDIAN-Token` header.

### Fixed
- `Store` is now thread-safe (RLock): the background monitor and request threads no
  longer crash it mid-iteration.
- Schema migration normalizes a value before computing its id and merges on id
  collision, instead of orphaning relations and silently dropping rows.
- `cert-expired` correlation rule is locale-independent (was silently dead on a
  non-English locale).
- `Monitor.stop()` joins its thread, so a quick stop→start can't run two mutator
  threads at once.
- STIX export: `note` objects now carry the required `created`/`modified` and link
  to their observables via `object_refs`.
- GraphML export strips XML-illegal control characters (was producing unparseable files).
- Dead sources: `eth_balance` uses a current keyless RPC (was the deprecated
  cloudflare-eth gateway); the dead `hibp-api-key: free` placeholder is gone.
- `github_sec` filters false positives with Shannon entropy + a placeholder/test-file
  allowlist, so example keys no longer surface as "critical" leaks.

### Changed
- Transforms carry an `ok` / `error` / `empty` status: a failed, banned or rate-limited
  source is no longer indistinguishable from "the target is clean". Applied to `crtsh`,
  `subdomains_ht`, `reverse_ip`, `rapiddns`, and reported by `/api/v2/run`.
- Shared HTTP session now retries with exponential backoff and honors `Retry-After`
  on 429/5xx.
- Correlation accepts `yaml_rules=` so a case's rules no longer leak into another.

### Added
- GitHub Actions CI (pytest on Python 3.11–3.13 + pyflakes) — the test badge is now enforced.
- `pyproject.toml` (PEP 621) with metadata, pinned dependencies, a `dev` extra, an
  `obsidian` entry point, and centralized pytest config.

## [1.0.0]

- First consolidated release: Maltego-style typed entity graph + SpiderFoot-style
  correlation engine, 114 transforms, 17 correlation rules, web UI and CLI, all local.
