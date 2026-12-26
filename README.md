<p align="center">
  <img src="docs/img/logo.png" alt="OBSIDIAN" width="180">
</p>

# OBSIDIAN

**An OSINT and reconnaissance framework: typed data, transforms, an interactive graph, and automatic risk correlation.**

*Security shouldn't come at an exorbitant price.*

**[Website](https://nadiee567-lgtm.github.io/obsidian/)** · [Install](#install) · [Changelog](CHANGELOG.md) · Interface in English and Spanish

![License: PolyForm Internal Use](https://img.shields.io/badge/license-PolyForm%20Internal%20Use%201.0.0-blue)
![Python 3.13](https://img.shields.io/badge/python-3.13-3776ab)
![Tests](https://img.shields.io/badge/tests-1128%20passing-brightgreen)
![CI](https://github.com/nadiee567-lgtm/OBSIDIAN/actions/workflows/ci.yml/badge.svg)
![Transforms](https://img.shields.io/badge/transforms-170-orange)

OBSIDIAN takes two ideas that already work — Maltego's model (entities you expand
with transforms into a graph) and SpiderFoot's (typed events feeding a correlation
engine) — and puts them in one local tool with no cloud dependency. You point a
transform at a target, the graph grows on its own, an engine looks for risk, and a
background monitor pings your phone when something changes. Most of it runs without
a single API key.

![Interactive graph](docs/img/grafo.jpg)

---

## The map of the case & command dashboard

The map is the graph seen by place. They open **side by side and share the selection**: click
a point and its nodes light up in the graph; click a node and the map takes you there. Graph
filters, colours and the timeline act on both.

- **Everything has a place, not only IPs.** A domain, a port, a technology or a CVE takes the
  place of the IP it hangs from. What has no place yet is listed, with a button to locate it.
- **It says how certain each point is.** Up to three location databases are compared: if they
  disagree, the circle covers them all; if one only knows the country, its point (the middle of
  the country) is not drawn; if the IP is shared worldwide, the point is hollow.
- **It can measure instead of believing.** `triangulate` pings the IP from about 30 public probes
  ([Globalping](https://globalping.io), keyless). Light in fibre sets the limit: a server that
  answers Frankfurt in 3 ms cannot be in Mexico. It exposes false locations and shared (anycast)
  IPs. The target sees the probes, not you, and it respects the scope.
- **Check a photo with the sun.** For a photo with GPS, or any point you mark: where the sun was,
  where shadows pointed and how long they were, at what hours a measured shadow fits, and whether
  the camera clock contradicts its own GPS. Computed on your machine.
- **Alerts near your assets.** Quakes, disasters and fires that reach a place of the case. The
  comparison runs locally: nobody is told where your assets are.
- **Search from the map.** Draw a box to select in the graph what is inside; mark a point to add
  it to the case and ask what is there (OpenStreetMap) or for public photos nearby (Wikimedia).
- **Timeline** by when you found each datum or by its own date, **satellite** view, and a map with
  countries, providers and concentration in the report. In the terminal: `obsidian map -w <case>`.

Basemap tiles go through the server, so Tor or the proxy covers what area you look at. The
alert radii are a rule of thumb, not seismology.

It also draws live global feeds (2D or 3D globe): flights, earthquakes, wildfires, disasters,
weather radar, submarine cables, satellites, news and public webcams, all from keyless (or
free-key) public sources. Every panel is reachable from a left icon dock.

![The case on the map, next to the graph](docs/img/livemap.jpg)

**Map layers (real data, most keyless):**

| Layer | Source |
|---|---|
| 🎯 Your case | Everything that has a place (IPs, what hangs from them, photos with GPS, marked points), with routes between places that are linked in the graph |
| ✈️ Aviation | OpenSky ADS-B — thousands of live flights as airplane icons rotated by heading (altitude/speed/callsign in the popup) |
| 🌋 Earthquakes | USGS (24h) — magnitude, depth, time, tsunami flag |
| 🔥 Fires | NASA EONET — **only fires active in the last 14 days** (honest count, not stale "open" events) |
| 🌊 Disasters | GDACS — drawn as **zones** with a real km radius by alert level |
| 🌧️ Severe weather | RainViewer radar — rain shown as coloured **zones**, not dots |
| 🔌 Undersea cables | 510 real submarine fibre cables |
| 🛰️ Satellites | CelesTrak TLEs propagated live with SGP4 (real orbits, moving) |
| 📷 Live webcams | Windy Webcams (free key) — real geolocated public cameras, live player in the popup |
| 📰 / 📺 News & TV | GDELT live headlines by country + embedded 24/7 news channels (Al Jazeera, DW, France 24, Sky, Bloomberg, ABC) |

**Command panels (in the dock):**

- **▶ Playbooks** — one-click recon chains that cascade from a seed (external recon, attack
  surface, IP recon, person, email) + **bulk target import**.
- **⚡ HTTP repeater** — craft & send custom requests, see the raw response (anti-SSRF, honors OPSEC).
- **📊 Stats** — live investigation numbers: risk score, findings by severity, actively-exploited
  CVEs, exposed secrets/files, open ports, subdomains, IPs, countries.
- **📋 Briefing** — a daily world briefing composed from the live feeds; **pure data, no LLM,
  runs on any machine**, with an *optional* on-demand summary from a local Ollama model (never a
  24/7 daemon; degrades cleanly if Ollama isn't installed).
- **⇄ Diff & ▦ Triage** — compare two workspaces; move findings across new/investigating/confirmed/dismissed.
- **⌨ Terminal** — a real shell on the host (git clone, pip, …), plus an **interactive PTY mode**
  (xterm.js over WebSocket) for full TUIs (vim, top, colours). Loopback-gated.
- **💥 Metasploit console** — drive a real `msfconsole` from the browser via the msfrpcd RPC
  (loopback + login gated; authorized targets only; degrades with setup steps if not running).
- **🛡 Extreme OPSEC**, **⬇ Export/interop**, **🔑 API keys** — as described below.

---

## The mirror: how true is your case?

Other tools tell you what they found. OBSIDIAN also tells you **how much of it you can believe**,
and what happens to the rest if one piece is wrong. Press `m` (or **◈ mirror**) and the case
weighs itself:

- **Origins, not mentions.** Three modules that all read Certificate Transparency are one voice,
  not three. A datum counts as *corroborated* only when two or more independent origins say it.
  Repeats of the same origin are listed as **echoes**.
- **Break it.** Pick any node, or a whole source, and see what falls if it were false: the graph
  cracks from that point and everything that depended only on it goes dark. Nothing is deleted.
- **What holds up the case.** The data that most conclusions hang from, ranked, so you verify
  those first.
- **Contradictions.** Two sources that place an IP in different countries, a domain archived years
  before its registration date, an account that Sherlock sees and the official API denies.
- **Next test.** For each weak point, the transform that asks an origin that has not spoken yet.
  **Strengthen the case** runs them for you, one by one, without contacting the target.
- **Who did not answer**, because a source that is down is not "no results", and **who knows**
  what you are investigating, because you asked them.

It is deterministic: no AI, no scores out of thin air. Same case, same answer. It is in the web UI,
in the HTML report (every finding carries its evidence level) and in the terminal:

```bash
python obsidian_cli.py mirror -w case1                       # firmness, contradictions, next tests
python obsidian_cli.py mirror -w case1 --breaks 203.0.113.7  # what falls if this is false
python obsidian_cli.py mirror -w case1 --without "Shodan"    # what is left without that source
python obsidian_cli.py mirror -w case1 --strengthen 20       # run the next tests, see the firmness change
```

What it cannot do: it measures how well *supported* a datum is, not whether it is true. Two
independent sources can be wrong at the same time.

![The mirror: a broken node and what falls with it](docs/img/espejo.jpg)

---

## The scope: touch only what you were authorized to

Optional, per case. Without a scope nothing is blocked and OBSIDIAN works as always. If you have a
contract or a bug bounty program, load it (**⛨ scope**, or the terminal) and every transform that
**contacts** a target checks it first: nmap, nuclei, HTTP probes, screenshots, chained recon,
playbooks, the monitor, the HTTP repeater and the host tools.

```bash
python obsidian_cli.py scope -w acme --file scope.txt           # one per line, "!" = excluded
python obsidian_cli.py scope -w acme --allow acme.com '*.acme.com' 203.0.113.0/24 --exclude vpn.acme.com
python obsidian_cli.py scope -w acme --check 203.0.113.9        # may I? exit code 1 = no
python obsidian_cli.py scope -w acme                            # assets against the scope
python obsidian_cli.py scope -w acme --log                      # what you contacted, and when
```

- `acme.com` is only that host; `*.acme.com` is what hangs from it. An exclusion always wins and
  drags its subdomains. A redirect to a host outside the scope is not followed. A line that cannot
  be understood is an error, never ignored.
- **Passive sources are never blocked**: they do not contact the target.
- **You decide.** A block can be overridden for one run by giving a reason, which stays in the log.
- **With the mirror**: assets in scope are listed weakest evidence first (confirm before touching),
  and those related to the target but not listed, best supported first (ask the client).
- **Log**: every contact, start and end in UTC, tool, target and result, in the case and the report.
  It is kept with or without a scope.

What it does not cover: the built-in terminal, Metasploit and plugins that do not declare
`activo` or `toca_objetivo`. Through Tor or a proxy, a name that resolves to an excluded IP is not
detected (asking the DNS would leak the target). It is a safety net, not legal advice.

---

## What it does

**Typed data model.** Every datum is a typed entity (domain, ip, email, subdomain,
username, wallet, and 18 more) with a deterministic id. The same IP found by two
different sources collapses into one node. Nothing is stored twice, and every value
carries where it came from.

**Transform engine — 170 of them.** DNS, RDAP, Certificate Transparency, subdomain
enumeration (crt.sh, certspotter, HackerTarget, **RapidDNS**), passive DNS
(AlienVault OTX, free key), **reverse-IP co-hosting lookup**, HTTP probing, screenshots, nuclei,
**a deep nmap scan (top-1000 + service/version + default NSE scripts)**, tech and CVE
lookups, **CVE exploit intel (EPSS probability + CISA Known-Exploited)**, **exposed-file
probing (.env / .git / backups / configs)**, **hardcoded-secret scanning of a page and its
JavaScript**, breach checks, infostealer logs, IP reputation, favicon and
TLS-cert pivots, Wayback, **historical URL/endpoint discovery (Wayback CDX)**,
**ASN → announced-netblock mapping (RIPEstat)**, reverse WHOIS, EXIF metadata, crypto
tracing, end-of-life detection, passive exposure from Shodan InternetDB (ports and CVEs
with no key), active subnet scanning, and email/username footprinting (holehe, maigret,
theHarvester). SpiderFoot-parity modules: **defensive posture** (HTTP security headers,
SPF/DMARC/MTA-STS/CAA/DNSSEC, security.txt, CIRCL known-file hashes), **passive web recon**
(robots/sitemap, home-page links, social profiles and shared analytics/ad IDs, Common Crawl,
SRV records, TLD variants), **reputation** (OpenPhish, Tor exits, DNS blocklists),
**identity** (GitLab, Hacker News, Docker Hub, PGP keyservers, disposable email, offline
phone analysis) and two non-intrusive **active checks** (CORS reflection, risky HTTP
methods / TRACE), and **second opinions** from independent keyless sources (mnemonic passive DNS,
Subdomain Center, ipwho.is and MaxMind location, three public resolvers over HTTPS, RPKI / RIPEstat,
PeeringDB, GLEIF, Wikidata, ORCID, CVE records, mempool.space and seven more developer and gaming
platforms). Writing a new one is a decorator and a function.

**Recon that chains itself.** One click runs every keyless transform on the seed, then on
the new entities that stay **in scope** (same registrable domain; identities never jump to
freemail domains), hop after hop, under a hard **budget** of transforms. Three profiles:
**passive** (default) only asks third-party sources — the target's servers never see
you; **light contact** (`--contact` / the "allow light contact" box) adds HTTP probe,
TLS, headers, screenshot and similar visits, which the target *can* log; **active**
(`--active` / untick "passive only") adds port scans, nuclei and sensitive paths — only
on targets you are authorized to test. Subdomains from CT logs and theHarvester are
resolved (`dns_resolve_sub`): names that no longer exist get `no-dns`, wildcard DNS gets
`wildcard`, so stale names don't pass as live attack surface.

**Import from Maltego and SpiderFoot.** Drop a `.mtgx` / GraphML (Maltego) or a CSV / JSON
scan export (SpiderFoot) and it becomes an OBSIDIAN case: typed entities, links,
`MALICIOUS_*` / `VULNERABILITY_*` verdicts as tags, false positives dropped.

**Interactive graph** (`/v2`). Right-click a node to run transforms on it. Edit it by hand like Maltego: **＋ link** two selected nodes (the search box text becomes the label), **✕ delete** nodes or links (button or Delete key). `Ctrl+Z` undoes edits, transforms, recon runs and imports, up to
50 steps while the server is running. Shift+drag selects a box of nodes to act on all of them, a sortable **table** shares the
selection with the graph, and there are four **layouts**: force, tree, radial and by type. Per-type
colors, filters, multi-entity pivoting, an evidence chain that shows how each datum
was reached, a timeline, and PNG export.

**Risk correlation — 18 built-in rules + 22 YAML rules.** The engine reads the whole graph and flags patterns
no single transform sees on its own: a sensitive port exposed to the internet, an
expired TLS certificate, a malicious IP, a leaked email next to an exposed login
panel, software past its end-of-life. Findings are scored and sorted. Write your own
rules in YAML (Playbooks → CORRELATION RULES, or `~/.obsidian/reglas.yaml`): tag and
property operators, regex, conditions on graph neighbours (`related:`) and aggregation
(`group_by` / `min_count`). The shipped pack in `reglas/default.yaml` documents the format. An optional
local AI acts as a second pass that explains *why* something is dangerous and catches
false positives.

**Attack paths with MITRE ATT&CK.** Every finding carries its ATT&CK technique, and the
findings of a case are chained into attack paths — *spoofable domain → leaked accounts →
exposed login*, *fingerprint → known-exploited CVE → foothold*, *dangling DNS → takeover*.
They show up above the findings, in `obsidian findings`, in the STIX export
(`attack-pattern` objects) and in the **pentest-ready report**: executive summary, attack
paths, evidence per finding (which transform found it), a fix for every issue and a
prioritized remediation plan.

**Identity resolution.** Insights → IDENTITIES groups the user / email / name that look
like one person (email local part = username, Keybase proofs, graph links), with the
evidence and a confidence; `▶ link` ties them with `same identity` edges — nothing is
merged behind your back.

**Several cases at once.** Each browser tab works on its own case, so a long recon in one never
blocks or mixes with another. Search looks through the values, notes and tags of all your saved cases.

**Exposure to phishing and weak passwords.** The *phishing* button reads the case and says how
exposed the organization is (spoofable domain, lookalikes, leaked accounts) and how to close it. The
password checker works locally; the optional breach check sends only the first 5 characters of a hash.

**Multi-engine search.** Shodan, Censys, ZoomEye, FOFA, Quake, Hunter, Netlas,
Criminal IP, and BinaryEdge behind one query that gets translated into each engine's
dialect. The Chinese engines see infrastructure Shodan doesn't.

**Extreme OPSEC.** A `🛡 OPSEC` shield panel with a **fail-closed kill-switch**
(transforms refuse to run unless traffic is provably anonymized — a dropped Tor/proxy
circuit doesn't fall back to your real IP), a one-toggle **paranoid mode** (Tor +
UA hygiene + jitter + kill-switch + hardened headers at once), live exit-IP / country /
leak readout, and one-click **Tor identity rotation**. On top of the base layer: proxy
rotation, per-case network identity, sock-puppet vault, and IP-leak checks. With Tor or
a proxy on, DNS is resolved on the far side (no local lookups), the headless browser
goes through the same proxy, and tools that can't be proxied (nmap, dig, raw TLS
sockets) are blocked instead of going out directly.
Limits: this is application-level OPSEC, not a sandbox — other programs on your
machine, and tools you run by hand in the web terminal, are not covered.

**The map** (`🌍 map`). The same graph by place, next to it: see
[The map of the case](#the-map-of-the-case--command-dashboard).

**Everything else.** One-click **recon playbooks** (curated transform chains that cascade
from a seed — external recon, attack surface, bug bounty, defense posture, IP recon, person,
developer, email — plus your own in `~/.obsidian/playbooks.yaml`) and **bulk target
import** (paste a list, types auto-detected), an **HTTP repeater** (craft & send custom
requests, see the raw response — anti-SSRF, honors OPSEC), **workspace diff** (compare two
cases: what's only in A, only in B, shared) and a **triage board** (move entities across
new / investigating / confirmed / dismissed), continuous asset monitoring
with ntfy push alerts, an optional
**loopback-gated web terminal** (a real shell in the UI — git clone, pip, anything —
disabled unless OBSIDIAN is bound to localhost), workspaces backed by SQLite with
snapshots, a self-contained HTML report (print it to PDF from the browser), exports to JSON / CSV, an **Obsidian
notes vault** (each entity a note, relations as `[[wikilinks]]` — open it in the Obsidian
app and the graph rebuilds the case), and **interop formats — Maltego .mtgx, STIX 2.1, MISP, and GraphML** (exporting and
re-importing .mtgx, GraphML or JSON in OBSIDIAN keeps entities, links, properties,
provenance and confidence; Maltego itself only reads the standard properties)
(for TIPs, Gephi/yEd/Cytoscape/Maltego). A **token-authed webhook** triggers playbooks over
HTTP for CI / SOAR automation, and a scriptable CLI covers transforms, recon (`--depth`, `--budget`, `--active`), import, insights, findings + attack paths, identities, rules, monitor, report and JSON/CSV/vault/Maltego/STIX/MISP/GraphML export.

![The same case in the tree layout](docs/img/arbol.jpg)

![Report](docs/img/reporte.jpg)

---

## Install

Needs Python 3.11 or newer (3.13 recommended) on Linux, macOS, or WSL — any
distribution. Nothing else is required to start; the pentest tools and the local
AI model are optional add-ons you can skip and add later.

Total footprint: ~30 MB for the engine alone, ~700 MB with all the OSINT and
pentest tools, and about 5 GB if you also pull the local AI model.

### Fastest path — the installer

```bash
git clone https://github.com/nadiee567-lgtm/obsidian.git
cd obsidian
bash obsidian_install.sh
```

The installer detects your package manager (`apt`, `dnf`, or `pacman`), installs the
Python dependencies and the OSINT command-line tools, then asks — one prompt each —
whether you want the pentest tools (~190 MB) and remote access via
[Tailscale](https://tailscale.com). Answer and you're done; jump to
[Running it](#running-it).

### Manual install

Prefer to do it by hand, or on a distro the installer doesn't cover:

**1. Clone and create the Python environment** (every distro):

```bash
git clone https://github.com/nadiee567-lgtm/obsidian.git
cd obsidian
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

**2. System tools** that back the DNS, port, and metadata transforms. Pick your
distro (all optional — a transform whose tool is missing fails with a visible
"not installed" error, never as "no results"; the headless-browser transforms
`screenshot` and `render_js` also need `pip install playwright && playwright install chromium`):

| Distro | Command |
|---|---|
| Debian / Ubuntu / Mint | `sudo apt install nmap whois dnsutils libimage-exiftool-perl tor` |
| Fedora / RHEL | `sudo dnf install nmap whois bind-utils perl-Image-ExifTool tor` |
| Arch / Manjaro | `sudo pacman -S nmap whois bind perl-image-exiftool tor` |
| openSUSE | `sudo zypper install nmap whois bind-utils exiftool tor` |

### Optional: OSINT command-line tools

`holehe` (which sites an email is registered on), `maigret` (a username across 500+
sites), and `theHarvester` (emails and subdomains for a domain) are installed with
[pipx](https://pipx.pypa.io) so each gets its own isolated environment:

```bash
python -m pip install --user pipx
pipx install holehe maigret theHarvester
```

### Optional: pentest tools

These fill the Kali, Parrot, REMnux, and BlackArch sections of the Tools view
(nmap, sqlmap, nikto, gobuster, masscan, ffuf, hydra, hashcat, john, binwalk,
exiftool, steghide, and more). About 190 MB. Anything you skip simply shows a
"not installed" note in the Tools view, so you can add tools one at a time.

The Tools view is a slide-over on the graph (drag left, or use the `TOOLS →`
handle on the right edge). Each tool runs standalone against a target you type;
nothing touches the case unless you send it to the graph.

![Tools view — Kali / Parrot / REMnux / BlackArch](docs/img/tools.jpg)

| Distro | Command |
|---|---|
| Debian / Ubuntu / Mint | `sudo apt install nmap nikto sqlmap gobuster dirb whatweb wfuzz hashid john binwalk steghide arp-scan netcat-traditional masscan wafw00f dnsrecon dnsenum sublist3r ffuf hydra medusa hashcat crunch cewl wifite` |
| Fedora / RHEL | `sudo dnf install nmap nikto sqlmap john binwalk steghide masscan hydra hashcat crunch` |
| Arch / Manjaro | `sudo pacman -S nmap nikto sqlmap john binwalk steghide masscan hydra hashcat crunch` — the rest live in the [AUR](https://aur.archlinux.org) or the [BlackArch repo](https://blackarch.org/blackarch-installer.html) |

Document- and malware-analysis helpers (`olevba`, `mraptor`, `xortool`) install the
same way on every distro, through pipx:

```bash
pipx install oletools xortool
```

### Optional: local AI analysis

The AI second-pass (the "AI" panel and the scenario/surface/analyze buttons) runs a
model locally through [Ollama](https://ollama.com) — no cloud, no per-token cost.
Without it the engine works exactly the same; the AI panel just stays quiet.

```bash
# install Ollama (Linux / WSL)
curl -fsSL https://ollama.com/install.sh | sh
# pull the analysis model (~4.7 GB; a 6-8 GB GPU runs it comfortably, CPU also works)
ollama pull qwen2.5:7b
```

Short on RAM? `ollama pull qwen2.5:3b` also works: OBSIDIAN uses a model you have installed.
Set `OBSIDIAN_MODELO_IA` to choose it yourself.

On macOS, download Ollama from [ollama.com/download](https://ollama.com/download),
then run the `ollama pull` line.

### Running it

If you used the installer, just run `obsidian-web`. Otherwise the simplest way is
`run.sh` — it creates the venv, installs dependencies, and starts the server:

```bash
OBSIDIAN_PASSWORD=your_password ./run.sh
# then open http://localhost:8767/v2
```

Or, with the venv from the manual install already activated:

```bash
OBSIDIAN_PASSWORD=your_password python obsidian_web.py
```

The server binds to localhost only. If you don't set `OBSIDIAN_PASSWORD`, it prints a
generated one on first run. Slide the graph left (or use the handle on the right edge)
to reach the Tools view.

File-analysis tools (strings, exiftool, peframe, pdfid…) only read files inside
`~/obsidian-samples/` (override with `OBSIDIAN_SAMPLES_DIR`). Copy a sample there and
type just its name, e.g. `mal.exe`. Paths outside that folder are rejected.

### Docker

If you'd rather not install anything system-wide:

```bash
OBSIDIAN_PASSWORD=your_password docker compose up
# open http://localhost:8767/v2
```

### Command line

The whole engine also runs from the terminal, no browser needed:

```bash
python obsidian_cli.py transforms domain            # transforms for a type
python obsidian_cli.py run domain github.com dns_a  # a single transform
python obsidian_cli.py recon domain github.com -w case1   # all applicable, in parallel (passive)
python obsidian_cli.py recon domain github.com -w case1 --depth 2 --budget 60   # chain onto in-scope finds
python obsidian_cli.py import spiderfoot.csv -w case1   # or a Maltego .mtgx
python obsidian_cli.py report -w case1 -o report.html
python obsidian_cli.py export json -w case1 -o case.json
python obsidian_cli.py export obsidian -w case1 -o vault/case1  # a notes vault: open in the Obsidian app and the graph rebuilds the case
python obsidian_cli.py export mtgx -w case1          # also stix / misp / graphml
python obsidian_cli.py playbook defense_posture example.com -w case1   # or your own from ~/.obsidian/playbooks.yaml
python obsidian_cli.py findings -w case1             # findings with MITRE ATT&CK + attack paths (--json)
python obsidian_cli.py phishing -w case1             # phishing exposure and how to close it
python obsidian_cli.py search acme                    # text in every saved case
python obsidian_cli.py query shodan 'org:"Acme" port:22' -w case1   # free query, with your key
python obsidian_cli.py password                      # check a password (prompted, never in argv)
python obsidian_cli.py identities -w case1 --link 1  # tie identity group 1 under one person
python obsidian_cli.py rules check my-rules.yaml     # validate; `rules install` backs up the old file
python obsidian_cli.py monitor -w case1 --interval 900   # foreground watch (--once for cron)
```

---

## API keys (optional) and free alternatives

OBSIDIAN is **keyless-first**. With no API key at all you already get most of the
value — DNS, RDAP, Certificate Transparency, subdomains, HTTP probing, nuclei,
breach checks, IP reputation, Wayback, Gravatar and more need nothing. 27 of the 170
transforms ask for a key (including the favicon and cert pivots, which search
Shodan/FOFA), and those are marked with a key symbol in the interface.

Keys are **bring-your-own** and free to obtain. You paste your own key into the
encrypted vault (Fernet, `0600` file) from the API keys panel, and it never leaves
your machine. There is no OBSIDIAN account and no shared key.

| Needs a key | What it does | Free keyless alternative already included |
|---|---|---|
| Shodan / Censys / ZoomEye / FOFA / Quake / Hunter / Netlas / Criminal IP / BinaryEdge | Internet search engines (ports, services, infra) | `internetdb` (Shodan's own dataset, keyless), `ports` (nmap), `geo_ip`, `ip_reputation`, `ip_blocklist`, `greynoise`, `ripe_netinfo`, `ip_rdap` |
| HIBP | Email in data breaches | `breaches_xon` (XposedOrNot), `comb` (ProxyNova), `stealer_hudsonrock` |
| VirusTotal | Passive DNS history of a domain | `crtsh`, `subdomains_ht`, `rdap` |
| ViewDNS | Other domains of the same registrant | — |

Most of the paid engines have a **free tier** (Censys, FOFA, Netlas). Shodan's paid
membership is a one-time payment, not a subscription, and it's included free with the
[GitHub Student Pack](https://education.github.com/pack) if you're a student. You do
not need to buy anything to use OBSIDIAN to the fullest.

---

## Writing a transform

A transform takes one input entity and emits zero or more outputs. The decorator
registers it; `ctx.emit` creates the entity, deduplicates it, links it to the input,
and records where it came from.

```python
from core.transforms import transform

@transform(input='domain', outputs=('ip',), description='A records (dig)')
def dns_a(entity, ctx):
    for ip in resolve_A(entity.value):
        ctx.emit('ip', ip, label='resolves')
```

If a transform crashes mid-run, the engine isolates the failure and returns whatever
it managed to emit — one broken source never takes down a case.

**Your own transforms, no fork needed:** `python obsidian_cli.py plugin new my_source`
writes a ready-to-edit plugin to `~/.obsidian/plugins/`; `python obsidian_cli.py plugins`
shows what loaded and why anything failed. Contract, flags and safety rules:
[docs/PLUGINS.md](docs/PLUGINS.md).

---

## Architecture

```
obsidian_web.py     Flask server + the transforms (endpoints under /api/v2/*)
obsidian_cli.py     the same engine from the terminal
blueprints/         export and search endpoints
web/                v2.html (graph UI), es.js (Spanish), login.html
core/
  modelo.py         Entity, Relation, Store (dedup, events)
  transforms.py     @transform, Context.emit, the runner, machines, cache
  correlacion.py    @rule, correlate, risk_score
  reporte.py        self-contained HTML report
  persistencia.py   SQLite persistence with automatic schema migration
  deshacer.py       undo / redo steps
  dns_lote.py       batch DNS over one UDP socket
  monitor.py        snapshot + diff + background Monitor
  workspaces.py     case manager (SQLite, snapshots, history)
  boveda.py         encrypted API-key vault (Fernet)
  motores.py        multi-engine query translator
  ia.py             single door to the local AI (Ollama)
  validacion.py     per-type allowlist, anti-SSRF, anti-path-traversal
```

The `core/` package knows nothing about Flask. It's pure, testable logic; the web UI
and the CLI are two fronts over the same engine.

---

## Security

The design assumes the target's data is hostile.

- Per-type **allowlist** validation, and every external command runs through a
  single `run_tool()` helper that uses `argv` lists — **no `shell=True` in the
  transform/recon path** — so command and argument injection are both closed. The
  only shells are an explicit, localized `bash -c` for the handful of pentest tools
  that are pipelines by design (`echo | tool`, `tool | head`, argument
  metacharacter-filtered first), and the **opt-in web terminal**, which is by design
  a real shell and is therefore **gated to a loopback bind** so a network-exposed
  instance never becomes remote command execution.
- **Anti-SSRF:** private, loopback, and link-local addresses are rejected, and every
  redirect is revalidated (including cloud-metadata IPs).
- **Fail-closed OPSEC kill-switch:** with the kill-switch (or paranoid mode) on, a
  transform refuses to run unless traffic is provably anonymized (Tor/proxy up and the
  exit IP differs from the real IP) — so a silently dropped circuit never exposes your
  real IP to the target.
- Case names are checked against **path traversal**.
- The graph and the report **escape** all target data (stored-XSS protection).
- The CSV export **neutralizes formula injection** (`= + - @`).
- API keys live in an **encrypted vault**, never in plaintext and never in the repo.

---

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q       # 1129 tests
```

They cover the data model, the transforms (with real breach and scanner payloads
mocked), the security validators, correlation, workspaces, the vault, the report,
export, the monitor, notifications, OPSEC, the AI layer, the multilingual sources,
and the CLI.

---

## ⚠️ Disclaimer & authorized use

OBSIDIAN is for **authorized security testing, research, and education only.**

- Use it **only** against systems, domains, accounts, or people you **own** or have
  **explicit written permission** to test. Unauthorized use is illegal in most places.
- **You are solely responsible** for your use and for complying with all applicable
  laws (computer-misuse and privacy laws such as the CFAA, UK CMA, GDPR, CCPA, LFPDPPP).
- Provided **"as is", without warranty.** The author is **not liable** for any damage,
  data loss, legal consequence, or misuse.
- Using OBSIDIAN to **harass, stalk, dox, or harm anyone is strictly prohibited.**

Full terms: **[DISCLAIMER.md](DISCLAIMER.md)**. Using OBSIDIAN means you accept them.

---

## License

OBSIDIAN is released under the **PolyForm Internal Use License 1.0.0** (see
[`LICENSE`](LICENSE)). You may use it for any purpose, **commercial included** — paid
pentests, red-team work, bug bounty, consulting, research, personal use — and modify it
for your own or your company's internal use. **You may not distribute it, or any fork or
modified version of it, or offer it as a hosted service, without written permission
from the author.** Forking on GitHub only to send a pull request is fine. To ask for
permission, open an issue.

---

This is a personal project, built to learn and to show what one person can put together
in the open. Issues and questions are welcome.
