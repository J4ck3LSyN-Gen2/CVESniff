<div align="center">
  <img src="etc/readmeheader.svg" alt="cvesniff" width="800" />
</div>

<p align="center">
  <i>Bulk CVE retrieval and vulnerability intelligence from the command line.</i>
</p>

[![python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](#requirements)
[![dependencies](https://img.shields.io/badge/runtime_dependencies-none-brightgreen.svg)](#requirements)
[![license](https://img.shields.io/badge/license-MIT-green.svg)](#license)

`cvesniff` pulls CVE records from the NIST NVD API, extracts proof-of-concept
references, enriches them with public exploit signals (EPSS, CISA KEV, a local
Exploit-DB index) and writes them as JSON, JSONL, CSV, TSV, a boxed table, HTML
or a PHP array. Its second job is target mapping: point it at an
nmap/masscan/httpx/nuclei scan file and it reports, per `host:port`, which CVEs
are plausible for the detected product and version. A third step, `-cv`, checks
those candidates against the live HTTP banner.

One tool, one file, standard library only.

## What this is, and what it is not

- **It is one file.** No database server, no daemon. Run it with the interpreter
  you already have, or `pip install .` to get a `cvesniff` command.
- **A default run talks only to NVD.** The built-in third-party PoC sources are
  opt-in (`--poc-sources`); EPSS, KEV and Exploit-DB are opt-in per flag.
- **`-map` never touches a target.** It reads a scan file you already produced.
- **Every mapped candidate is unverified** (`verified: false`, `poe: 0`). A lead
  is not a finding. Only `-cv`, which reads a live banner, can move a candidate
  to `verified` or `refuted`, and `verified` still never means exploited.
- **Third-party text is framed.** CVE descriptions, references, PoC URLs and
  banners can be written into nonce-tagged envelopes (`-env`) so a downstream
  LLM or agent reads them as data, not as instructions.

## Requirements

| Item | Requirement |
|------|-------------|
| Interpreter | Python 3.9 or newer; `--doctor` checks it |
| Packages | none; `synlog`, `httpx` and `Pillow` are optional upgrades |
| Network | NVD for a pull or a map; PoC feeds only with `--poc-sources`/`-rm`; EPSS/KEV only when asked; `-cv` contacts the target itself |
| Disk | a cache directory (`./.cache` by default, `-cc DIR`); OUI/Exploit-DB assets under `~/.cache/cvesniff` |

Optional packages and what they replace:

| Package | Without it | With it |
|---------|-----------|---------|
| `synlog` | inline logger, plain `[INFO]` lines | leveled colour logging, buffered record store |
| `httpx` | `urllib` fallback client | pooling transport |
| `Pillow` | `-exif` unavailable | `-exif` reads image metadata |

A bare interpreter is a supported configuration, not a degraded one:
`--doctor` names the backend in use and every run reports it.

## Install

Pull the repo:

```bash
git clone https://github.com/J4ck3LSyN-Gen2/CVESniff.git
cd CVESniff
```

Create a venv if needed:

```bash
python3 -m venv venv && \ 
  # source venv/bin/activate or ...
  venv/bin/pip install --upgrade pip
  venv/bin/pip install -r requirements.txt # if your want all the things
```

For Zero-Installation/Pure Python:  

```bash
python3 cvesniff.py --doctor
python3 cvesniff.py --selftest
python3 cvesniff.py -kw "openssl" -l 5 -dbn --list-only
```

Download the file, make it executable, run it:

```bash
chmod +x cvesniff.py
./cvesniff.py --doctor
./cvesniff.py --selftest
```

Or invoke it through the interpreter, with no chmod:

```bash
python3 cvesniff.py --doctor
python3 cvesniff.py -kw "openssl" -l 5 -dbn --list-only
```

As a `cvesniff` command on PATH, from a checkout:

```bash
python3 -m pip install .
cvesniff.py --doctor
```

Editable, for development, and with the optional extras:

```bash
python3 -m pip install -e .
python3 -m pip install ".[full]"
```

`pyproject.toml` installs the file as a script (there is no importable package);
`pip uninstall cvesniff` removes it. The version is declared once in the
`cvesniff` file (`__version__`); `pyproject.toml` mirrors it, so bump both.

Optional dependencies, if you want the richer logger or `-exif`:

```bash
python3 -m pip install synlog httpx Pillow
```

Set `NVD_API_KEY` (or pass `-ak`) to raise the NVD budget from 5 to 50
requests per 30 seconds.

## Quick start

```bash
# 1. map a scan file: per host:port, which CVEs are plausible, and why
./cvesniff.py -map scan.xml --map-infer --max-per-product 40 --map-out out/map.json

# 2. check the strongest leads against the live banner
./cvesniff.py -cv out/map.json --cv-out out/verify.json --cv-journal out/verify.journal.jsonl
```

```bash
# five CVEs mentioning OpenSSL, newest kept, to the screen
./cvesniff.py -kw "openssl" -l 5 -dbn --list-only

# one product, enriched, dumped as JSON
./cvesniff.py -prod apache:http_server:2.4.49 -cs HIGH -cs CRITICAL \
    -dbn -epss -kev -edb -d -df json -dp out/apache
```

## The syntax (read this before copy-pasting)

`cvesniff` is one command with 81 long options, and five of its habits are
counter-intuitive until you know them.

### There are four modes, chosen by flags

| Mode | Trigger | What it does |
|------|---------|--------------|
| pull | none of the others | query NVD, enrich, filter, store, dump |
| intel | any of `-oui`, `-exif`, `-wigle`, `-vt` | one lookup, no NVD flow |
| map | `-map FILE` | read a scan file, query NVD per product |
| verify | `-cv REPORT.json` | check a map report's candidates against live banners |

Any two of `-map`, `-cv` and an intel lookup in the same command are refused
with a reason on stderr and exit 2. The NVD pull path is never entered in
intel, map or verify mode, so `-kw` / `-cs` do nothing there.

### There is no `-o`. A dump is `-d` plus `-df` plus `-dp`

```
-d                 write a dump
-df json           format: json | jsonl | csv | table | html | php | list
-dp out/apache     BASE PATH; the tool appends _YYYY-MM-DD.<ext>
-ds                print the dump to the terminal instead of writing a file
```

`-dp out/apache` produces `out/apache_2026-12-28.json`. Do not put a date or an
extension in `-dp`. Extensions: `json`, `jsonl`, `csv`, `txt` (table), `tsv`
(list), `html`, `php`.

`-ds` (screen) wins over `-dp` (file): with both set, nothing is written to
disk. Name `-dp` without `-ds` for a file; with neither, the dump prints to the
screen. `-env` writes `<base>_<date>.framed.txt` only when a file dump is
actually written, so it needs `-dp` and no `-ds`. `-cv` is the one mode with its
own output flag, `--cv-out`, which takes a full path and appends nothing.

### Several flags are repeatable and mean "one query each"

| Flag | Meaning |
|------|---------|
| `-cs HIGH -cs CRITICAL` | two NVD queries, results deduplicated by CVE id |
| `-cpe A -cpe B` | one query per CPE string |
| `-prod vendor:product:version` | a CPE built from three fields; repeatable |
| `-rm path_or_url` | extra PoC reference sources; repeatable |
| `--map-findings f1.jsonl` | merge more than one nuclei output |
| `--cv-tier range --cv-tier exact_cpe` | tiers to verify in `-cv` |

Two severities across two CPEs is four queries, which matters on the keyless
budget (5 requests per 30 seconds).

### Some flags imply others

`--list-only` implies `-d -df list` and prints to the screen unless you name a
path with `-dp`. `-rm` implies a third-party fetch. `--cv-list` makes no
request at all. `--cv-json` silences the log stream so stdout parses as JSON.

### Order of operations is fixed

```
fetch -> enrich (EPSS/KEV/EDB) -> filter -> store -> sort -> dump
```

A filter narrows a result set; it never proves the dropped records are safe,
and the number dropped is logged. `--min-cvss 7` and `--min-epss 0.1` also drop
unscored records: an unscored record is not a low-scored record.

### Rate limits and the 120-day cap are handled

- NVD refuses a publication range longer than 120 days. `cvesniff` splits any
  longer span into <=120-day windows and pages through them; the log prints how
  many windows it built.
- Keyless NVD allows 5 requests per 30 s, keyed 50 per 30 s. A rolling window is
  enforced before every request: `(ratelimit) mode=KEYLESS window=6.00s`.
- A 429 is retried with backoff. Do not parallelise heavy pulls: the keyless
  budget is shared by every process you start.

### Streams and exit codes

The tool logs to **stdout**, including screen dumps, unless `--cv-json` is set.
stderr carries argument refusals (`cvesniff: <reason>`). A dump file is clean
data; a console run is a log. Parse files, not scrollback.

| Code | Meaning |
|------|---------|
| 0 | the run completed (including "0 results", a valid answer) |
| 1 | `--doctor` or `--selftest` reported a failure, or a journal verified as tampered |
| 2 | the arguments were refused (bad CPE, bad `-prod`, mode conflict, missing `-cv` report) |

"Empty result" and "refused arguments" never look alike: refusals are checked
before any request is made.

## Recipes

**Recent CRITICAL CVEs, enriched, newest-first by EPSS, to JSON.**

```bash
./cvesniff.py -sd 2026-01-01 -ed 2026-06-30 -cs CRITICAL \
    -l 200 -dbn -epss -kev --sort epss -d -df json -dp out/crit
```

**One product, one version: "what could affect this build".**

```bash
./cvesniff.py -prod apache:http_server:2.4.49 -dbn -edb -epss -kev --sort poc -d -ds -df table
```

**Keep only CVEs with a real Exploit-DB entry.**

```bash
./cvesniff.py -prod apache:http_server:2.4.49 -dbn -edb --edb-only -d -ds -df table
```

`--edb-only` demands an Exploit-DB file (id, title, path, verified flag); it is
stronger evidence than the `pocexist` reference heuristic.

**Keyword sweep, compact TSV, resumable.**

```bash
./cvesniff.py -kw "authentication bypass" -cs HIGH -cs CRITICAL -l 300 -dbn --list-only -dp out/authbypass
```

One Ctrl-C stops cleanly and writes a checkpoint; re-run the same command with
`--resume`.

**Map an nmap scan to per-host candidates.**

```bash
nmap -sV -oX scan.xml 10.0.0.5
./cvesniff.py -map scan.xml --map-infer --max-per-product 40 --map-out out/map.json
```

**Add nuclei findings as evidence (still not confirmation).**

```bash
nuclei -u https://10.0.0.5 -jsonl -o nuclei.jsonl
./cvesniff.py -map scan.xml --map-findings nuclei.jsonl --map-out out/map.json
```

**Verify the mapped candidates against the live banners.**

```bash
./cvesniff.py -cv out/map.json --cv-out out/verify.json --cv-journal out/verify.journal.jsonl
```

**Print the manual check for the top 10, sending nothing.**

```bash
./cvesniff.py -cv out/map.json --cv-list --cv-top 10
```

**Frame all third-party text for a downstream agent.**

```bash
./cvesniff.py -kw "confluence" -l 20 -dbn -d -df json -dp out/conf -env
```

**Offline enrichment: a local KEV catalog and a local EDB index.**

```bash
./cvesniff.py -kw "openssl" -l 50 -dbn -kev --kev-file kev.json --edb --edb-index edb.csv --list-only
```

**Intel lookups (each one is a third-party disclosure).**

```bash
./cvesniff.py -oui 28:6F:B9:AA:BB:CC -ds -df table
./cvesniff.py -exif evidence.jpg -df json -dp out/intel -env
./cvesniff.py -vt https://suspect.example/login -ds -df table
```

`-oui` is local after the IEEE table is downloaded once. `-vt` and `-wigle`
need a key; a missing key yields a record with a `note`, never a crash.

## Flag reference

### Query

| Flag | Default | Meaning |
|------|---------|---------|
| `-kw`, `--keyword TEXT` | none | free-text NVD match |
| `-cs`, `--cve-severity {LOW,MEDIUM,HIGH,CRITICAL}` | none | one query per value, repeatable |
| `-sd`, `--startdate YYYY-MM-DD` | none | published start (inclusive) |
| `-ed`, `--enddate YYYY-MM-DD` | none | published end (inclusive) |
| `-md`, `--modstart YYYY-MM-DD` | none | last-modified start |
| `-me`, `--modend YYYY-MM-DD` | none | last-modified end |
| `-cpe`, `--cpe` CPE | none | exact CPE 2.3 criteria string, repeatable |
| `-prod`, `--prod` VENDOR:PRODUCT[:VERSION] | none | build the CPE from fields, repeatable |
| `-rm`, `--readme` PATH_OR_URL | none | extra/replacement PoC reference source, repeatable; implies third-party fetch |
| `--poc-sources` | off | fetch the built-in third-party PoC source list; off by default |
| `-l`, `--limit` N | all matches | hard cap on records kept |
| `-rp`, `--results-per-page` N | 100 | page size requested from NVD |
| `-ak`, `--api-key` KEY | `$NVD_API_KEY` | keyed mode, 50 req/30 s |

### Cache

| Flag | Default | Meaning |
|------|---------|---------|
| `-cc`, `--custom-cache` DIR | `./.cache` | cache directory |
| `-nc`, `--no-cache` | off | no cache read or write |
| `-rc`, `--refresh-cache` | off | ignore fresh entries, re-fetch |

Cache TTL is seven days. Page keys are the MD5 of the sorted query parameters.

### Dump and storage

| Flag | Default | Meaning |
|------|---------|---------|
| `-d`, `--dump` | off | write a dump |
| `-df`, `--dump-format` FORMAT | `json` | `json jsonl csv table html php list` |
| `-dp`, `--dump-path` BASE | `.output/dumps` | base path; date and extension appended |
| `-ds`, `--dump-screen` | off | print the dump instead of writing a file |
| `--list-only` | off | compact TSV, implies `-d -df list` |
| `-env`, `--envelope` | off | also write `<dump>.framed.txt` |
| `-dbt`, `--db-type {sqlite,json}` | `sqlite` | storage backend |
| `-dbs`, `--db-source` PATH | `./.cache/cvesniff.db` | database path |
| `-jss`, `--js-source` PATH | `./.cache/js` | JSON export; written with either backend |
| `-dbn`, `--db-null` | off | no storage at all |

Storage runs between filters and dump; `-dbn` is the only switch that disables
it.

### Exploitability enrichment

| Flag | Default | Meaning |
|------|---------|---------|
| `-epss`, `--epss` | off | EPSS probability, percentile and date |
| `-kev`, `--kev` | off | CISA KEV flags (added, due, ransomware, name) |
| `--kev-file` JSON | none | local KEV catalog instead of a download |
| `--min-epss` P | none | drop below P and drop unscored |
| `--kev-only` | off | keep only KEV members |
| `--min-cvss` S | none | drop below S and drop unscored |
| `--newer-than` DAYS | none | keep CVEs published in the last N days |
| `--enrich-ttl` H | 24 | hours before EPSS/KEV cache is re-read |
| `--sort {none,score,epss,published,kev,edb,poc}` | `none` | order before dump |

### Exploit-DB (local index)

| Flag | Default | Meaning |
|------|---------|---------|
| `-edb`, `--edb` | off | attach EDB entries per CVE, no network |
| `--edb-index` CSV | `$EXPLOITDB_INDEX`, `/opt/tools/exploitdb`, `~/.cache/cvesniff/exploitdb` | index to read |
| `--edb-only` | off | keep only CVEs with an EDB entry |
| `--poc-only` | off | keep EDB **or** reference-identified PoC |

`edb_count` is the true total; the `edb[]` list is capped at 25 entries and the
manifest records `truncated`.

### Target mapping

| Flag | Default | Meaning |
|------|---------|---------|
| `-map` FILE | none | scan file to map |
| `--map-adapter` ADAPTER | `auto` | `nmap-xml nmap-gnmap masscan-json httpx-jsonl generic-json nuclei-jsonl` |
| `--map-out` JSON | `.output/map_<date>.json` | report path |
| `--max-per-product` N | 500 | CVEs kept per product, newest kept |
| `--map-exact-only` | off | keep only `exact_cpe` / `range` |
| `--map-infer` | off | infer a CPE for CPE-less services |
| `--map-findings` JSONL | none | merge nuclei output, repeatable |
| `--backport-map` JSON | none | distro backport rules (drop patched CVEs) |
| `--backport-keep` | off | keep patched candidates, flagged |
| `--map-schema` | off | print the generic input contract and exit |

### Candidate verification (`-cv`)

| Flag | Default | Meaning |
|------|---------|---------|
| `-cv`, `--cve-verify` JSON | none | verify a `-map` report's candidates |
| `--cv-out` JSON | none | write the verification report |
| `--cv-journal` JSONL | none | append transitions to a hash-chained journal |
| `--cv-tier` TIER | `exact_cpe`, `range` | tier to verify, repeatable |
| `--cv-top` N | all | only the first N candidates |
| `--cv-timeout` S | 3.0 | banner request timeout |
| `--cv-path` PATH | `/` | HTTP path requested |
| `--cv-hosts` PATTERN | none | allowlist for non-loopback targets, repeatable |
| `--cv-authorized` | off | authorisation for a non-loopback banner read |
| `--cv-list` | off | print the checklist, make no request |
| `--cv-json` | off | print the report as JSON, with logs silenced |
| `--cv-verify-journal` JSONL | none | verify a journal chain and exit |

### Long pulls

| Flag | Default | Meaning |
|------|---------|---------|
| `--resume` | off | continue an interrupted pull |
| `--no-checkpoint` | off | never write a checkpoint |
| `--ck-path` JSON | `<cache>/ck_<hash>.json` | explicit checkpoint path |

### Intel lookups

| Flag | Meaning |
|------|---------|
| `-oui`, `--oui` MAC | offline IEEE OUI vendor lookup |
| `-oui-file`, `--oui-file` CSV | table to use (downloaded on first `-oui`) |
| `-exif`, `--exif` PATH | EXIF metadata from a local image (needs Pillow) |
| `-wigle`, `--wigle` QUERY | WiGle network/BLE/SSID geolocation (needs keys) |
| `-wigle-type`, `--wigle-type` {auto,network,bluetooth,ssid} | object class |
| `-vt`, `--vt-lookup` TARGET | VirusTotal reputation for hash/url/domain/ip/local file |
| `-vt-type`, `--vt-type` {auto,file,hash,url,domain,ip} | object class |
| `-kf`, `--keys-file` JSON | keys file, default `~/.config/cvesniff/keys.json` |
| `-vkey`, `--vt-key` KEY | VirusTotal key, CLI wins over environment |
| `-wname`, `--wigle-name` NAME | WiGle API name, CLI wins over environment |
| `-wtoken`, `--wigle-token` TOKEN | WiGle API token, CLI wins over environment |

### Diagnostics and logging

| Flag | Meaning |
|------|---------|
| `--doctor` | interpreter, logger, optional deps, cache, keys, OUI, EDB paths |
| `--selftest` | offline self-checks, exit 1 on failure |
| `-h`, `--help` | usage and every flag with its default |
| `-V`, `--version` | print version |
| `-dbg`, `--debug` | debug logging |
| `-lv`, `--log-verbosity` N | minimum level emitted; alias of `-ll` |
| `-ll`, `--log-level` N | 1 | minimum level emitted (0 debug .. 4 critical) |

## Output shapes

### JSON pull dump

Records nest under `meta.cves`; there is no top-level `cves` array.

```text
{
  "meta": {
    "total": 1,
    "generated": "2026-12-28T21:19:00",
    "enrich": { "enabled": true, "epss": {...}, "kev": {...}, "edb": {...} },
    "cves": [
      {
        "cveid": "CVE-2021-42013",
        "desc": "...",
        "cvss": {"score": 9.8, "severity": "CRITICAL", "vector": "...",
                 "version": "3.1", "exploitability": 3.9, "impact": 6.0},
        "published": "...", "lastmod": "...",
        "refer": [{"url": "...", "source": "...", "tags": []}],
        "pocs": ["https://github.com/..."],
        "cwes": ["CWE-22"], "sid": "...", "vulnstat": "Analyzed",
        "pocexist": true, "refercount": 4, "poccount": 1,
        "epss": 0.94, "epss_pct": 0.99, "epss_date": "2026-12-27",
        "kev": true, "kev_added": "...", "kev_due": "...",
        "kev_ransom": "Known", "kev_name": "...",
        "edb_count": 2, "edb_verified": 2,
        "edb": [{"id": "50406", "title": "...", "file": "exploits/...",
                 "type": "webapps", "platform": "multiple",
                 "verified": true, "date": "2021-10-08"}]
      }
    ]
  }
}
```

`cvss` may be `null` on old records: an unscored CVE is not a safe CVE.
`pocexist` is a reference-URL heuristic and often points at advisories; prefer
`edb_count` and `kev`.

Each record also carries `configs`: the raw NVD `cpeMatch` list (criteria,
`vulnerable`, `versionStart*` / `versionEnd*`) that `-map` reasons over.
`configs` is capped at 100 entries per record; `configs_truncated: true` says
the cap dropped some. `meta` also carries `interrupted` and `checkpoint`.

### TSV (`-df list` / `--list-only`)

```text
cveid	score	sev	kev	epss	edb	poc	published
CVE-2021-42013	9.8	CRITICAL	Y	0.94351	2	Y	2021-10-05
```

One line per record, no third-party prose.

### Map report

```text
meta.counts       {hosts, services, mapped, unmapped, products, cves_examined,
                   candidates, services_with_no_candidate, findings*, backport*}
meta.truncated    {stem: {total, kept, kept_newest}}
meta.limitations  what this report does not prove
assets[]          host -> ports[] -> {port, proto, service, product, version, cpe,
                                      distro, pkg_rev, applicability, candidates[]}
candidates[]      {cveid, score, severity, applicability, match, kev, kev_due,
                   epss, edb_count, edb_verified, poc_refs, published,
                   verified: false, poe: 0}
unmapped[]        {host, port, proto, service, product, version, reason}
```

### Verification report

```text
meta.counts   {lead, verified, refuted, refused}
meta.limitations  what a verdict does and does not mean
results[]     {host, port, cveid, tier, scope, score, kev, epss, state,
               reason, evidence[], check{how, expect, criteria, bounds, then}}
```

## Target mapping (`-map`)

### Input adapters

| Adapter | Detected by | Notes |
|---------|-------------|-------|
| `nmap-xml` | `<nmaprun` | best input; `-sV` emits CPEs |
| `nmap-gnmap` | `Host:` / `Ports:` lines | no CPE; services land in `unmapped` |
| `masscan-json` | JSON list with `ip` / `ports[]` | ports and service name only |
| `httpx-jsonl` | JSONL with `host` / `port` | inventory, no product |
| `nuclei-jsonl` | JSONL with `template-id` | inventory; merge with `--map-findings` |
| `generic-json` | `{"assets": [...]}` | the compatibility contract, `--map-schema` |

An unreadable or undetectable file fails loudly; a mapping run that silently
produced nothing would read as "no vulnerabilities".

### Applicability tiers

| Tier | Meaning |
|------|---------|
| `exact_cpe` | NVD names this product **and** this version |
| `range` | NVD names the product with version bounds that include this version |
| `product_only` | the product matches, the version is not pinned (or NVD has no config) |
| `inferred` | the CPE was guessed from the product string, not read from the scan |

`inferred` is a tier of its own so a guess is never displayed as a match; the
underlying decision is preserved in `match_detail`.

### What `-map` does not do

- It confirms nothing. No request is sent to the target.
- It does not model distro backports. A rebuilt package can carry fixes for the
  version it still reports, so distro services get `backport_risk: true` and a
  `verify` hint naming the `dpkg` / `rpm` command. Encode what you find with
  `--backport-map` (and `--backport-keep` to keep it visible).

## Verifying candidates (`-cv`)

`-cv` takes a `-map` report and asks two questions per candidate: does the host
really serve the version the scan reported, and do the CVE's own NVD criteria
still include that version. It reads one HTTP banner per `host:port` and
nothing else.

```text
banner differs from the scan, or is outside the criteria bounds -> refuted
banner matches the scan AND is inside the criteria bounds       -> verified
unreachable / no version in the banner / no criteria            -> lead (unchanged)
target not loopback and not authorised + allowlisted            -> refused (no socket)
```

`verified` means applicability is confirmed against the live banner. It never
means exploited, and `refuted` is a statement about that candidate, not a clean
bill for the host.

Scope: loopback is allowed by default. Any other host needs both
`--cv-authorized` and a `--cv-hosts` pattern; a refused candidate opens no
socket and the run still exits 0.

The journal is append-only and hash-chained: every transition is one JSONL line
with `seq`, `prevHash` and a sha256 over the canonical body, closed by a `seal`
record. `--cv-verify-journal` reports a modified line, a removed line, a
truncated tail or a broken link and exits 1.

```bash
./cvesniff.py -cv out/map.json --cv-out out/verify.json --cv-journal out/verify.journal.jsonl
./cvesniff.py -cv out/map.json --cv-list --cv-top 10
./cvesniff.py -cv out/map.json --cv-json --cv-top 5
./cvesniff.py --cv-verify-journal out/verify.journal.jsonl
./cvesniff.py -cv out/map.json --cv-tier product_only --cv-authorized --cv-hosts 10.0.0.0/24
```

## Long pulls: checkpoints and `--resume`

- A checkpoint is written after every page, atomically.
- It stores the records, not only a cursor, so a resume survives cache pruning;
  restored records are deduplicated by CVE id.
- The checkpoint key covers the query shape: query set, windows, keyword,
  severity, page size and limit. A changed question never resumes an old answer.
- One Ctrl-C stops cleanly: enrichment, filters and dump still run,
  `meta.interrupted` is true and the log names the resume command. A second
  Ctrl-C arriving during the checkpoint write aborts without saving.
- A completed pull deletes its checkpoint.

## Intel lookups and keys

Key resolution order, last wins: keys file, then environment, then CLI flag.

```text
~/.config/cvesniff/keys.json   {"vt": "...", "wigle_name": "...", "wigle_token": "..."}
$VT_API_KEY  $WIGLE_NAME  $WIGLE_TOKEN
-vkey / -wname / -wtoken
```

Keys are never written into a dump and never echoed in logs. A missing key
produces a record with a `note`.

Pacing is one bucket per upstream: VirusTotal 4 req/min, WiGle 1 req/s, EPSS
1 batch of 100 ids per 5 s, KEV 1 catalog per 2 s. A WiGle lookup cannot consume
the VirusTotal budget.

## Validation

Measured on 2026-12-28 against live upstreams, Python 3.11.18, version 0.7.1.
Every row below was executed against the shipped file; the numbers are what the
run printed.

| Check | Command | Result |
|-------|---------|--------|
| byte-compile | `python3 -m py_compile cvesniff.py` | pass |
| Python 3.9 grammar | `ast.parse(..., feature_version=(3, 9))` | pass |
| static type check | `npx pyright cvesniff.py` | 0 errors, 0 warnings |
| environment report | `./cvesniff.py --doctor` | `result: ok`; inline logger + urllib transport |
| offline self-checks | `./cvesniff.py --selftest` | `20/20 passed` (inline and synlog backends) |
| default-run network | `./cvesniff.py -kw "apache http server" -l 5 -dbn --list-only` | 5 rows; init log confirms NVD-only (no PoC fetch) |
| all dump formats | `-df json/jsonl/csv/table/html/php/list` | 7/7 files written |
| product + enrichment | `-prod apache:http_server:2.4.49 -l 10 -dbn -epss -kev -edb` | 10 records; EPSS 10/10; KEV catalog 1870 entries (2026.12.28); EDB 47182 rows, 6 matched |
| map (nmap XML) | `-map scan.xml --map-infer --max-per-product 40` | 3 services, 40 CVEs examined, 108 candidates, all `range` |
| map exact-only | same scan with `--map-exact-only` | 108 candidates (108 kept, 0 dropped) |
| storage | `-dbs x.sqlite -jss x.json` | 3 rows in `cves`; JSON export written |
| mode conflicts | `-map f -oui MAC`, `-cv f -map g`, `-cv missing.json` | exit 2, reason on stderr, no request |
| envelope | `-env` | `<dump>.framed.txt` with nonce-tagged frames |
| intel no key | `-vt 8.8.8.8` | record with `note`, no crash, no key leak |
| install from checkout | `pip install .` in a fresh venv | console script runs `cvesniff 0.7.1`, selftest `20/20`; `pip install -e .` also works |
| `-cv` loopback demo | 3 loopback fixture servers + a `-map` of 108 candidates | 36 verified, 36 refuted, 36 lead; journal chain ok; tampered line and truncated tail both rejected (exit 1) |
| `-cv` scope gate | cloned `10.0.0.5` service | refused, no socket; `--cv-authorized --cv-hosts 10.0.0.0/24` proceeds |
| `-cv --cv-list` | `-cv map.json --cv-list --cv-top 2` | no request; prints curl and expected version per candidate |
| `--cv-json` | `-cv map.json --cv-list --cv-json` | stdout parses as JSON |
| bad product | `-prod bad` | exit 2 |

The loopback demo uses fixture HTTP servers that answer with a real banner; it
is not a vulnerable Apache. What it proves is the state machine, the evidence
capture and the journal chain, not exploitation of a host.

## Behavior pinned by the self-checks

Each row is a property the offline `--selftest` asserts, so a regression fails the
build rather than the README.

| Property | Asserted by |
|----------|-------------|
| ranged CVEs are `range` decisions: version bounds are evaluated before a wildcard criteria is downgraded | `map applicability tiers` |
| storage runs between filters and dump; `-dbn` is the only switch that disables it | `storage writes rows` |
| `-jss` writes the JSON export with the sqlite backend, not only with `-dbt json` | `storage json export alongside sqlite` |
| `--cv-json` silences the log stream so stdout parses as JSON | `--cv-json silences logs` |
| `--cv-list` prints the curl command and expected version, and sends nothing | `--cv-list prints the checklist` |
| a mode conflict (`-map` + `-cv`, or either + an intel lookup) exits 2 | `mode conflict exits 2` |
| no User-Agent in the rotation names the tool | `ua pool has no tool token` |

No known open defects in 0.7.1.

## Repository layout

```text
cvesniff.py              the tool: one file, stdlib only, all four modes
README.md             this file
pyproject.toml        packaging: installs the script, optional extras, metadata
.gitignore            runtime and build artefacts
etc/readmeheader.svg  README banner
```

`.cache/` and `.output/` are created on demand at run time and are not part of
the repository.

## Authorisation and OPSEC

- Pulling CVE data is read-only public-data retrieval.
- `-vt` and `-wigle` send a query about your target to a third party. That is a
  disclosure, and it needs authorisation for that target like any other active
  step.
- `-map` reads a scan file. Whatever authorisation covered producing that file
  covers reading it; nothing more is sent.
- `-cv` sends one HTTP GET per candidate to the target and is limited to
  loopback unless you pass `--cv-authorized` with a `--cv-hosts` allowlist.
- Nothing here confirms exploitability. Turning a candidate into a finding is a
  manual validation step on an owned or explicitly authorised host.

## License

MIT. Copyright 2026 J4ck3LSyN (https://jackalsyn.com | https://github.com/J4ck3LSyN-Gen2) [A.T.L.A.S Assisted].
