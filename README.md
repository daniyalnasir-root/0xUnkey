# 0xUnkey - Unkeyed Header Cache Poisoning Probe and PoC Builder

A small terminal probe that finds unkeyed-header reflection points, re-fetches each URL with no probe header to confirm cache persistence, and hands you a copy-paste curl (or a `poc.html`) per confirmed poisoning.

![Python Version](https://img.shields.io/badge/python-3.10+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-active-success.svg)

## Overview

Cache poisoning research keeps surfacing the same first-mile question: which request headers does the front cache include in its key, and which does it forward to the origin without keying. `0xUnkey` is built to answer that question against a single URL in under two minutes, with output you can act on immediately.

It sends 23 unkeyed-header probes (the PortSwigger working set plus newer additions from disclosed reports), watches for reflection in the response body and headers, and re-issues a clean fetch on the same cache-busted URL. If the marker survives the clean fetch, the header is unkeyed and the entry is poisoned; if not, the reflection is real but key-bound. Either way you walk away with a working curl line, and on persistent hits you also get a `poc.html` that demonstrates browser-side impact.

The tool talks to one URL at a time on purpose. It is not a crawler and it does not enumerate paths. Pair it with whatever discovery flow you already use.

## Features

- 23 unkeyed-header probes covering host, path-rewrite, scheme, IP, and `Forwarded` directive forms
- Per-probe reflection scan across response body and every response header, with the surrounding context excerpted
- Persistence confirmed by a clean re-fetch on a cache-busted URL per probe, so concurrent workers do not contaminate each other
- Working `curl` emitted per finding plus a verify line on confirmed poisonings, and an optional `poc.html` for HTML-body reflections
- Colored narrative output that respects `NO_COLOR`, `--no-color`, and non-tty stdout

## Installation

```bash
git clone https://github.com/daniyalnasir-root/0xUnkey.git
cd 0xUnkey
pip install -r requirements.txt
```

Python 3.10 or newer. The only runtime dependencies are `requests` and `urllib3`.

## Usage

```bash
# basic probe
python3 unkey.py --url https://target.example.com/some/path

# carry a session cookie and an extra header through every probe
python3 unkey.py --url https://target.example.com/api/me \
    --cookies "session=eyJ..." \
    --header "X-Tenant: alpha"

# emit poc.html files for confirmed HTML-body poisonings
python3 unkey.py --url https://target.example.com --emit both --out ./pwn

# slower, single-worker run with a long timeout for laggy origins
python3 unkey.py --url https://target.example.com --threads 1 --timeout 30
```

A typical session, timed:

```bash
$ time python3 unkey.py --url https://httpbin.org/anything --no-color
...
23 probes done  -  0 persistent  20 key-bound  3 no reflection  0 errors
elapsed 1.7s

real    0m1.946s
```

## Command Line Options

### Required

| Flag | Argument | Description |
|---|---|---|
| `--url` | `URL` | Target URL, must be `http://` or `https://` and include a host |

### Optional

| Flag | Argument | Description |
|---|---|---|
| `--header` | `Name: Value` | Extra header sent on every probe and every verify request, repeatable |
| `--cookies` | `STRING` | Raw `Cookie` header value sent on every request |
| `--timeout` | `SECONDS` | Per-request timeout, default `10` |
| `--threads` | `N` | Parallel probe workers, default `4` |
| `--emit` | `curl\|html\|both` | Artifact emitted per confirmed finding, default `curl` |
| `--out` | `DIR` | Directory for `poc.html` files, default `./0xunkey-out` |
| `--insecure` | | Skip TLS verification |
| `--no-color` | | Disable ANSI colors regardless of tty |
| `--version` | | Print version and exit |

## Output Example

The shape is intentionally narrative rather than tabular. Every probe that reflects gets a paragraph; quiet probes are summarised on one line at the bottom.

```
0xunkey probing https://httpbin.org/anything
  23 unkeyed-header variants - 4 workers - 10.0s timeout

X-Forwarded-Host
  Sent the marker hostname unkeycanarydgdn19j2.example.invalid and the response echoed it in
  the response body. On a follow-up fetch with no probe header, the cache key included
  X-Forwarded-Host, so the poisoning did not stick. Reflection observed but key-bound.
  context  fd1694-0e8f605137f513e51a8001bd", "X-Forwarded-Host": "unkeycanarydgdn19j2.example.invalid"
  emit     curl -i 'https://httpbin.org/anything?_cb=dgdn19j2' -H 'X-Forwarded-Host: unkeycanarydgdn19j2.example.invalid'

X-Original-URL
  Sent the marker path /unkeycanaryuqkhknaa/ and the response echoed it in the response body.
  On a follow-up fetch with no probe header, the cache key included X-Original-URL, so the
  poisoning did not stick. Reflection observed but key-bound.
  context  9fd1695-01c308f6530ee3e235fe2239", "X-Original-Url": "/unkeycanaryuqkhknaa/"
  emit     curl -i 'https://httpbin.org/anything?_cb=uqkhknaa' -H 'X-Original-URL: /unkeycanaryuqkhknaa/'

quiet  3 probes returned no reflection: X-Forwarded-Proto, X-Forwarded-Ssl, X-Real-IP

23 probes done  -  0 persistent  20 key-bound  3 no reflection  0 errors
elapsed 1.7s
```

On a target with an actual front cache, the same paragraph reads `Persistent cache poisoning confirmed` in green and prints both an `emit` line and a `verify` line you can run minutes later to prove the entry is still poisoned.

Full captures of two sample runs are checked in at `examples/run-1.txt` and `examples/run-2.txt`.

## Legal Disclaimer

This tool is for authorized security testing and educational use only.
Run it only against systems you own or have explicit written permission to test.
The author accepts no liability for misuse. Unauthorized use may violate
local, state, or federal law.

## About the Author

Daniyal Nasir is a **Cybersecurity Consultant** and **Bug Bounty Hunter** delivering **Web Application Penetration Testing**, **API Security Testing**, and **Cloud Security Assessment** for Fortune 500 stakeholders and global SaaS platforms. His engagement portfolio spans the Middle East, Asia, Europe, and North America, with focus areas in **Authentication Bypass Research**, **JWT and OAuth Security**, and **Responsible Vulnerability Disclosure**. He holds **OSCP**, **CPENT**, **LPT (Master)**, **CEH**, and **CISA** credentials.

* LinkedIn: https://www.linkedin.com/in/daniyalnasir
* Website:  https://www.daniyalnasir.com

## License

MIT - see LICENSE
