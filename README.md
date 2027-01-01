# Netconfig

Netconfig evaluates listed internet endpoints for IT consulting work. A config file names each endpoint and the checks to run. The CLI collects parsed facts — not just pass or fail — and writes a consultant-style report.

Checks run only against endpoints you list. Netconfig does not scan address ranges, guess ports, use credentials, or exploit services.

## What this cut does

- Reads a TOML config of **named endpoints** (hosts and URLs). The skeleton name `[[targets]]` still loads.
- Lets the config set default checks and override checks on each endpoint.
- Runs four checks and **parses** what they return:
  - `dns` — A, AAAA, CNAME, MX, NS, and TXT records
  - `tcp` — connect outcome and timing for each listed port
  - `http` — status, final URL, redirect chain, and selected response headers
  - `tls` — certificate subject, issuer, SANs, and expiry
- Builds a structured **endpoint record** for each listing: name, host or URL, implied services, findings, and parsed facts.
- Prints a consultant summary and can write a JSON report with the same fields.
- Still has no web UI.

## Requirements

- Python 3.11 or newer
- No third-party runtime libraries

## Install

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

For tests:

```bash
pip install -e ".[dev]"
```

You can also run the package without installing the console script:

```bash
python3 -m netconfig --help
```

## Define endpoints

Copy or edit [`examples/netconfig.toml`](examples/netconfig.toml):

```toml
timeout_seconds = 5
warn_days = 14
checks = ["dns", "tcp", "http", "tls"]

[[endpoints]]
name = "example"
host = "example.com"
url = "https://example.com/"
ports = [80, 443]
tls_port = 443

[[endpoints]]
name = "mail-dns"
host = "example.com"
checks = ["dns"]
```

A consultant typically:

1. Names each endpoint the way the client would recognize it (`name`).
2. Sets `host` and, when the service is a website, `url`.
3. Lists only the TCP `ports` that engagement scope allows.
4. Sets `tls_port` when TLS is not on 443.
5. Uses the top-level `checks` list as the default, and sets `checks` on an endpoint when that system should be examined differently.

Rules enforced by the loader:

- Each endpoint needs a `name` and a `host` or `url`.
- Hosts must be a hostname or a single IP address. CIDR ranges, wildcards, and hyphen ranges are rejected.
- `ports` must be an explicit list of integers. Port ranges such as `"1-1024"` are rejected.
- URLs must be `http` or `https` and must not include credentials.
- If both `host` and `url` are set, the hostnames must match.
- Use `[[endpoints]]` or the older `[[targets]]` listing, not both.

## Run

```bash
netconfig checks
netconfig run --config examples/netconfig.toml
netconfig run --config examples/netconfig.toml --json report.json
```

## Read the report

The human report is grouped by endpoint:

- **Found** — checks that succeeded, with a short summary
- **Failed** — checks that failed or errored
- **Facts** — parsed DNS records, TCP outcomes and timings, HTTP status / final URL / redirects / headers, and TLS subject, issuer, SANs, and expiry
- **Services** — DNS, TCP ports, HTTP(S), and TLS implied by the listing and the checks that ran

The JSON report contains the same endpoint records under `endpoints`, plus the per-check `results` list. Cookie values are not stored; cookie names and flags such as `Secure` and `HttpOnly` are.

Exit codes:

- `0` — every check passed or was skipped
- `1` — at least one check failed or errored
- `2` — the config could not be loaded

## Tests

```bash
python3 -m unittest discover -s tests
```

or, after installing the dev extra:

```bash
pytest
```

Parser and endpoint tests use local fixtures and do not need the public internet.

## Layout

```
netconfig/           Python package
  cli.py             CLI entry point
  config.py          TOML load and validation
  endpoints.py       endpoint records and implied services
  parsers/           DNS, TCP, HTTP, and TLS parsers
  runner.py          sequential runner
  report.py          consultant and JSON reports
  checks/            check registry and checks
examples/            sample config
tests/               parser, endpoint, and config tests
```

## Limits of this cut

- Sequential execution only; concurrency is left as a later runner change.
- Four checks; no plugin loading from outside the package yet.
- TOML only.
- HTTP follows redirects with the standard library client and does not send credentials.
- TLS uses the system trust store. A certificate that fails verification is still parsed so the report can show subject, issuer, SANs, and expiry.
- DNS record collection queries the system resolver for the listed host only.
- No content comparison, security-header scoring, mail authentication (SPF/DKIM/DMARC policy evaluation), authenticated checks, web UI, or distributed workers.
