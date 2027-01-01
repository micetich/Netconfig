# Netconfig

Netconfig evaluates internet resources and other configurations on a large scale. This repository currently holds a **command-line skeleton**: a config file lists targets and checks, the tool runs those checks, and it writes a report.

The skeleton is meant to grow. It is not a finished product.

## What this cut does

- Reads a TOML config of **named targets** (hosts and URLs) and a small set of checks.
- Runs only against targets you list. It does not scan address ranges, guess ports, or use credentials.
- Ships four example checks:
  - `dns` — resolve the listed host
  - `tcp` — connect to each listed TCP port
  - `http` — GET the listed URL and record the status
  - `tls` — inspect certificate expiry on the listed host
- Prints a human-readable report and can write a JSON report.
- Uses a check registry and a simple sequential runner so more checks and concurrency can be added later.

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

## Configure

Copy or edit [`examples/netconfig.toml`](examples/netconfig.toml):

```toml
timeout_seconds = 5
warn_days = 14
checks = ["dns", "tcp", "http", "tls"]

[[targets]]
name = "example"
host = "example.com"
url = "https://example.com/"
ports = [80, 443]
tls_port = 443
```

Rules enforced by the loader:

- Each target needs a `name` and a `host` or `url`.
- Hosts must be a hostname or a single IP address. CIDR ranges, wildcards, and hyphen ranges are rejected.
- `ports` must be an explicit list of integers. Port ranges such as `"1-1024"` are rejected.
- URLs must be `http` or `https` and must not include credentials.
- If both `host` and `url` are set, the hostnames must match.

## Run

```bash
netconfig checks
netconfig run --config examples/netconfig.toml
netconfig run --config examples/netconfig.toml --json report.json
```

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

## Layout

```
netconfig/           Python package
  cli.py             CLI entry point
  config.py          TOML load and validation
  runner.py          sequential runner
  report.py          human and JSON reports
  checks/            check registry and example checks
examples/            sample config
tests/               config and result-shape tests
```

## Limits of this first cut

- Sequential execution only; concurrency is left as a later runner change.
- Four example checks; no plugin loading from outside the package yet.
- TOML only.
- HTTP follows redirects with the standard library client and does not send credentials.
- TLS uses the system trust store and warns when a certificate is inside `warn_days`.
- No auth, web UI, or distributed workers.
