# Contributing to pgblast

Thanks for your interest in contributing. pgblast is a PostgreSQL security
scanner for authorized penetration testing, written in Python.

## Ground rules

- **Authorized use only.** Do not test against systems you do not have
  explicit permission to test, and never commit real engagement data
  (real hosts, credentials or scan output) to this repository.
- Keep changes small and focused — one fix or improvement per pull request.

## Setup

Requirements (see README):

```bash
pip install psycopg2-binary
```

Basic smoke test against hosts you own or are authorized to test:

```bash
python3 pgblast.py --hosts hosts.txt --users users.txt --passwords passwords.txt --verbose
```

Full audit with enumeration and JSON report:

```bash
python3 pgblast.py --hosts hosts.txt --users users.txt --passwords passwords.txt \
  --enumerate --output report.json --verbose
```

The host file accepts one host per line, optionally with port overrides
(`192.168.1.10`, `192.168.1.11:5432`, `192.168.1.12:5432,5433`); the
credential files are one username/password per line, tested as a cartesian
product.

## Pull request flow

1. Fork the repository and create a short-lived branch, e.g.
   `fix/short-description` or `docs/short-description`.
2. Make your change and run the smoke test above if you touched `pgblast.py`.
3. Open a pull request describing what changed and how you verified it.
   Do not claim checks you did not run.

## Reporting issues

Open an issue with the pgblast version/command you ran, the relevant
flags, and sanitized output. Remove real hostnames, IPs and credentials
before posting.
