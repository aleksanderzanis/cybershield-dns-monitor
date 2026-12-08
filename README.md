# CyberShield DNS Security Monitor

A beginner-friendly, localhost-only DNS inspection dashboard for macOS. It lets you enter a domain, query common DNS record types, review basic DNS/email-security configuration signals, save a watchlist, and review scan history.

## What it checks

- A and AAAA address records
- MX mail-exchanger records
- NS nameserver records
- TXT records, including a basic SPF presence check
- `_dmarc` TXT records for a basic DMARC presence check
- CAA certificate-authority authorization records
- Simple hostname characteristics such as Punycode labels, label count, and length

## Important limitations

- This app checks only domains that you explicitly enter or add to your watchlist. It does **not** passively capture all DNS traffic from your Mac or other devices on your Wi-Fi.
- DNS records are queried through the system-configured resolver available to Python. The resolver may be your router, ISP, VPN, or another DNS service.
- A warning is an investigation signal, not proof that a domain is malicious. Missing SPF, DMARC, or CAA records can be legitimate configuration choices or omissions.
- This is not a reputation service, malware scanner, DNSSEC validator, or guarantee of safety.
- The app stores scan history and the watchlist in `dns_monitor.db` beside `app.py`.
- It sends DNS questions to the resolver configured on your Mac. It does not upload results to CyberShield or a third-party reputation provider.

## Requirements

- macOS
- Python 3.9 or later
- Internet or working network access to the configured DNS resolver

## Install on your Mac

Open Terminal in this project folder. Use a project-local virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run

```bash
python app.py
```

Open this address in your browser:

```text
http://127.0.0.1:5002
```

Keep the terminal open while using the dashboard. Press `Control + C` to stop it.

The app binds only to `127.0.0.1`, so it is intended for use from the same Mac. Flask's debug mode is disabled.

## Use the dashboard

1. Enter a domain such as `example.com` or a full `https://` URL.
2. Select **Analyze domain** to query DNS.
3. Review the record cards and findings.
4. Add domains to the watchlist to make repeat checks easier.
5. Select **Check watchlist** to re-check saved domains.
6. Review recent checks in the scan history table.

No scan runs automatically in the background. You start each check by clicking a button.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
cybershield-dns-monitor/
├── app.py
├── dns_monitor.py
├── storage.py
├── requirements.txt
├── README.md
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/app.js
├── samples/
│   └── watchlist.txt
└── tests/
    └── test_dns_monitor.py
```

## Learning goals

- Understand DNS record types and how recursive resolvers work.
- Learn the difference between DNS resolution and domain reputation.
- Understand basic SPF and DMARC email authentication records.
- Practice input validation, a Flask JSON API, and SQLite persistence.
- Learn how to present defensive findings without treating heuristics as proof.

## References

- [dnspython resolver documentation](https://dnspython.readthedocs.io/en/latest/resolver-class.html)
- [Flask quickstart](https://flask.palletsprojects.com/en/stable/quickstart/)
