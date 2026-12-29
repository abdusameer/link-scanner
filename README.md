# Link Scanner

A Python and Flask tool that scores a suspicious URL and explains why. It runs 19 heuristic checks locally and shows the result of each one, so every score can be traced back to the rules behind it.

The link you scan is never opened, looked up or sent anywhere.

## Example

`https://login.paypa1.co.uk/verify` scores 30 out of 100, a medium risk:

| Severity | Finding | Detail |
|---|---|---|
| High | Possible brand typosquatting | Domain `paypa1` closely resembles `paypal` |
| Medium | Credential-themed wording | Found `login` and `verify` |

## What it checks

- **Domain:** raw IP addresses, punycode, high-abuse TLDs, URL shorteners, stacked subdomains and random-looking hostnames
- **Brand impersonation:** domain names within two character edits of 17 commonly targeted brands
- **Files:** direct links to executables, scripts and archives, and disguised names such as `invoice.pdf.exe`
- **Wording:** terms common in credential phishing, ransomware and crypto-wallet scams
- **URL structure:** `data:` URIs, redirect parameters, `@` tricks, unusual ports, heavy encoding, extreme length and missing HTTPS

## How scoring works

Each check that fires adds points by severity: critical 30, high 20, medium 10, low 5. The total is capped at 100.

| Score | Risk level |
|---|---|
| 0–14 | Low |
| 15–44 | Medium |
| 45–69 | High |
| 70–100 | Critical |

Domains are split using the [Public Suffix List](https://publicsuffix.org), so `paypa1.co.uk` and `paypa1.github.io` are compared by the name `paypa1`, not by `co` or `github`. The list ships with the `tldextract` package, so no download is needed at run time.

## Run it locally

Requires Python 3.9 or later.

```bash
git clone https://github.com/abdusameer/link-scanner.git
cd link-scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5000>. The page loads its two fonts from Google Fonts; scanning itself works offline.

To run the tests:

```bash
pip install pytest
pytest
```

## API

```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://login.paypa1.co.uk/verify"}'
```

The JSON response includes the score, the risk level, the likely threat categories and all 19 findings. An address that cannot be parsed returns a 400 error with a message.

## Limitations

- These are heuristics, not threat intelligence. A new phishing domain with no structural warning signs will score low.
- Brand matching looks for misspellings. It does not flag an exact brand name on another TLD (`paypal.tk`) or inside a longer name (`paypal-login.com`).
- Real words close to a brand can be flagged by mistake. For example, `apply.com` is one letter from `apple`.

A live reputation source, such as Google Safe Browsing or VirusTotal, is the planned next step.

## Project structure

| File | Purpose |
|---|---|
| `analyzer.py` | The checks and the scoring |
| `app.py` | Flask app and JSON endpoint |
| `templates/`, `static/` | Interface in plain HTML, CSS and JavaScript |
| `test_analyzer.py` | Tests for URL and domain parsing, brand matching and offline operation |
