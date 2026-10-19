# PhishGuard

A Python and Flask web app that checks a link for signs of phishing and explains each warning it finds.

![PhishGuard flagging a suspicious URL and explaining each warning](docs/screenshots/suspicious.png)

<details>
<summary>More screenshots</summary>

A link with no red flags:

![PhishGuard showing no red flags for a normal URL](docs/screenshots/clean.png)

Invalid input gets an error message:

![PhishGuard rejecting an invalid URL](docs/screenshots/error.png)

</details>

## The problem

Phishing links often imitate trusted brands or use misleading domain structures to trick people. I built PhishGuard to explore how common URL patterns can be detected and shown to users in a way that helps them spot the warning signs themselves.

## What it checks

| Check | Example | Why it's suspicious |
| --- | --- | --- |
| Brand name in the subdomain | `paypal.secure-login.example.tk` | The real domain is `example.tk`, not PayPal |
| Endings often used in scams | `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.xyz`, `.top` | Cheap or free to register, often used for throwaway sites |
| Too many subdomains | `secure.login.verify.example.com` | Pushes the real domain out of view |
| An IP address instead of a domain | `http://192.168.4.20/login` | Hides who owns the site |
| Lots of hyphens in the domain | `apple-id-verify-account-locked.com` | Used to make a domain look official |
| Numbers next to a brand name | `paypal123.com`, `1amazon-prime.com` | A common way to make lookalike domains |

Each warning shows a short explanation of why it was triggered.

## How it works

1. You submit a URL through the web page.
2. `normalise_url` cleans up the input: it adds `http://` if it's missing and rejects blank, malformed or non-http(s) input with an error message.
3. The URL is split into subdomain, domain and suffix using [tldextract](https://github.com/john-kurkowski/tldextract) and Python's `urllib.parse`.
4. Each check runs as its own function in `detector.py`, separate from the Flask routes in `app.py`.
5. The page shows which checks were triggered and why.

## Tech stack

- Python
- Flask
- HTML and CSS
- tldextract
- pytest

## How to run

```bash
git clone https://github.com/Joseph-Adebayo/phishguard.git
cd phishguard

python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

pip install -r requirements.txt
python app.py
```

Then go to http://127.0.0.1:5000.

Debug mode is off by default. To turn it on for local development, run `FLASK_DEBUG=1 python app.py`.

## Testing

```bash
pip install -r requirements-dev.txt
pytest
```

There are 58 tests covering:

- each detection rule, with suspicious and legitimate examples
- input validation (blank, missing, malformed and non-http(s) URLs)
- the Flask routes, including error responses and escaping of submitted input

Writing the tests found three bugs, which I fixed:

- **Links without `http://` were never checked.** `urlsplit` read them as a path, so no domain was extracted and `paypal.secure-login.example.tk` showed "No obvious red flags".
- **The digit check flagged too much.** It matched any URL containing a brand name and a digit anywhere, such as `google.com/search?q=1`. It now only matches digits directly next to a brand.
- **The hyphen check counted the path.** Normal article links like `/how-to-learn-python-in-ten-steps` were flagged. It now only counts hyphens in the domain.

## Evaluation

`evaluation/urls.csv` holds 40 labelled URLs: 20 real legitimate sites and 20 phishing-style URLs I wrote to cover common tricks. Run:

```bash
python evaluation/evaluate.py
```

Current result:

| | Flagged |
| --- | --- |
| Phishing-style URLs | 13 / 20 (65%) |
| Legitimate URLs | 0 / 20 (0%) |

The URLs it missed show where the rules stop working:

- **Lookalike spellings:** `paypa1.com`, `amaz0n-orders.co.uk`, `micros0ft-support.net`
- **Brands not on the list:** HMRC, Royal Mail and DPD scams
- **Link shorteners:** `bit.ly/...` hides the real destination

This is a small, hand-made set, not a real-world benchmark, so the numbers show what the rules can and can't catch rather than how accurate PhishGuard would be in practice.

## Limitations

PhishGuard uses simple rule-based checks, not a complete phishing detector. It only looks at the text of the URL. It doesn't visit the page, check domain age or compare against phishing blocklists. So:

- a flagged link isn't proof that it's malicious
- a link with no red flags isn't guaranteed to be safe

## Future improvements

- Detect lookalike spellings (e.g. `0` for `o`, `1` for `l`) by comparing domains against a list of known brands
- Load the brand list from a file and add common UK scam targets (HMRC, Royal Mail, DPD)
- Warn when a link uses a known URL shortener
- Test against a larger, real-world phishing dataset
- Serve the app with a production WSGI server (e.g. Gunicorn) if deployed

## Disclaimer

This is an educational cybersecurity project. Don't rely on it as the only way to decide whether a link is safe.
