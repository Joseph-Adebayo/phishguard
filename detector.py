import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

SUSPICIOUS_BRANDS = [
    "paypal", "amazon", "microsoft", "apple", "google", "netflix", "bank"
]

SUSPICIOUS_SUFFIXES = ["tk", "ml", "ga", "cf", "gq", "xyz", "top"]

MAX_URL_LENGTH = 2048

_extract = tldextract.TLDExtract()
_HOST_PATTERN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", re.IGNORECASE)


def normalise_url(raw):
    """Clean up a submitted URL, or raise ValueError with a message for the user."""
    url = (raw or "").strip()
    if not url:
        raise ValueError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("That URL is too long to check.")
    if any(c.isspace() for c in url):
        raise ValueError("A URL can't contain spaces.")

    # people often paste links without http://, which urlsplit would read as a path
    if "://" not in url:
        url = "http://" + url

    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https links can be checked.")
    try:
        host = parts.hostname
        parts.port
    except ValueError:
        raise ValueError("That doesn't look like a valid URL.")
    if not host or not (_is_ip(host) or _HOST_PATTERN.match(host)):
        raise ValueError("That doesn't look like a valid URL.")
    return url


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_url(url):
    return _extract.extract_urllib(urlsplit(url))


# brand name used in the subdomain of a different domain
def check_brand(result):
    subdomain = result.subdomain.lower()
    domain = result.domain.lower()
    for brand in SUSPICIOUS_BRANDS:
        if brand in subdomain and brand != domain:
            return True
    return False


# suffix commonly used in scams
def check_suspicious_suffix(result):
    return result.suffix.lower() in SUSPICIOUS_SUFFIXES


# excessive subdomains
def check_subdomain(result):
    if not result.subdomain:
        return False
    return len(result.subdomain.split(".")) >= 3


# ip address instead of a domain
def check_is_ip(result):
    return _is_ip(result.domain)


def _host(result):
    return ".".join(part for part in (result.subdomain, result.domain, result.suffix) if part).lower()


# only the host is checked: hyphens in a path (e.g. an article slug) are normal
def check_hyphens(result):
    return _host(result).count("-") >= 3


# digits directly before or after a brand name in the host, e.g. paypal123
def check_digit(result):
    host = _host(result)
    return any(re.search(rf"\d{brand}|{brand}\d", host) for brand in SUSPICIOUS_BRANDS)


RULES = [
    (check_brand, "Brand name found in subdomain",
     "A well-known brand appears before the real domain, e.g. paypal.example.com "
     "belongs to example.com, not PayPal."),
    (check_suspicious_suffix, "Suspicious top-level domain",
     "This ending (.tk, .xyz, .top and others) is cheap or free to register and "
     "is often used for throwaway scam sites."),
    (check_subdomain, "Unusually deep subdomain",
     "Long chains of subdomains can push the real domain out of view, especially "
     "on mobile screens."),
    (check_is_ip, "URL uses raw IP address",
     "Legitimate sites almost always use a domain name. A bare IP address hides "
     "who owns the site."),
    (check_hyphens, "Excessive hyphens in URL",
     "Domains like secure-login-verify-account.com use hyphens to look official."),
    (check_digit, "Digits mixed with a brand name",
     "Numbers next to a brand (paypal123, 1amazon) are a common way to make a "
     "lookalike domain."),
]


def analyse_phishing(result):
    return [
        {"title": title, "reason": reason}
        for check, title, reason in RULES
        if check(result)
    ]
