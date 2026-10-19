import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

SUSPICIOUS_BRANDS = [
    "paypal", "amazon", "microsoft", "apple", "google", "netflix", "bank"
]

SUSPICIOUS_SUFFIXES = ["tk", "ml", "ga", "cf", "gq", "xyz", "top"]

_extract = tldextract.TLDExtract()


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
    try:
        ipaddress.ip_address(result.domain)
        return True
    except ValueError:
        return False


def check_hyphens(url):
    return url.count("-") >= 3


def check_digit(url):
    return bool(re.search(r"[0-9]", url)) and any(b in url for b in SUSPICIOUS_BRANDS)


def analyse_phishing(url, result):
    flags = []
    if check_brand(result):
        flags.append("Brand name found in subdomain")
    if check_suspicious_suffix(result):
        flags.append("Suspicious top-level domain")
    if check_subdomain(result):
        flags.append("Unusually deep subdomain")
    if check_is_ip(result):
        flags.append("URL uses raw IP address")
    if check_hyphens(url):
        flags.append("Excessive hyphens in URL")
    if check_digit(url):
        flags.append("Digits mixed with a brand name")
    return flags
