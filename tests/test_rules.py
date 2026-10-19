import pytest

from detector import (
    analyse_phishing,
    check_brand,
    check_digit,
    check_hyphens,
    check_is_ip,
    check_subdomain,
    check_suspicious_suffix,
    parse_url,
)


def flagged(check, url):
    return check(parse_url(url))


@pytest.mark.parametrize("url, expected", [
    ("http://paypal.secure-login.example.com", True),
    ("http://login.amazon.verify-account.net", True),
    ("https://www.paypal.com", False),
    ("https://accounts.google.com", False),
    ("https://example.com", False),
])
def test_check_brand(url, expected):
    assert flagged(check_brand, url) is expected


@pytest.mark.parametrize("url, expected", [
    ("http://example.tk", True),
    ("http://example.XYZ", True),
    ("http://example.top", True),
    ("https://example.com", False),
    ("https://example.co.uk", False),
])
def test_check_suspicious_suffix(url, expected):
    assert flagged(check_suspicious_suffix, url) is expected


@pytest.mark.parametrize("url, expected", [
    ("http://a.b.c.example.com", True),
    ("http://secure.login.verify.example.com", True),
    ("https://www.example.com", False),
    ("https://mail.google.com", False),
    ("https://example.com", False),
])
def test_check_subdomain(url, expected):
    assert flagged(check_subdomain, url) is expected


@pytest.mark.parametrize("url, expected", [
    ("http://192.168.0.1/login", True),
    ("http://8.8.8.8", True),
    ("https://example.com", False),
    ("http://999.1.1.1", False),
])
def test_check_is_ip(url, expected):
    assert flagged(check_is_ip, url) is expected


@pytest.mark.parametrize("url, expected", [
    ("http://secure-login-paypal-verify.com", True),
    ("http://my-account-update-now.example.com", True),
    ("https://my-site.co.uk", False),
    # hyphens in the path are normal and shouldn't count
    ("https://www.bbc.co.uk/news/how-to-spot-a-phishing-email-and-stay-safe", False),
])
def test_check_hyphens(url, expected):
    assert flagged(check_hyphens, url) is expected


@pytest.mark.parametrize("url, expected", [
    ("http://paypal123.com", True),
    ("http://login.1amazon.net", True),
    ("http://apple2.example.com", True),
    # a digit and a brand in the same URL but not next to each other
    ("https://www.google.com/search?q=1", False),
    ("https://www.amazon.co.uk/dp/B08N5WRWNW", False),
    ("https://example123.com", False),
])
def test_check_digit(url, expected):
    assert flagged(check_digit, url) is expected


def test_combined_flags_for_obvious_phish():
    flags = analyse_phishing(parse_url("http://paypal1.secure-login-verify-now.a.b.example.tk"))
    assert len(flags) == 5


def test_no_flags_for_ordinary_url():
    assert analyse_phishing(parse_url("https://www.wikipedia.org/wiki/Phishing")) == []


def test_flags_include_a_reason():
    flags = analyse_phishing(parse_url("http://192.168.0.1"))
    assert flags == [{"title": "URL uses raw IP address", "reason": flags[0]["reason"]}]
    assert flags[0]["reason"]
