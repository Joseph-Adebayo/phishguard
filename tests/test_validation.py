import pytest

from detector import normalise_url


@pytest.mark.parametrize("raw, expected", [
    ("https://example.com", "https://example.com"),
    ("  https://example.com  ", "https://example.com"),
    ("example.com", "http://example.com"),
    ("paypal.secure-login.example.tk", "http://paypal.secure-login.example.tk"),
    ("http://192.168.0.1/login", "http://192.168.0.1/login"),
    ("HTTPS://EXAMPLE.COM", "HTTPS://EXAMPLE.COM"),
])
def test_accepts_valid_urls(raw, expected):
    assert normalise_url(raw) == expected


@pytest.mark.parametrize("raw", [
    None,
    "",
    "   ",
    "not a url",
    "javascript:alert(1)",
    "ftp://example.com",
    "http://",
    "localhost",
    "http://exa_mple.com",
    "http://example.com:notaport",
    "http://" + "a" * 2048 + ".com",
])
def test_rejects_invalid_urls(raw):
    with pytest.raises(ValueError):
        normalise_url(raw)
