import pytest

from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_home_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"PhishGuard" in response.data


def test_suspicious_url_is_flagged(client):
    response = client.post("/submit", data={"url": "http://paypal.secure-login.example.tk"})
    assert response.status_code == 200
    assert b"Potentially suspicious URL" in response.data
    assert b"Brand name found in subdomain" in response.data
    assert b"belongs to example.com, not PayPal" in response.data


def test_url_without_scheme_is_still_checked(client):
    response = client.post("/submit", data={"url": "paypal.secure-login.example.tk"})
    assert b"Potentially suspicious URL" in response.data


def test_clean_url_shows_no_red_flags(client):
    response = client.post("/submit", data={"url": "https://www.bbc.co.uk/news"})
    assert response.status_code == 200
    assert b"No obvious red flags" in response.data
    assert b"doesn't prove the link is safe" in response.data


def test_blank_url_shows_error(client):
    response = client.post("/submit", data={"url": "   "})
    assert response.status_code == 400
    assert b"Please enter a URL." in response.data


def test_missing_form_field_shows_error(client):
    response = client.post("/submit", data={})
    assert response.status_code == 400
    assert b"Please enter a URL." in response.data


def test_malformed_url_shows_error(client):
    response = client.post("/submit", data={"url": "javascript:alert(1)"})
    assert response.status_code == 400
    assert b"doesn&#39;t look like a valid URL" in response.data


def test_submitted_url_is_escaped(client):
    response = client.post("/submit", data={"url": "<script>alert(1)</script>"})
    assert b"<script>alert(1)</script>" not in response.data


def test_get_on_submit_not_allowed(client):
    assert client.get("/submit").status_code == 405
