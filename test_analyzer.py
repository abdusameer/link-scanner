import socket

import pytest

from analyzer import _split_host, analyze_url


def triggered(url):
    return {f["id"] for f in analyze_url(url)["findings"] if f["triggered"]}


@pytest.mark.parametrize("host, expected", [
    ("example.com", ("example", 0)),
    ("www.example.com", ("example", 1)),
    ("example.co.uk", ("example", 0)),
    ("www.shop.example.co.uk", ("example", 2)),
    ("example.com.au", ("example", 0)),
    ("paypa1.github.io", ("paypa1", 0)),
    ("github.io", ("github", 0)),
    ("localhost", ("localhost", 0)),
    ("192.168.1.1", ("", 0)),
    ("2001:db8::1", ("", 0)),
    ("", ("", 0)),
])
def test_split_host(host, expected):
    assert _split_host(host) == expected


@pytest.mark.parametrize("url", [
    "https://paypa1.com",
    "https://paypa1.co.uk",
    "https://login.paypa1.com.au/session",
    "https://paypa1.github.io",
    "https://PAYPA1.CO.UK",
    "https://paypa1.co.uk.",
])
def test_typosquat_is_flagged_on_any_suffix(url):
    assert "typosquat" in triggered(url)


@pytest.mark.parametrize("url", [
    "https://www.paypal.com",
    "https://www.amazon.co.uk",
    "https://example.co.uk",
    "https://192.168.1.1",
])
def test_genuine_domains_are_not_typosquats(url):
    assert "typosquat" not in triggered(url)


def test_compound_suffix_does_not_count_as_a_subdomain():
    assert "subdomains" not in triggered("https://www.shop.example.co.uk")
    assert "subdomains" not in triggered("https://a.b.example.com")
    assert "subdomains" in triggered("https://a.b.c.example.com")
    assert "subdomains" in triggered("https://a.b.c.example.co.uk")


def test_scan_makes_no_network_calls(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    analyze_url("https://paypa1.co.uk")
