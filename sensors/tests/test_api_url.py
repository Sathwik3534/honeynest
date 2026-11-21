import pytest

from honeynest_sensor.config import ConfigError, check_api_url


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com",
        "http://api:8000",
        "http://127.0.0.1:8000",
        "http://10.0.0.5",
        "http://host.docker.internal:8000",
        "http://localhost:8000",
    ],
)
def test_api_url_allowed(url):
    check_api_url(url)


@pytest.mark.parametrize("url", ["http://api.example.com", "http://8.8.8.8", "ftp://x", "", "x"])
def test_api_url_rejected(url, monkeypatch):
    monkeypatch.delenv("HN_ALLOW_INSECURE_API", raising=False)
    with pytest.raises(ConfigError):
        check_api_url(url)


def test_insecure_override(monkeypatch):
    monkeypatch.setenv("HN_ALLOW_INSECURE_API", "true")
    check_api_url("http://api.example.com")
