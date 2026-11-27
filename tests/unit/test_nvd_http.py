import httpx
import pytest

import security_agent.collectors.nvd_http as nvd_http
from security_agent.collectors.nvd_http import create_nvd_http_client
from security_agent.config import Settings


def test_nvd_http_client_has_no_api_key_when_unset():
    settings = Settings.from_env({})

    with create_nvd_http_client(settings) as client:
        assert "apiKey" not in client.headers


def test_nvd_http_client_sends_api_key_only_as_header(monkeypatch):
    api_key = "test-nvd-key"
    settings = Settings.from_env({"NVD_API_KEY": api_key})
    seen_requests = []

    def handler(request):
        seen_requests.append(request)
        return httpx.Response(200)

    httpx_client = httpx.Client
    monkeypatch.setattr(
        nvd_http.httpx,
        "Client",
        lambda **kwargs: httpx_client(transport=httpx.MockTransport(handler), **kwargs),
    )
    try:
        with create_nvd_http_client(settings) as client:
            response = client.get(
                "https://nvd.example.test/cves", params={"page": 1}
            )
    finally:
        monkeypatch.undo()

    assert response.status_code == 200
    assert len(seen_requests) == 1
    request = seen_requests[0]
    assert request.headers["apiKey"] == api_key
    assert api_key not in str(request.url)
    assert api_key not in request.url.query.decode()


def test_nvd_http_client_is_open_when_created_and_closed_by_context_manager():
    settings = Settings.from_env({})

    with create_nvd_http_client(settings) as client:
        assert not client.is_closed

    assert client.is_closed


def test_nvd_http_client_creation_does_not_change_settings():
    settings = Settings.from_env({"NVD_API_KEY": "test-nvd-key"})
    original_key = settings.nvd_api_key
    original_timeout = settings.sync_policy.network.request_timeout_seconds

    with create_nvd_http_client(settings):
        pass

    assert settings.nvd_api_key == original_key
    assert settings.sync_policy.network.request_timeout_seconds == original_timeout
    with pytest.raises((AttributeError, TypeError)):
        settings.nvd_api_key = "changed"
