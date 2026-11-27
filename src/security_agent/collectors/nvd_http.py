"""HTTP client configuration for the NVD source."""

import httpx

from security_agent.config import Settings


def create_nvd_http_client(settings: Settings) -> httpx.Client:
    """Create an open NVD HTTP client; the caller owns its lifetime."""
    if not isinstance(settings, Settings):
        raise TypeError("settings must be a Settings instance.")

    headers = {}
    if settings.nvd_api_key is not None:
        headers["apiKey"] = settings.nvd_api_key

    return httpx.Client(headers=headers)


__all__ = ["create_nvd_http_client"]
