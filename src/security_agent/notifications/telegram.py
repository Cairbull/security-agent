"""Telegram Bot API notifier with conservative failure classification.

The bot token is part of the request URL, so neither the URL nor an ``httpx``
exception is ever exposed in results, logs or CLI output.
"""

from typing import Any

import httpx

from security_agent.notifications.exceptions import NotificationConfigurationError
from security_agent.notifications.notifier import DeliveryOutcome, DeliveryResult


TELEGRAM_API_BASE_URL = "https://api.telegram.org"
TELEGRAM_CONNECT_TIMEOUT_SECONDS = 10.0
TELEGRAM_READ_TIMEOUT_SECONDS = 30.0
TELEGRAM_WRITE_TIMEOUT_SECONDS = 30.0
TELEGRAM_POOL_TIMEOUT_SECONDS = 10.0

_ERROR_CONNECT = "telegram_connect_error"
_ERROR_TIMEOUT_AFTER_SEND = "telegram_timeout_after_send"
_ERROR_TRANSPORT = "telegram_transport_error"
_ERROR_RATE_LIMITED = "telegram_rate_limited"
_ERROR_SERVER = "telegram_server_error"
_ERROR_BAD_REQUEST = "telegram_bad_request"
_ERROR_UNAUTHORIZED = "telegram_unauthorized"
_ERROR_FORBIDDEN = "telegram_forbidden"
_ERROR_NOT_FOUND = "telegram_not_found"
_ERROR_CLIENT = "telegram_client_error"
_ERROR_INVALID_RESPONSE = "telegram_invalid_response"
_ERROR_INVALID_MESSAGE = "telegram_invalid_message"
_ERROR_MESSAGE_TOO_LONG = "telegram_message_too_long"


def default_timeout() -> httpx.Timeout:
    """Return explicit connect/read/write/pool timeouts for Telegram calls."""
    return httpx.Timeout(
        connect=TELEGRAM_CONNECT_TIMEOUT_SECONDS,
        read=TELEGRAM_READ_TIMEOUT_SECONDS,
        write=TELEGRAM_WRITE_TIMEOUT_SECONDS,
        pool=TELEGRAM_POOL_TIMEOUT_SECONDS,
    )


class TelegramNotifier:
    """Send one plain-text message through ``sendMessage``.

    The instance borrows an ``httpx.Client`` owned by the composition root; it
    never creates or closes the client.
    """

    def __init__(
        self,
        client: httpx.Client,
        *,
        bot_token: str,
        chat_id: str,
        timeout: httpx.Timeout | None = None,
    ) -> None:
        if not isinstance(bot_token, str) or not bot_token.strip():
            raise NotificationConfigurationError(
                "TELEGRAM_BOT_TOKEN must be a non-empty secret value."
            )
        if not isinstance(chat_id, str) or not chat_id.strip():
            raise NotificationConfigurationError(
                "TELEGRAM_CHAT_ID must be a non-empty value."
            )
        self._client = client
        self._chat_id = chat_id.strip()
        self._endpoint = "{}/bot{}/sendMessage".format(
            TELEGRAM_API_BASE_URL, bot_token.strip()
        )
        self._timeout = timeout or default_timeout()

    def deliver(self, message: str) -> DeliveryResult:
        if not isinstance(message, str) or not message.strip():
            return DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code=_ERROR_INVALID_MESSAGE
            )
        if len(message) > 4096:
            return DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code=_ERROR_MESSAGE_TOO_LONG
            )

        try:
            response = self._client.post(
                self._endpoint,
                json={
                    "chat_id": self._chat_id,
                    "text": message,
                    "disable_web_page_preview": True,
                },
                timeout=self._timeout,
            )
        except httpx.ConnectTimeout:
            return DeliveryResult(
                DeliveryOutcome.RETRYABLE, error_code=_ERROR_CONNECT
            )
        except httpx.ConnectError:
            return DeliveryResult(
                DeliveryOutcome.RETRYABLE, error_code=_ERROR_CONNECT
            )
        except httpx.PoolTimeout:
            return DeliveryResult(
                DeliveryOutcome.RETRYABLE, error_code=_ERROR_CONNECT
            )
        except (httpx.ReadTimeout, httpx.WriteTimeout):
            return DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code=_ERROR_TIMEOUT_AFTER_SEND
            )
        except httpx.TimeoutException:
            return DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code=_ERROR_TIMEOUT_AFTER_SEND
            )
        except httpx.HTTPError:
            # Any transport failure not classified above happened after a
            # connection may have existed; a blind retry could duplicate.
            return DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code=_ERROR_TRANSPORT
            )

        return _classify_response(response)


def _classify_response(response: httpx.Response) -> DeliveryResult:
    status = response.status_code

    if status == 429:
        return DeliveryResult(
            DeliveryOutcome.RETRYABLE,
            error_code=_ERROR_RATE_LIMITED,
            retry_after_seconds=_retry_after(response),
        )
    if 500 <= status <= 599:
        return DeliveryResult(
            DeliveryOutcome.RETRYABLE, error_code=_ERROR_SERVER
        )
    if 400 <= status <= 499:
        return DeliveryResult(
            DeliveryOutcome.PERMANENT,
            error_code=_client_error_code(status),
        )
    if not 200 <= status <= 299:
        return DeliveryResult(
            DeliveryOutcome.UNCERTAIN, error_code=_ERROR_INVALID_RESPONSE
        )

    try:
        payload: Any = response.json()
    except ValueError:
        return DeliveryResult(
            DeliveryOutcome.UNCERTAIN, error_code=_ERROR_INVALID_RESPONSE
        )
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        return DeliveryResult(
            DeliveryOutcome.UNCERTAIN, error_code=_ERROR_INVALID_RESPONSE
        )

    result = payload.get("result")
    message_id = result.get("message_id") if isinstance(result, dict) else None
    if type(message_id) is not int or message_id <= 0:
        return DeliveryResult(
            DeliveryOutcome.UNCERTAIN, error_code=_ERROR_INVALID_RESPONSE
        )
    return DeliveryResult(
        DeliveryOutcome.DELIVERED, external_id=str(message_id)
    )


def _client_error_code(status: int) -> str:
    return {
        400: _ERROR_BAD_REQUEST,
        401: _ERROR_UNAUTHORIZED,
        403: _ERROR_FORBIDDEN,
        404: _ERROR_NOT_FOUND,
    }.get(status, _ERROR_CLIENT)


def _retry_after(response: httpx.Response) -> int | None:
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        parameters = payload.get("parameters")
        if isinstance(parameters, dict):
            value = parameters.get("retry_after")
            if type(value) is int and value >= 0:
                return value

    header = response.headers.get("Retry-After")
    if isinstance(header, str) and header.strip().isdecimal():
        return int(header.strip())
    return None


__all__ = [
    "TELEGRAM_API_BASE_URL",
    "TELEGRAM_CONNECT_TIMEOUT_SECONDS",
    "TELEGRAM_READ_TIMEOUT_SECONDS",
    "TelegramNotifier",
    "default_timeout",
]
