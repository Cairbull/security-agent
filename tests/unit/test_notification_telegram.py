import httpx
import pytest

from security_agent.notifications.exceptions import NotificationConfigurationError
from security_agent.notifications.notifier import DeliveryOutcome, DeliveryResult
from security_agent.notifications.telegram import (
    TELEGRAM_CONNECT_TIMEOUT_SECONDS,
    TELEGRAM_READ_TIMEOUT_SECONDS,
    TelegramNotifier,
    default_timeout,
)


TOKEN = "123456:telegram-secret-token"
CHAT_ID = "42"


def _notifier(handler, *, token=TOKEN, chat_id=CHAT_ID, timeout=None):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return TelegramNotifier(
        client, bot_token=token, chat_id=chat_id, timeout=timeout
    )


def _ok(message_id=7):
    return {"ok": True, "result": {"message_id": message_id}}


def test_delivery_sends_plain_text_and_returns_message_id():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=_ok(99))

    result = _notifier(handler).deliver("hello")

    assert result == DeliveryResult(
        DeliveryOutcome.DELIVERED, external_id="99"
    )
    assert len(requests) == 1
    request = requests[0]
    assert request.url.path == "/bot{}/sendMessage".format(TOKEN)
    body = __import__("json").loads(request.content)
    assert body == {
        "chat_id": CHAT_ID,
        "text": "hello",
        "disable_web_page_preview": True,
    }


def test_message_of_exact_transport_limit_is_accepted():
    sent = {}

    def handler(request):
        sent["text"] = __import__("json").loads(request.content)["text"]
        return httpx.Response(200, json=_ok())

    result = _notifier(handler).deliver("x" * 4096)

    assert result.outcome is DeliveryOutcome.DELIVERED
    assert len(sent["text"]) == 4096


@pytest.mark.parametrize("message", ["", "   "])
def test_empty_message_is_permanent_and_not_sent(message):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=_ok())

    result = _notifier(handler).deliver(message)

    assert result.outcome is DeliveryOutcome.PERMANENT
    assert result.error_code == "telegram_invalid_message"
    assert calls == []


def test_oversized_message_is_permanent_and_not_sent():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=_ok())

    result = _notifier(handler).deliver("x" * 4097)

    assert result.outcome is DeliveryOutcome.PERMANENT
    assert result.error_code == "telegram_message_too_long"
    assert calls == []


def test_rate_limit_uses_retry_after_parameter():
    def handler(request):
        return httpx.Response(
            429,
            json={
                "ok": False,
                "error_code": 429,
                "parameters": {"retry_after": 17},
            },
        )

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.error_code == "telegram_rate_limited"
    assert result.retry_after_seconds == 17


def test_rate_limit_falls_back_to_retry_after_header():
    def handler(request):
        return httpx.Response(429, headers={"Retry-After": "23"})

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.retry_after_seconds == 23


def test_rate_limit_without_retry_hint_is_still_retryable():
    def handler(request):
        return httpx.Response(429)

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.retry_after_seconds is None


@pytest.mark.parametrize("status", [500, 502, 503, 599])
def test_server_errors_are_retryable(status):
    def handler(request):
        return httpx.Response(status)

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.error_code == "telegram_server_error"


@pytest.mark.parametrize(
    ("status", "error_code"),
    [
        (400, "telegram_bad_request"),
        (401, "telegram_unauthorized"),
        (403, "telegram_forbidden"),
        (404, "telegram_not_found"),
        (418, "telegram_client_error"),
    ],
)
def test_client_errors_are_permanent(status, error_code):
    def handler(request):
        return httpx.Response(status)

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.PERMANENT
    assert result.error_code == error_code


def test_unexpected_redirect_is_conservatively_uncertain():
    def handler(request):
        return httpx.Response(302, headers={"Location": "https://example.test"})

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.UNCERTAIN
    assert result.error_code == "telegram_invalid_response"


def test_success_with_non_json_body_is_uncertain():
    def handler(request):
        return httpx.Response(200, content=b"not json")

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.UNCERTAIN
    assert result.error_code == "telegram_invalid_response"


@pytest.mark.parametrize(
    "payload",
    [
        {"ok": False},
        {"ok": True},
        {"ok": True, "result": {}},
        {"ok": True, "result": {"message_id": 0}},
        {"ok": True, "result": {"message_id": "7"}},
        {"ok": True, "result": "unexpected"},
        ["not", "an", "object"],
    ],
)
def test_success_with_unexpected_shape_is_uncertain(payload):
    def handler(request):
        return httpx.Response(200, json=payload)

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.UNCERTAIN
    assert result.error_code == "telegram_invalid_response"


@pytest.mark.parametrize(
    "error",
    [httpx.ConnectError("refused"), httpx.ConnectTimeout("connect timed out")],
)
def test_connection_failures_before_transmission_are_retryable(error):
    def handler(request):
        raise error

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.error_code == "telegram_connect_error"


def test_pool_timeout_is_retryable():
    def handler(request):
        raise httpx.PoolTimeout("pool exhausted")

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.RETRYABLE
    assert result.error_code == "telegram_connect_error"


@pytest.mark.parametrize(
    "error", [httpx.ReadTimeout("read timed out"), httpx.WriteTimeout("write timed out")]
)
def test_timeouts_after_transmission_are_uncertain(error):
    def handler(request):
        raise error

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.UNCERTAIN
    assert result.error_code == "telegram_timeout_after_send"


def test_other_transport_failures_are_uncertain():
    def handler(request):
        raise httpx.RemoteProtocolError("connection dropped")

    result = _notifier(handler).deliver("hello")

    assert result.outcome is DeliveryOutcome.UNCERTAIN
    assert result.error_code == "telegram_transport_error"


def _connection_timeout_handler(request):
    raise httpx.ConnectTimeout("timeout")


@pytest.mark.parametrize(
    "handler",
    [
        lambda request: httpx.Response(500),
        lambda request: httpx.Response(401),
        lambda request: httpx.Response(200, content=b"not json"),
        _connection_timeout_handler,
    ],
)
def test_error_results_never_contain_the_bot_token(handler):
    result = _notifier(handler).deliver("hello")

    assert TOKEN not in (result.error_code or "")
    assert TOKEN not in str(result)
    assert TOKEN not in repr(result)


def test_explicit_timeouts_are_passed_to_every_request():
    calls = []

    class RecordingClient:
        def post(self, url, *, json, timeout):
            calls.append({"url": url, "json": json, "timeout": timeout})
            return httpx.Response(200, json=_ok())

    timeout = httpx.Timeout(connect=3.0, read=4.0, write=5.0, pool=6.0)
    notifier = TelegramNotifier(
        RecordingClient(),
        bot_token=TOKEN,
        chat_id=CHAT_ID,
        timeout=timeout,
    )

    result = notifier.deliver("hello")

    assert result.outcome is DeliveryOutcome.DELIVERED
    assert calls[0]["timeout"] is timeout


def test_default_timeout_is_explicit():
    timeout = default_timeout()

    assert timeout.connect == TELEGRAM_CONNECT_TIMEOUT_SECONDS
    assert timeout.read == TELEGRAM_READ_TIMEOUT_SECONDS
    assert TELEGRAM_CONNECT_TIMEOUT_SECONDS > 0
    assert TELEGRAM_READ_TIMEOUT_SECONDS > 0


@pytest.mark.parametrize("token", ["", "   ", None])
def test_empty_token_is_rejected(token):
    with pytest.raises(NotificationConfigurationError):
        TelegramNotifier(object(), bot_token=token, chat_id=CHAT_ID)


@pytest.mark.parametrize("chat_id", ["", "   ", None])
def test_empty_chat_id_is_rejected(chat_id):
    with pytest.raises(NotificationConfigurationError):
        TelegramNotifier(object(), bot_token=TOKEN, chat_id=chat_id)
