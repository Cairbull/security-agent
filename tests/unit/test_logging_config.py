import logging

from security_agent.logging_config import configure_notify_logging


def test_configure_notify_logging_suppresses_http_client_loggers(monkeypatch):
    calls = []

    def fake_basic_config(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(logging, "basicConfig", fake_basic_config)
    httpx_logger = logging.getLogger("httpx")
    httpcore_logger = logging.getLogger("httpcore")
    original_httpx = httpx_logger.level
    original_httpcore = httpcore_logger.level
    try:
        configure_notify_logging("DEBUG")

        assert calls == [
            {
                "level": "DEBUG",
                "format": "%(asctime)s %(levelname)s %(name)s: %(message)s",
            }
        ]
        assert httpx_logger.level == logging.WARNING
        assert httpcore_logger.level == logging.WARNING
        assert httpx_logger.getEffectiveLevel() == logging.WARNING
        assert httpcore_logger.getEffectiveLevel() == logging.WARNING
    finally:
        httpx_logger.setLevel(original_httpx)
        httpcore_logger.setLevel(original_httpcore)
