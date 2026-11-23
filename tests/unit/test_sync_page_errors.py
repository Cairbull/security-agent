from security_agent.sync.page_errors import cursor_fingerprint, make_page_error_key


def test_null_cursor_fingerprint_is_deterministic_and_distinct():
    assert cursor_fingerprint(None) == cursor_fingerprint(None)
    assert cursor_fingerprint(None) != cursor_fingerprint("")


def test_page_error_key_binds_session_phase_window_and_cursor():
    base = make_page_error_key("session", "initial_history", 0, None)

    assert len(base) == 64
    assert base != make_page_error_key("other", "initial_history", 0, None)
    assert base != make_page_error_key("session", "initial_catchup", 0, None)
    assert base != make_page_error_key("session", "initial_history", 1, None)
    assert base != make_page_error_key("session", "initial_history", 0, "cursor")


def test_page_error_key_has_a_stable_persisted_hash_vector():
    assert make_page_error_key(
        "session-42", "initial_history", 3, "cursor-α"
    ) == "53d1ddb2bbca13fce4518a9bf0cf3d656346aa90daa09c97419bca4f4410a04b"
