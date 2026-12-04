import urllib.error

import pytest

from dashboard import assistant


def _http_error(code):
    return urllib.error.HTTPError(
        url="https://generativelanguage.googleapis.com/test",
        code=code,
        msg="test error",
        hdrs=None,
        fp=None,
    )


def test_gemini_35_flash_lite_is_primary_model(monkeypatch):
    monkeypatch.setattr(assistant, "GOOGLE_AI_MODEL", "gemini-3.5-flash-lite")

    assert assistant._gemini_models() == [
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-flash-lite-latest",
    ]


def test_gemini_quota_error_tries_next_model(monkeypatch):
    calls = []

    def fake_once(model, question, lang_name, scan_context):
        calls.append(model)
        if model == "gemini-3.5-flash-lite":
            raise _http_error(429)
        return "fallback answer"

    monkeypatch.setattr(assistant, "GOOGLE_AI_MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setattr(assistant, "_gemini_once", fake_once)

    assert assistant._gemini_answer("What is XSS?", "en", None) == "fallback answer"
    assert calls == ["gemini-3.5-flash-lite", "gemini-3.1-flash-lite"]


def test_gemini_quota_error_after_all_models(monkeypatch):
    calls = []

    def fake_once(model, question, lang_name, scan_context):
        calls.append(model)
        raise _http_error(429)

    monkeypatch.setattr(assistant, "GOOGLE_AI_MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setattr(assistant, "_gemini_once", fake_once)

    with pytest.raises(RuntimeError, match="quota exceeded for all configured models"):
        assistant._gemini_answer("What is XSS?", "en", None)

    assert calls == [
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-flash-lite-latest",
    ]
