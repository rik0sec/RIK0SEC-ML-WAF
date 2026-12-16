"""Tests for safe HTTP request parsing and training-consistent normalization."""

from __future__ import annotations

import pytest

from waf_web.services.request_parser import (
    ParseError,
    clean_pattern,
    parse_input,
    parse_payload,
    parse_raw_http,
)


def test_clean_pattern_matches_training_normalization():
    assert clean_pattern("%3Cscript%3Ealert(1)%3C%2Fscript%3E") == "<script>alert(1)</script>"
    assert clean_pattern("id=1+OR+1%3D1") == "id=1 or 1=1"
    assert clean_pattern("  LINE ONE\nLINE TWO  ") == "line one line two"
    assert clean_pattern("A   B\tC") == "a b c"


def test_payload_is_classified_directly_after_normalization():
    result = parse_payload("id=1 OR 1=1")
    assert result.input_type == "payload"
    assert len(result.candidates) == 1
    assert result.candidates[0].source == "payload"
    assert result.candidates[0].text == "id=1 or 1=1"


def test_empty_payload_is_rejected():
    with pytest.raises(ParseError):
        parse_payload("   \n  ")


def test_raw_http_query_values_are_extracted():
    raw = "GET /index.php?id=1%20OR%201=1&page=2 HTTP/1.1\nHost: example.local\n\n"
    result = parse_raw_http(raw)

    texts = [candidate.text for candidate in result.candidates]
    sources = [candidate.source for candidate in result.candidates]

    assert "query:id" in sources
    assert "1 or 1=1" in texts
    assert result.metadata["method"] == "GET"
    assert result.metadata["path"] == "/index.php"
    assert result.metadata["query_parameter_count"] == 2
    assert result.metadata["headers_used_as_features"] is False


def test_headers_are_not_used_as_model_features():
    raw = (
        "GET /search?q=hello HTTP/1.1\n"
        "Host: headers-must-not-be-a-feature.local\n"
        "User-Agent: <script>alert('header')</script>\n\n"
    )
    result = parse_raw_http(raw)
    joined = "\n".join(candidate.text for candidate in result.candidates)
    assert "headers-must-not-be-a-feature" not in joined
    assert "user-agent" not in joined
    assert "q=hello" in joined


def test_urlencoded_body_values_are_extracted():
    raw = (
        "POST /login HTTP/1.1\n"
        "Host: example.local\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "\n"
        "username=admin&password=%27+OR+%271%27%3D%271"
    )
    result = parse_raw_http(raw)
    texts = [candidate.text for candidate in result.candidates]
    sources = [candidate.source for candidate in result.candidates]

    assert result.metadata["body_kind"] == "form"
    assert "body:password" in sources
    assert "' or '1'='1" in texts


def test_json_body_leaves_are_extracted():
    raw = (
        "POST /api/comments HTTP/1.1\n"
        "Host: example.local\n"
        "Content-Type: application/json\n"
        "\n"
        '{"author":"guest","comment":"<img src=x onerror=alert(1)>","meta":{"draft":false,"n":2}}'
    )
    result = parse_raw_http(raw)
    texts = [candidate.text for candidate in result.candidates]
    sources = [candidate.source for candidate in result.candidates]

    assert result.metadata["body_kind"] == "json"
    assert "body:comment" in sources
    assert "<img src=x onerror=alert(1)>" in texts
    assert "body:meta.draft" in sources
    assert "false" in texts
    assert "body:meta.n" in sources
    assert "2" in texts


def test_path_traversal_target_is_extracted():
    result = parse_raw_http("GET /download?file=../../etc/passwd HTTP/1.1\n\n")
    assert any(candidate.text == "../../etc/passwd" for candidate in result.candidates)


def test_request_target_only_line_is_accepted():
    result = parse_raw_http("/search?q=<script>alert(1)</script>")
    assert result.input_type == "raw"
    assert any("script" in candidate.text for candidate in result.candidates)


def test_malformed_http_is_rejected_without_crashing():
    with pytest.raises(ParseError):
        parse_raw_http("this is not an HTTP request")
    with pytest.raises(ParseError):
        parse_raw_http("GET /index.php NOTHTTP/1.1\n\n")
    with pytest.raises(ParseError):
        parse_raw_http("")


def test_unknown_input_type_is_rejected():
    with pytest.raises(ParseError):
        parse_input("xml", "value")


def test_candidate_limit_is_respected():
    query = "&".join(f"p{i}=value{i}" for i in range(80))
    result = parse_raw_http(f"GET /many?{query} HTTP/1.1\n\n", max_candidates=10)
    assert len(result.candidates) <= 10
