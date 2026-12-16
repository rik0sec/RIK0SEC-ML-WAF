"""API integration tests against the real model and a temporary SQLite database."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from config import Config


def post_analysis(client, mode: str, value: str):
    return client.post("/api/analyze", json={"mode": mode, "input": value})


def test_health_reports_loaded_model_and_database(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.get_json()
    assert body["ok"] is True
    assert body["data"]["status"] == "ok"
    assert body["data"]["model_loaded"] is True
    assert body["data"]["model_file_present"] is True
    assert body["data"]["database_ok"] is True
    assert set(body["data"]["classes"]) == {
        "valid",
        "sqli",
        "xss",
        "cmdi",
        "path-traversal",
    }


def test_metrics_endpoint_reads_actual_metrics_file(client):
    response = client.get("/api/metrics")
    assert response.status_code == 200
    data = response.get_json()["data"]

    metrics = json.loads(Path(Config.METRICS_PATH).read_text(encoding="utf-8"))
    assert data["accuracy"] == metrics["accuracy"]
    assert data["precision_macro"] == metrics["precision_macro"]
    assert data["recall_macro"] == metrics["recall_macro"]
    assert data["f1_macro"] == metrics["f1_macro"]
    assert data["training_time_seconds"] == metrics["training_time_seconds"]
    assert data["detailed_evaluation_available"] is False
    assert data["model_info"]["classifier"] == "LinearSVC"


def test_empty_dashboard_stats_are_real_zeros(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.get_json()["data"]

    assert data["total"] == 0
    assert data["valid"] == 0
    assert data["malicious"] == 0
    assert data["detection_rate"] == 0.0
    assert data["class_counts"] == {
        "valid": 0,
        "sqli": 0,
        "xss": 0,
        "cmdi": 0,
        "path-traversal": 0,
    }
    assert len(data["daily_activity"]) == 14
    assert all(day["total"] == 0 for day in data["daily_activity"])


def test_valid_payload_is_persisted_and_retrievable(client):
    response = post_analysis(client, "payload", "id=10")
    assert response.status_code == 201
    body = response.get_json()
    assert body["ok"] is True
    data = body["data"]
    assert data["status"] == "VALID"
    assert data["predicted_class"] == "valid"
    assert data["classification_status"] == "VALID"
    assert data["original_input"] == "id=10"
    assert data["model_input"] == "id=10"
    assert isinstance(data["id"], int)
    assert data["processing_time_ms"] >= 0
    assert data["model"]["probabilities_available"] is False
    assert "probability" not in data

    history = client.get("/api/history").get_json()["data"]
    assert history["pagination"]["total"] == 1
    assert history["items"][0]["id"] == data["id"]
    assert history["items"][0]["status"] == "VALID"

    detail = client.get(f"/api/history/{data['id']}").get_json()["data"]
    assert detail["id"] == data["id"]
    assert detail["candidates"][0]["source"] == "payload"
    assert detail["candidates"][0]["predicted_class"] == "valid"


@pytest.mark.parametrize(
    ("payload", "expected_class"),
    [
        ("id=1 OR 1=1", "sqli"),
        ("1' UNION SELECT username,password FROM users--", "sqli"),
        ("<script>alert('XSS')</script>", "xss"),
        ("../../etc/passwd", "path-traversal"),
        ("; cat /etc/passwd", "cmdi"),
    ],
)
def test_malicious_payloads_are_classified_and_stored(
    client, payload, expected_class
):
    response = post_analysis(client, "payload", payload)
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["status"] == "MALICIOUS"
    assert data["predicted_class"] == expected_class
    assert data["candidates"][0]["status"] == "MALICIOUS"


def test_raw_http_request_query_is_analyzed(client):
    raw = "GET /index.php?id=1%20OR%201=1 HTTP/1.1\nHost: example.local\n\n"
    response = post_analysis(client, "raw", raw)
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["status"] == "MALICIOUS"
    assert data["predicted_class"] == "sqli"
    assert data["input_type"] == "raw"
    assert data["request_meta"]["headers_used_as_features"] is False
    assert any(
        candidate["source"] == "query:id" and candidate["input"] == "1 or 1=1"
        for candidate in data["candidates"]
    )
    assert any(
        candidate["source"] == "request-path" and candidate["predicted_class"] == "valid"
        for candidate in data["candidates"]
    )


def test_raw_json_body_is_analyzed(client):
    raw = (
        "POST /api/comments HTTP/1.1\n"
        "Host: example.local\n"
        "Content-Type: application/json\n"
        "\n"
        '{"author":"guest","comment":"<img src=x onerror=alert(1)>"}'
    )
    response = post_analysis(client, "raw", raw)
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["status"] == "MALICIOUS"
    assert data["predicted_class"] == "xss"
    assert data["request_meta"]["body_kind"] == "json"


def test_history_statistics_are_derived_from_database(client):
    assert post_analysis(client, "payload", "id=10").status_code == 201
    assert post_analysis(client, "payload", "id=1 OR 1=1").status_code == 201
    assert post_analysis(client, "payload", "<script>alert(1)</script>").status_code == 201

    stats = client.get("/api/stats").get_json()["data"]
    assert stats["total"] == 3
    assert stats["valid"] == 1
    assert stats["malicious"] == 2
    assert stats["class_counts"]["sqli"] == 1
    assert stats["class_counts"]["xss"] == 1
    assert stats["attack_counts"]["sqli"] == 1
    assert stats["detection_rate"] == pytest.approx(66.67, abs=0.01)
    assert stats["daily_activity"][-1]["total"] == 3
    assert stats["daily_activity"][-1]["malicious"] == 2


def test_history_filters_search_status_and_class(client):
    post_analysis(client, "payload", "id=10")
    post_analysis(client, "payload", "id=1 OR 1=1")
    post_analysis(client, "payload", "<script>alert(1)</script>")

    valid_only = client.get("/api/history?status=VALID").get_json()["data"]
    assert valid_only["pagination"]["total"] == 1
    assert valid_only["items"][0]["predicted_class"] == "valid"

    malicious_only = client.get("/api/history?status=MALICIOUS").get_json()["data"]
    assert malicious_only["pagination"]["total"] == 2

    sqli_only = client.get("/api/history?class=sqli").get_json()["data"]
    assert sqli_only["pagination"]["total"] == 1
    assert sqli_only["items"][0]["predicted_class"] == "sqli"

    searched = client.get("/api/history?q=script").get_json()["data"]
    assert searched["pagination"]["total"] == 1
    assert searched["items"][0]["predicted_class"] == "xss"


def test_history_pagination(client):
    for index in range(5):
        response = post_analysis(client, "payload", f"id={index}")
        assert response.status_code == 201

    page_one = client.get("/api/history?page=1&per_page=2").get_json()["data"]
    page_three = client.get("/api/history?page=3&per_page=2").get_json()["data"]

    assert page_one["pagination"]["total"] == 5
    assert page_one["pagination"]["pages"] == 3
    assert len(page_one["items"]) == 2
    assert page_one["pagination"]["has_next"] is True
    assert len(page_three["items"]) == 1
    assert page_three["pagination"]["has_next"] is False


def test_history_detail_not_found(client):
    response = client.get("/api/history/99999")
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "NOT_FOUND"


def test_invalid_json_is_rejected(client):
    response = client.post("/api/analyze", data="not-json", content_type="text/plain")
    assert response.status_code == 400
    assert response.get_json()["ok"] is False
    assert response.get_json()["error"]["code"] == "INVALID_JSON"


@pytest.mark.parametrize(
    ("payload", "expected_code"),
    [
        ({}, "INVALID_INPUT"),
        ({"mode": "payload"}, "INVALID_INPUT"),
        ({"mode": "payload", "input": ""}, "EMPTY_INPUT"),
        ({"mode": "payload", "input": "   "}, "EMPTY_INPUT"),
        ({"mode": "xml", "input": "id=1"}, "INVALID_MODE"),
        ({"mode": "payload", "input": 123}, "INVALID_INPUT"),
    ],
)
def test_input_validation(client, payload, expected_code):
    response = client.post("/api/analyze", json=payload)
    assert response.status_code == 400
    body = response.get_json()
    assert body["ok"] is False
    assert body["error"]["code"] == expected_code


def test_overlong_input_is_rejected(client):
    max_length = client.application.config["MAX_INPUT_LENGTH"]
    response = post_analysis(client, "payload", "a" * (max_length + 1))
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "INPUT_TOO_LONG"


def test_oversized_http_body_is_rejected(client):
    oversized = b'{"mode":"payload","input":"' + (b"a" * 300000) + b'"}'
    response = client.post("/api/analyze", data=oversized, content_type="application/json")
    assert response.status_code == 413
    assert response.get_json()["error"]["code"] == "REQUEST_TOO_LARGE"


def test_malformed_raw_http_is_handled_safely(client):
    response = post_analysis(client, "raw", "this is not an HTTP request")
    assert response.status_code == 400
    body = response.get_json()
    assert body["ok"] is False
    assert body["error"]["code"] == "PARSE_ERROR"


def test_invalid_history_filters_are_rejected(client):
    status_response = client.get("/api/history?status=UNKNOWN")
    class_response = client.get("/api/history?class=unknown")
    assert status_response.status_code == 400
    assert status_response.get_json()["error"]["code"] == "INVALID_FILTER"
    assert class_response.status_code == 400


def test_unknown_api_route_returns_json_404(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["ok"] is False


def test_method_not_allowed_returns_json_405(client):
    response = client.get("/api/analyze")
    assert response.status_code == 405
    assert response.get_json()["error"]["code"] == "METHOD_NOT_ALLOWED"


@pytest.mark.parametrize(
    "path",
    ["/", "/analyzer", "/history", "/performance", "/about"],
)
def test_application_pages_render(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert b"RIK0SEC" in response.data


def test_unknown_page_renders_html_404(client):
    response = client.get("/missing-page")
    assert response.status_code == 404
    assert b"Page not found" in response.data
