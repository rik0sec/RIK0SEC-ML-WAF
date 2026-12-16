"""Tests for the real trained model artifact."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from config import Config
from waf_web.services import model_service
from waf_web.services.request_parser import clean_pattern


MODEL_PATH = Path(Config.MODEL_PATH)
METRICS_PATH = Path(Config.METRICS_PATH)


def test_model_and_metrics_files_exist():
    assert MODEL_PATH.is_file(), f"Missing trained model at {MODEL_PATH}"
    assert METRICS_PATH.is_file(), f"Missing metrics at {METRICS_PATH}"


def test_model_loads_with_expected_pipeline():
    pipeline = model_service.load_model()
    assert pipeline is not None
    assert "tfidf" in pipeline.named_steps
    assert "classifier" in pipeline.named_steps
    assert type(pipeline.named_steps["classifier"]).__name__ == "LinearSVC"
    assert pipeline.named_steps["tfidf"].analyzer == "char"
    assert tuple(pipeline.named_steps["tfidf"].ngram_range) == (1, 3)
    assert set(model_service.get_classes()) == {
        "valid",
        "sqli",
        "xss",
        "cmdi",
        "path-traversal",
    }


def test_model_info_is_introspected():
    info = model_service.get_model_info()
    assert info["classifier"] == "LinearSVC"
    assert info["tfidf"]["analyzer"] == "char"
    assert info["tfidf"]["ngram_range"] == [1, 3]
    assert info["tfidf"]["max_features"] == 100000
    assert info["tfidf"]["min_df"] == 2


def test_metrics_file_contains_real_evaluation_values():
    metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    assert metrics["model"] == "LinearSVC"
    assert metrics["feature_extraction"] == "Character-level TF-IDF"
    assert 0.99 <= metrics["accuracy"] <= 1.0
    assert 0.99 <= metrics["f1_macro"] <= 1.0
    assert metrics["training_time_seconds"] > 0


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("id=10", "valid"),
        ("id=1 OR 1=1", "sqli"),
        ("<script>alert('XSS')</script>", "xss"),
        ("../../etc/passwd", "path-traversal"),
        ("; cat /etc/passwd", "cmdi"),
    ],
)
def test_known_samples_are_classified(payload, expected):
    prediction = model_service.predict_texts([clean_pattern(payload)])[0]
    assert prediction == expected


def test_aggregation_marks_any_malicious_candidate_as_malicious():
    result = model_service.analyze_candidates(
        [
            {"source": "path", "text": "/index.php"},
            {"source": "query:id", "text": "1 or 1=1"},
        ]
    )
    assert result["status"] == "MALICIOUS"
    assert result["predicted_class"] == "sqli"
    assert result["model_input"] == "1 or 1=1"
    assert result["candidates"][0]["status"] == "VALID"
    assert result["candidates"][1]["status"] == "MALICIOUS"
