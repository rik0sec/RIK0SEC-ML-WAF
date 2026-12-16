"""Reusable access to the trained RIK0SEC ML-WAF model.

The scikit-learn pipeline is loaded once when the Flask application starts and
then reused for every prediction. No retraining or model mutation happens here.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Iterable, Sequence

import joblib

from config import Config


MODEL_CLASSES: tuple[str, ...] = ("valid", "sqli", "xss", "cmdi", "path-traversal")

CLASS_LABELS: dict[str, str] = {
    "valid": "Valid Request",
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting",
    "cmdi": "Command Injection",
    "path-traversal": "Path Traversal",
}

CLASS_SHORT_LABELS: dict[str, str] = {
    "valid": "VALID",
    "sqli": "SQLi",
    "xss": "XSS",
    "cmdi": "CMDi",
    "path-traversal": "PATH",
}

_CONTROL_CHAR_TABLE = str.maketrans({"\x00": ""})

_model_lock = threading.RLock()
_model = None
_model_path: str | None = None


def load_model(path: str | None = None, force: bool = False):
    """Load and cache the joblib pipeline.

    Args:
        path: Optional override for the model artifact path.
        force: Reload even if a model is already cached.

    Returns:
        The loaded scikit-learn Pipeline.
    """

    global _model, _model_path

    resolved = str(Path(path or Config.MODEL_PATH).expanduser().resolve())
    with _model_lock:
        if _model is not None and _model_path == resolved and not force:
            return _model

        artifact = Path(resolved)
        if not artifact.is_file():
            raise FileNotFoundError(f"Model artifact not found: {artifact}")

        pipeline = joblib.load(artifact)
        if not hasattr(pipeline, "predict"):
            raise TypeError("Loaded artifact is not a scikit-learn estimator/pipeline.")
        if not hasattr(pipeline, "classes_"):
            raise TypeError("Loaded pipeline does not expose classes_.")

        _model = pipeline
        _model_path = resolved
        return _model


def get_model():
    """Return the cached model, loading it on first use if necessary."""

    with _model_lock:
        if _model is None:
            return load_model()
        return _model


def is_loaded() -> bool:
    with _model_lock:
        return _model is not None


def get_classes() -> list[str]:
    return [str(c) for c in get_model().classes_]


def _as_clean_text(value) -> str:
    text = "" if value is None else str(value)
    return text.translate(_CONTROL_CHAR_TABLE).strip()


def _decision_scores(texts: Sequence[str]):
    """Return an optional 2-D decision score matrix for multiclass LinearSVC."""

    model = get_model()
    if not hasattr(model, "decision_function"):
        return None

    try:
        scores = model.decision_function(list(texts))
    except Exception:
        return None

    if scores is None:
        return None

    # Binary estimators return shape (n,), but this model is multiclass.
    if getattr(scores, "ndim", 1) == 1:
        return scores.reshape(-1, 1)

    return scores


def analyze_candidates(candidates: Iterable[dict]) -> dict:
    """Predict a list of extracted model inputs and aggregate the result.

    Each candidate must contain ``source`` and ``text`` keys. The actual model
    input is the candidate text exactly as supplied (already normalized by the
    request parser). LinearSVC scores are used only to pick the most likely
    attack category when candidates disagree; they are never presented as
    probabilities.
    """

    prepared: list[dict] = []
    texts: list[str] = []
    for candidate in candidates:
        text = _as_clean_text(candidate.get("text", ""))
        if not text:
            continue
        prepared.append({"source": str(candidate.get("source", "payload")), "text": text})
        texts.append(text)

    if not prepared:
        raise ValueError("No model input could be extracted from the supplied input.")

    model = get_model()
    predictions = [str(value) for value in model.predict(texts)]
    classes = [str(value) for value in model.classes_]

    result_candidates = [
        {
            "source": item["source"],
            "input": item["text"],
            "predicted_class": prediction,
            "predicted_label": CLASS_LABELS.get(prediction, prediction),
            "status": "VALID" if prediction == "valid" else "MALICIOUS",
        }
        for item, prediction in zip(prepared, predictions)
    ]

    malicious = [
        (index, prediction)
        for index, prediction in enumerate(predictions)
        if prediction != "valid"
    ]

    decisive_index = 0
    predicted_class = "valid"

    if malicious:
        attack_predictions = [prediction for _, prediction in malicious]
        unique_classes = list(dict.fromkeys(attack_predictions))

        if len(unique_classes) == 1:
            predicted_class = unique_classes[0]
        else:
            # Use one-vs-rest decision scores only to break ties between attack
            # categories. They are not calibrated probabilities.
            scores = _decision_scores([prepared[i]["text"] for i, _ in malicious])
            class_totals = {name: float("-inf") for name in unique_classes}
            class_indices = {name: [] for name in unique_classes}

            if scores is not None and len(classes) == scores.shape[1]:
                class_positions = {name: pos for pos, name in enumerate(classes)}
                for row, (_, prediction) in enumerate(malicious):
                    position = class_positions.get(prediction)
                    if position is None or row >= scores.shape[0]:
                        continue
                    value = float(scores[row][position])
                    class_totals[prediction] = max(class_totals[prediction], value)
                    class_indices[prediction].append((value, malicious[row][0]))

            available = {
                name: value for name, value in class_totals.items() if value != float("-inf")
            }
            if available:
                predicted_class = max(available, key=available.get)
            else:
                predicted_class = attack_predictions[0]

            matching = class_indices.get(predicted_class, [])
            if matching:
                decisive_index = max(matching, key=lambda item: item[0])[1]

        if predicted_class == "valid":
            predicted_class = malicious[0][1]
            decisive_index = malicious[0][0]
        else:
            matching_indices = [i for i, prediction in malicious if prediction == predicted_class]
            if matching_indices and decisive_index not in matching_indices:
                decisive_index = matching_indices[0]
    else:
        decisive_index = 0

    status = "VALID" if predicted_class == "valid" else "MALICIOUS"

    return {
        "status": status,
        "predicted_class": predicted_class,
        "predicted_label": CLASS_LABELS.get(predicted_class, predicted_class),
        "model_input": prepared[decisive_index]["text"],
        "decisive_source": prepared[decisive_index]["source"],
        "candidates": result_candidates,
        "detected_classes": sorted({p for p in predictions if p != "valid"}),
    }


def predict_texts(texts: Sequence[str]) -> list[str]:
    """Predict raw model inputs without aggregation (used by model tests)."""

    model = get_model()
    return [str(value) for value in model.predict(list(texts))]


def get_model_info() -> dict:
    """Introspect the loaded pipeline for the performance/about pages."""

    pipeline = get_model()
    info: dict = {
        "model_name": type(pipeline).__name__,
        "classes": get_classes(),
        "class_labels": CLASS_LABELS,
    }

    steps = getattr(pipeline, "named_steps", {})
    vectorizer = steps.get("tfidf")
    classifier = steps.get("classifier")

    if vectorizer is not None:
        info["feature_extraction"] = "Character-level TF-IDF"
        info["tfidf"] = {
            "analyzer": getattr(vectorizer, "analyzer", None),
            "ngram_range": list(getattr(vectorizer, "ngram_range", [])),
            "max_features": getattr(vectorizer, "max_features", None),
            "min_df": getattr(vectorizer, "min_df", None),
            "sublinear_tf": getattr(vectorizer, "sublinear_tf", None),
            "lowercase": getattr(vectorizer, "lowercase", None),
        }

    if classifier is not None:
        info["classifier"] = type(classifier).__name__
        info["class_weight"] = getattr(classifier, "class_weight", None)
        info["random_state"] = getattr(classifier, "random_state", None)

    return info
