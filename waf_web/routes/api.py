"""HTTP and JSON API routes for RIK0SEC ML-WAF."""

from __future__ import annotations

import json
import time
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from waf_web.services import history_service, model_service
from waf_web.services.request_parser import ParseError, parse_input


api_bp = Blueprint("api", __name__, url_prefix="/api")


def success(data, status: int = 200):
    return jsonify({"ok": True, "data": data}), status


def failure(code: str, message: str, status: int = 400):
    return jsonify({"ok": False, "error": {"code": code, "message": message}}), status


def _as_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@api_bp.get("/health")
def health():
    database_path = current_app.config["DATABASE"]
    db_ok = True
    try:
        history_service.init_db(database_path)
    except Exception:
        db_ok = False

    model_loaded = model_service.is_loaded()
    model_path = Path(current_app.config["MODEL_PATH"])
    metrics_path = Path(current_app.config["METRICS_PATH"])

    status = "ok" if model_loaded and model_path.is_file() and db_ok else "degraded"
    return success(
        {
            "status": status,
            "model_loaded": model_loaded,
            "model_file_present": model_path.is_file(),
            "metrics_file_present": metrics_path.is_file(),
            "database_ok": db_ok,
            "classes": model_service.get_classes() if model_loaded else [],
            "version": "1.0.0",
        }
    )


@api_bp.post("/analyze")
def analyze():
    started = time.perf_counter()

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return failure(
            "INVALID_JSON",
            "Request body must be a JSON object.",
            400,
        )

    input_type = payload.get("mode") or payload.get("input_type")
    raw_input = (
        payload.get("input")
        if "input" in payload
        else payload.get("payload")
        if "payload" in payload
        else payload.get("raw_request")
        if "raw_request" in payload
        else payload.get("request")
    )

    if not input_type:
        input_type = "raw" if "raw_request" in payload else "payload"

    if not isinstance(input_type, str) or input_type not in {"payload", "raw"}:
        return failure(
            "INVALID_MODE",
            "Field 'mode' must be either 'payload' or 'raw'.",
            400,
        )

    if not isinstance(raw_input, str):
        return failure(
            "INVALID_INPUT",
            "Field 'input' must be a string.",
            400,
        )

    raw_input = raw_input.strip("\x00")
    if not raw_input.strip():
        return failure(
            "EMPTY_INPUT",
            "Field 'input' must not be empty.",
            400,
        )

    max_length = int(current_app.config["MAX_INPUT_LENGTH"])
    if len(raw_input) > max_length:
        return failure(
            "INPUT_TOO_LONG",
            f"Input exceeds the {max_length:,} character limit.",
            400,
        )

    try:
        parsed = parse_input(
            input_type,
            raw_input,
            max_candidates=int(current_app.config["MAX_CANDIDATES"]),
        )
        prediction = model_service.analyze_candidates(
            [candidate.as_dict() for candidate in parsed.candidates]
        )
    except ParseError as exc:
        return failure("PARSE_ERROR", str(exc), 400)
    except ValueError as exc:
        return failure("ANALYSIS_ERROR", str(exc), 400)
    except Exception:
        current_app.logger.exception("Model analysis failed")
        return failure(
            "MODEL_ERROR",
            "The trained model could not analyze this input.",
            500,
        )

    processing_time_ms = round((time.perf_counter() - started) * 1000, 3)
    timestamp = history_service.utc_now_iso()

    try:
        stored = history_service.store_analysis(
            current_app.config["DATABASE"],
            input_type=input_type,
            original_input=raw_input,
            model_input=prediction["model_input"],
            candidates=prediction["candidates"],
            metadata=parsed.metadata,
            predicted_class=prediction["predicted_class"],
            status=prediction["status"],
            processing_time_ms=processing_time_ms,
            analysis_timestamp=timestamp,
        )
    except Exception:
        current_app.logger.exception("Failed to persist analysis history")
        return failure(
            "HISTORY_ERROR",
            "The analysis completed but could not be saved to history.",
            500,
        )

    data = {
        "id": stored["id"],
        "input_type": input_type,
        "classification_status": prediction["status"],
        "status": prediction["status"],
        "predicted_class": prediction["predicted_class"],
        "predicted_label": prediction["predicted_label"],
        "original_input": raw_input,
        "model_input": prediction["model_input"],
        "decisive_source": prediction["decisive_source"],
        "candidates": prediction["candidates"],
        "detected_classes": prediction["detected_classes"],
        "analysis_timestamp": timestamp,
        "processing_time_ms": processing_time_ms,
        "request_meta": parsed.metadata,
        "model": {
            "name": "LinearSVC",
            "feature_extraction": "Character-level TF-IDF",
            "probabilities_available": False,
            "note": (
                "Prediction produced by the pre-trained scikit-learn pipeline. "
                "LinearSVC does not provide calibrated probabilities, so no "
                "confidence percentage is reported."
            ),
        },
    }
    return success(data, 201)


@api_bp.get("/history")
def history():
    page = _as_int(request.args.get("page", 1), 1)
    per_page = _as_int(
        request.args.get("per_page", current_app.config["HISTORY_PER_PAGE"]),
        current_app.config["HISTORY_PER_PAGE"],
    )
    if page < 1 or per_page < 1:
        return failure(
            "INVALID_PAGINATION",
            "Pagination values must be positive integers.",
            400,
        )

    status = request.args.get("status", "")
    attack_class = request.args.get("class", request.args.get("attack_class", ""))

    try:
        result = history_service.search_history(
            current_app.config["DATABASE"],
            page=page,
            per_page=per_page,
            max_per_page=current_app.config["HISTORY_MAX_PER_PAGE"],
            query=request.args.get("q", ""),
            status=status,
            attack_class=attack_class,
        )
    except ValueError as exc:
        return failure("INVALID_FILTER", str(exc), 400)
    except Exception:
        current_app.logger.exception("Failed to read history")
        return failure("HISTORY_ERROR", "Could not read analysis history.", 500)

    return success(result)


@api_bp.get("/history/<int:analysis_id>")
def history_detail(analysis_id: int):
    try:
        result = history_service.get_analysis(
            current_app.config["DATABASE"], analysis_id
        )
    except Exception:
        current_app.logger.exception("Failed to read history detail")
        return failure("HISTORY_ERROR", "Could not read the analysis.", 500)

    if not result:
        return failure("NOT_FOUND", "Analysis record not found.", 404)
    return success(result)


@api_bp.get("/stats")
def stats():
    try:
        result = history_service.get_stats(
            current_app.config["DATABASE"],
            activity_days=int(current_app.config["ACTIVITY_DAYS"]),
        )
    except Exception:
        current_app.logger.exception("Failed to compute statistics")
        return failure("STATS_ERROR", "Could not compute statistics.", 500)

    result["recent_limit"] = int(current_app.config["RECENT_LIMIT"])
    return success(result)


@api_bp.get("/metrics")
def metrics():
    metrics_path = Path(current_app.config["METRICS_PATH"])
    try:
        raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return failure(
            "METRICS_NOT_FOUND",
            "model_metrics.json was not found.",
            404,
        )
    except (OSError, ValueError):
        current_app.logger.exception("Failed to read model metrics")
        return failure(
            "METRICS_ERROR",
            "model_metrics.json could not be read.",
            500,
        )

    classes = raw.get("classes", model_service.get_classes())
    class_details = [
        {
            "id": name,
            "label": model_service.CLASS_LABELS.get(name, name),
            "short": model_service.CLASS_SHORT_LABELS.get(name, name),
        }
        for name in classes
    ]

    data = {
        "model": raw.get("model", "LinearSVC"),
        "feature_extraction": raw.get("feature_extraction", "Character-level TF-IDF"),
        "accuracy": raw.get("accuracy"),
        "precision_macro": raw.get("precision_macro"),
        "recall_macro": raw.get("recall_macro"),
        "f1_macro": raw.get("f1_macro"),
        "training_time_seconds": raw.get("training_time_seconds"),
        "random_state": raw.get("random_state"),
        "classes": classes,
        "class_details": class_details,
        "model_info": model_service.get_model_info(),
        "detailed_evaluation_available": bool(
            raw.get("per_class") or raw.get("confusion_matrix")
        ),
        "metrics_source": "models/model_metrics.json",
    }
    return success(data)
