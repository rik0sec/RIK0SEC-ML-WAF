"""SQLite persistence for analysis history and dashboard statistics."""

from __future__ import annotations

import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    input_type TEXT NOT NULL CHECK (input_type IN ('payload', 'raw')),
    original_input TEXT NOT NULL,
    model_input TEXT NOT NULL,
    candidates_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    predicted_class TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('VALID', 'MALICIOUS')),
    analysis_timestamp TEXT NOT NULL,
    processing_time_ms REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_analyses_timestamp
    ON analyses (analysis_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_class
    ON analyses (predicted_class);
CREATE INDEX IF NOT EXISTS idx_analyses_status
    ON analyses (status);
"""

CLASS_ORDER = ("valid", "sqli", "xss", "cmdi", "path-traversal")
ATTACK_CLASSES = ("sqli", "xss", "cmdi", "path-traversal")
STATUS_VALUES = ("VALID", "MALICIOUS")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


def _connect(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(database_path: str) -> None:
    """Create the history database and schema if needed."""

    if database_path != ":memory:":
        Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    connection = _connect(database_path)
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(SCHEMA)
        connection.commit()
    finally:
        connection.close()


def store_analysis(
    database_path: str,
    *,
    input_type: str,
    original_input: str,
    model_input: str,
    candidates: list[dict],
    metadata: dict,
    predicted_class: str,
    status: str,
    processing_time_ms: float,
    analysis_timestamp: str | None = None,
) -> dict:
    """Insert an analysis and return the stored row as a dictionary."""

    timestamp = analysis_timestamp or utc_now_iso()
    connection = _connect(database_path)
    try:
        cursor = connection.execute(
            """
            INSERT INTO analyses (
                input_type, original_input, model_input, candidates_json,
                metadata_json, predicted_class, status, analysis_timestamp,
                processing_time_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                input_type,
                original_input,
                model_input,
                json.dumps(candidates, ensure_ascii=False),
                json.dumps(metadata, ensure_ascii=False),
                predicted_class,
                status,
                timestamp,
                round(float(processing_time_ms), 3),
            ),
        )
        connection.commit()
        row = connection.execute(
            "SELECT * FROM analyses WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
    finally:
        connection.close()

    return _row_to_detail(row)


def _row_to_summary(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "input_type": row["input_type"],
        "original_input": row["original_input"],
        "model_input": row["model_input"],
        "predicted_class": row["predicted_class"],
        "status": row["status"],
        "analysis_timestamp": row["analysis_timestamp"],
        "processing_time_ms": row["processing_time_ms"],
    }


def _row_to_detail(row: sqlite3.Row) -> dict:
    if row is None:
        return {}
    data = _row_to_summary(row)
    try:
        data["candidates"] = json.loads(row["candidates_json"] or "[]")
    except (TypeError, ValueError):
        data["candidates"] = []
    try:
        data["metadata"] = json.loads(row["metadata_json"] or "{}")
    except (TypeError, ValueError):
        data["metadata"] = {}
    return data


def get_analysis(database_path: str, analysis_id: int) -> dict | None:
    connection = _connect(database_path)
    try:
        row = connection.execute(
            "SELECT * FROM analyses WHERE id = ?", (int(analysis_id),)
        ).fetchone()
    finally:
        connection.close()
    return _row_to_detail(row) if row is not None else None


def search_history(
    database_path: str,
    *,
    page: int = 1,
    per_page: int = 12,
    max_per_page: int = 100,
    query: str = "",
    status: str = "",
    attack_class: str = "",
) -> dict:
    """Search history with parameterized SQL and return pagination metadata."""

    page = max(1, int(page))
    per_page = max(1, min(int(per_page), int(max_per_page)))

    where: list[str] = []
    parameters: list[Any] = []

    search = (query or "").strip()
    if search:
        wildcard = f"%{search}%"
        where.append(
            "(original_input LIKE ? COLLATE NOCASE "
            "OR model_input LIKE ? COLLATE NOCASE "
            "OR predicted_class LIKE ? COLLATE NOCASE)"
        )
        parameters.extend([wildcard, wildcard, wildcard])

    normalized_status = (status or "").strip().upper()
    if normalized_status:
        if normalized_status not in STATUS_VALUES:
            raise ValueError("Status filter must be VALID or MALICIOUS.")
        if normalized_status == "VALID":
            where.append("predicted_class = ?")
            parameters.append("valid")
        else:
            where.append("predicted_class <> ?")
            parameters.append("valid")

    normalized_class = (attack_class or "").strip().lower()
    if normalized_class:
        if normalized_class not in CLASS_ORDER:
            raise ValueError("Unknown attack class filter.")
        where.append("predicted_class = ?")
        parameters.append(normalized_class)

    where_sql = f"WHERE {' AND '.join(where)}" if where else ""

    connection = _connect(database_path)
    try:
        total = connection.execute(
            f"SELECT COUNT(*) AS count FROM analyses {where_sql}", parameters
        ).fetchone()["count"]
        pages = max(1, (total + per_page - 1) // per_page) if total else 0
        if pages and page > pages:
            page = pages
        offset = (page - 1) * per_page
        rows = connection.execute(
            f"""
            SELECT * FROM analyses
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*parameters, per_page, offset],
        ).fetchall()
    finally:
        connection.close()

    return {
        "items": [_row_to_summary(row) for row in rows],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": pages,
            "has_prev": page > 1,
            "has_next": page < pages,
        },
        "filters": {
            "q": search,
            "status": normalized_status,
            "class": normalized_class,
        },
    }


def _date_label(day: date) -> str:
    return day.strftime("%b %d").replace(" 0", " ")


def get_stats(database_path: str, activity_days: int = 14) -> dict:
    """Return dashboard statistics computed entirely from stored history."""

    days = max(1, min(int(activity_days), 90))
    today = utc_today()
    start_day = today - timedelta(days=days - 1)

    connection = _connect(database_path)
    try:
        class_rows = connection.execute(
            "SELECT predicted_class, COUNT(*) AS count FROM analyses GROUP BY predicted_class"
        ).fetchall()
        total = connection.execute("SELECT COUNT(*) AS count FROM analyses").fetchone()["count"]
        activity_rows = connection.execute(
            """
            SELECT substr(analysis_timestamp, 1, 10) AS day,
                   predicted_class,
                   COUNT(*) AS count
            FROM analyses
            WHERE substr(analysis_timestamp, 1, 10) >= ?
            GROUP BY day, predicted_class
            """,
            (start_day.isoformat(),),
        ).fetchall()
    finally:
        connection.close()

    raw_counts = {row["predicted_class"]: row["count"] for row in class_rows}
    class_counts = {name: int(raw_counts.get(name, 0)) for name in CLASS_ORDER}
    # Preserve unexpected labels (if a future model is swapped) without crashing.
    for name, count in raw_counts.items():
        if name not in class_counts:
            class_counts[name] = int(count)

    valid = class_counts.get("valid", 0)
    malicious = max(0, total - valid)
    attack_counts = {
        name: class_counts.get(name, 0) for name in ATTACK_CLASSES
    }

    activity_map: dict[str, dict[str, int]] = {}
    for row in activity_rows:
        day = row["day"]
        bucket = activity_map.setdefault(day, {"total": 0, "valid": 0, "malicious": 0})
        bucket["total"] += int(row["count"])
        if row["predicted_class"] == "valid":
            bucket["valid"] += int(row["count"])
        else:
            bucket["malicious"] += int(row["count"])

    daily = []
    for offset in range(days):
        day = start_day + timedelta(days=offset)
        key = day.isoformat()
        bucket = activity_map.get(key, {"total": 0, "valid": 0, "malicious": 0})
        daily.append(
            {
                "date": key,
                "label": _date_label(day),
                "total": bucket["total"],
                "valid": bucket["valid"],
                "malicious": bucket["malicious"],
            }
        )

    detection_rate = round((malicious / total * 100), 2) if total else 0.0

    return {
        "total": int(total),
        "valid": int(valid),
        "malicious": int(malicious),
        "detection_rate": detection_rate,
        "class_counts": class_counts,
        "attack_counts": attack_counts,
        "daily_activity": daily,
        "activity_days": days,
        "generated_at": utc_now_iso(),
    }
