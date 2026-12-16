"""Shared pytest fixtures for the RIK0SEC ML-WAF test suite."""

from __future__ import annotations

import pytest

from app import create_app


@pytest.fixture()
def app(tmp_path):
    database_path = tmp_path / "waf_history_test.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE": str(database_path),
            "ACTIVITY_DAYS": 14,
        }
    )
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def analyze(client, mode: str, value: str):
    return client.post("/api/analyze", json={"mode": mode, "input": value})
