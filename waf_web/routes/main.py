"""Server-rendered page routes."""

from __future__ import annotations

from flask import Blueprint, current_app, render_template


main_bp = Blueprint("main", __name__)


def _page(template: str, active: str, title: str, subtitle: str):
    return render_template(
        template,
        active=active,
        page_title=title,
        page_subtitle=subtitle,
    )


@main_bp.get("/")
def dashboard():
    return _page(
        "dashboard.html",
        "dashboard",
        "Security Overview",
        "Live model activity and detection statistics from local analysis history.",
    )


@main_bp.get("/analyzer")
def analyzer():
    return _page(
        "analyzer.html",
        "analyzer",
        "HTTP Request Analyzer",
        "Classify a raw HTTP request or standalone payload with the trained ML model.",
    )


@main_bp.get("/history")
def history():
    return _page(
        "history.html",
        "history",
        "Detection History",
        "Search, filter and inspect every request classified by the model.",
    )


@main_bp.get("/performance")
def performance():
    return _page(
        "performance.html",
        "performance",
        "Model Performance",
        "Evaluation metrics exported from the trained RIK0SEC classifier.",
    )


@main_bp.get("/about")
def about():
    return _page(
        "about.html",
        "about",
        "About the Model",
        "How the prototype turns HTTP request patterns into ML classifications.",
    )
