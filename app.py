"""RIK0SEC ML-WAF application entry point."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from config import Config
from waf_web.routes.api import api_bp
from waf_web.routes.main import main_bp
from waf_web.services import history_service, model_service


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application.

    The trained model is loaded exactly once during app creation. Subsequent
    requests reuse the in-memory pipeline.
    """

    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="waf_web/templates",
        static_folder="waf_web/static",
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    history_service.init_db(app.config["DATABASE"])
    model_service.load_model(app.config["MODEL_PATH"])

    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp)

    # Store runtime paths for services that use Flask's current_app.
    app.config["APP_STARTED_AT"] = history_service.utc_now_iso()

    @app.errorhandler(413)
    def request_too_large(_error):
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "REQUEST_TOO_LARGE",
                            "message": "Request body exceeds the configured size limit.",
                        },
                    }
                ),
                413,
            )
        return (
            render_template(
                "error.html",
                code=413,
                message="Request too large.",
                page_title="Request too large",
                page_subtitle="The submitted request exceeded the configured size limit.",
                active="",
            ),
            413,
        )

    @app.errorhandler(404)
    def not_found(_error):
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "NOT_FOUND",
                            "message": "The requested resource was not found.",
                        },
                    }
                ),
                404,
            )
        return (
            render_template(
                "error.html",
                code=404,
                message="Page not found.",
                page_title="Page not found",
                page_subtitle="The requested page does not exist.",
                active="",
            ),
            404,
        )

    @app.errorhandler(405)
    def method_not_allowed(_error):
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "METHOD_NOT_ALLOWED",
                            "message": "This HTTP method is not allowed for the endpoint.",
                        },
                    }
                ),
                405,
            )
        return (
            render_template(
                "error.html",
                code=405,
                message="Method not allowed.",
                page_title="Method not allowed",
                page_subtitle="This HTTP method is not supported for the requested page.",
                active="",
            ),
            405,
        )

    @app.errorhandler(500)
    def internal_error(_error):
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": {
                            "code": "INTERNAL_ERROR",
                            "message": "An unexpected error occurred while processing the request.",
                        },
                    }
                ),
                500,
            )
        return (
            render_template(
                "error.html",
                code=500,
                message="Internal server error.",
                page_title="Internal server error",
                page_subtitle="The server could not complete the request.",
                active="",
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host=app.config["HOST"], port=app.config["PORT"], debug=app.config["DEBUG"])
