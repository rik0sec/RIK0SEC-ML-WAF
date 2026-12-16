"""Safe local parsing and feature preparation for HTTP requests and payloads.

The trained model was fitted on the dataset's ``pattern`` field. Those patterns
are URL-decoded, lowercased and whitespace-normalized strings -- not complete
wire-format HTTP requests. This module therefore extracts the request path,
query values and body values, then applies the same normalization before the
model sees them. Headers are intentionally not used as model features.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any


_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
_HTTP_VERSION_RE = re.compile(r"^HTTP/\d(?:\.\d)?$", re.IGNORECASE)
_HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}
_CONTROL_CHARS = str.maketrans({"\x00": ""})


class ParseError(ValueError):
    """Raised when an input cannot be converted into safe model features."""


@dataclass(frozen=True)
class Candidate:
    source: str
    text: str

    def as_dict(self) -> dict:
        return {"source": self.source, "text": self.text}


@dataclass
class ParseResult:
    input_type: str
    candidates: list[Candidate] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def clean_pattern(value: Any) -> str:
    """Replicate the normalization used when the training dataset was built.

    The original pipeline repeatedly applies ``urllib.parse.unquote_plus``,
    lowercases the text, removes line breaks and collapses repeated whitespace.
    """

    text = "" if value is None else str(value)
    text = text.translate(_CONTROL_CHARS)

    previous = text
    for _ in range(100):
        try:
            decoded = urllib.parse.unquote_plus(previous, errors="replace")
        except Exception:
            break
        if decoded == previous:
            break
        previous = decoded

    text = previous.strip()
    text = " ".join(text.splitlines())
    text = text.lower()
    text = " ".join(text.split())
    return text


def _append_candidate(
    candidates: list[Candidate],
    seen: set[str],
    source: str,
    value: Any,
    max_candidates: int,
) -> None:
    if len(candidates) >= max_candidates:
        return
    text = clean_pattern(value)
    if not text or text in seen:
        return
    seen.add(text)
    candidates.append(Candidate(source=source, text=text))


def parse_payload(payload: str, max_candidates: int = 40) -> ParseResult:
    """Prepare a standalone payload for direct model classification."""

    if not isinstance(payload, str) or not payload.strip():
        raise ParseError("Payload must be a non-empty string.")

    text = clean_pattern(payload)
    if not text:
        raise ParseError("Payload is empty after normalization.")

    return ParseResult(
        input_type="payload",
        candidates=[Candidate(source="payload", text=text)],
        metadata={"input_kind": "standalone-payload"},
    )


def _flatten_json(value: Any, prefix: str, output: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > 12 or len(output) >= 80:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten_json(item, name, output, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _flatten_json(item, f"{prefix}[{index}]", output, depth + 1)
    elif value is None:
        return
    elif isinstance(value, bool):
        output.append((prefix or "body", "true" if value else "false"))
    else:
        output.append((prefix or "body", str(value)))


def _parse_body(
    body: str,
    content_type: str,
    candidates: list[Candidate],
    seen: set[str],
    max_candidates: int,
) -> str:
    """Extract body values and return a human-readable body kind."""

    stripped = body.strip()
    if not stripped:
        return "empty"

    # JSON bodies: classify each scalar leaf value.
    if stripped[:1] in {"{", "["}:
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError):
            parsed = None

        if parsed is not None:
            leaves: list[tuple[str, str]] = []
            _flatten_json(parsed, "", leaves)
            for path, value in leaves:
                _append_candidate(
                    candidates, seen, f"body:{path}", value, max_candidates
                )
            if leaves:
                return "json"

    # URL-encoded form bodies: classify the full body and every parameter value.
    is_form = "application/x-www-form-urlencoded" in content_type or "=" in stripped
    if is_form:
        parsed_form: dict[str, list[str]] = {}
        try:
            parsed_form = urllib.parse.parse_qs(
                stripped, keep_blank_values=True, max_num_fields=100
            )
        except (ValueError, TypeError):
            parsed_form = {}

        if parsed_form:
            _append_candidate(candidates, seen, "body", stripped, max_candidates)
            for name, values in parsed_form.items():
                for value in values:
                    _append_candidate(
                        candidates, seen, f"body:{name}", value, max_candidates
                    )
            return "form"

    _append_candidate(candidates, seen, "body", stripped, max_candidates)
    return "raw"


def _parse_request_target(
    target: str,
    candidates: list[Candidate],
    seen: set[str],
    max_candidates: int,
) -> dict[str, Any]:
    """Extract path and query features from an HTTP request target."""

    parsed = urllib.parse.urlsplit(target)
    raw_path = parsed.path or "/"
    query = parsed.query

    path = clean_pattern(raw_path)
    if path and path != "/":
        _append_candidate(candidates, seen, "request-path", raw_path, max_candidates)

    query_values: list[tuple[str, str]] = []
    if query:
        _append_candidate(candidates, seen, "query-string", query, max_candidates)
        try:
            parsed_query = urllib.parse.parse_qs(
                query, keep_blank_values=True, max_num_fields=100
            )
        except (ValueError, TypeError):
            parsed_query = {}
        for name, values in parsed_query.items():
            for value in values:
                query_values.append((name, value))
                _append_candidate(
                    candidates, seen, f"query:{name}", value, max_candidates
                )

    return {
        "path": path,
        "query_parameter_count": len(query_values),
        "query_parameter_names": list(dict.fromkeys(name for name, _ in query_values))[:20],
    }


def parse_raw_http(raw: str, max_candidates: int = 40) -> ParseResult:
    """Parse a raw HTTP/1.x request without sending it anywhere.

    Only the request target, query parameters and body are used for feature
    extraction. Header values are parsed for body-type detection only and are
    never passed to the model.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise ParseError("Raw HTTP request must be a non-empty string.")

    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    head, separator, body = normalized.partition("\n\n")
    lines = head.split("\n")
    first_line = lines[0].strip() if lines else ""

    if not first_line:
        raise ParseError("Could not find an HTTP request line.")

    parts = first_line.split()
    method: str | None = None
    target = ""
    version = ""

    if first_line == "*":
        target = "*"
    elif first_line.startswith(("/", "http://", "https://")):
        # Accept a target-only line, useful when users paste just a URL.
        target = first_line
    elif (
        len(parts) in {2, 3}
        and _METHOD_RE.match(parts[0])
        and parts[0].upper() in _HTTP_METHODS
        and (len(parts) == 2 or _HTTP_VERSION_RE.match(parts[2]))
    ):
        method = parts[0].upper()
        target = parts[1]
        version = parts[2] if len(parts) >= 3 else ""
    else:
        raise ParseError(
            "Invalid HTTP request line. Expected 'METHOD /path HTTP/1.1'."
        )

    if not target:
        raise ParseError("HTTP request target is missing.")

    content_type = ""
    header_count = 0
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        header_count += 1
        if name.strip().lower() == "content-type":
            content_type = value.strip().lower()

    candidates: list[Candidate] = []
    seen: set[str] = set()

    target_metadata = _parse_request_target(
        target, candidates, seen, max_candidates
    )
    body_kind = _parse_body(body, content_type, candidates, seen, max_candidates)

    # A request with no target/query/body features still needs one safe input.
    if not candidates:
        _append_candidate(candidates, seen, "request-target", target, max_candidates)

    if not candidates:
        raise ParseError("No analysable content was found in the HTTP request.")

    return ParseResult(
        input_type="raw",
        candidates=candidates,
        metadata={
            "input_kind": "raw-http-request",
            "method": method,
            "http_version": version or None,
            "path": target_metadata["path"],
            "query_parameter_count": target_metadata["query_parameter_count"],
            "query_parameter_names": target_metadata["query_parameter_names"],
            "body_kind": body_kind,
            "header_count": header_count,
            "headers_used_as_features": False,
            "has_body": bool(separator and body.strip()),
            "candidate_count": len(candidates),
        },
    )


def parse_input(input_type: str, value: str, max_candidates: int = 40) -> ParseResult:
    """Dispatch to the correct parser based on the declared input type."""

    if input_type == "payload":
        return parse_payload(value, max_candidates=max_candidates)
    if input_type == "raw":
        return parse_raw_http(value, max_candidates=max_candidates)
    raise ParseError("Input type must be either 'payload' or 'raw'.")
