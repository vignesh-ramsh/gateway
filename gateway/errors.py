"""
gateway.errors
-------------------
The one shape every error answer has:

    {"error": "<sentence for a person>", "code": "<slug for a program>", "request_id": "<id>"}

plus, on some errors, a few extra keys (`limit_bytes`, `field`, `allowed`). The sentence never carries
internals: no table, column list, role list, row id, lock name, file path or library message. That detail
goes to the server log, which has the same request id.

An exception chooses its own answer by carrying `http_status`, `http_code` and `public_message`
(optionally `http_extra`). The gateway reads those attributes and needs to know nothing about who raised
it; `str(exc)` stays the developer's full message.
"""

from __future__ import annotations

import re
from contextvars import ContextVar
from typing import Any

#: Set by request_id_middleware for the life of a request, read when an error answer is sent.
current_request_id: ContextVar[str | None] = ContextVar("gateway_request_id", default=None)

#: What a status says when whoever raised it named no code or sentence of their own.
DEFAULTS: dict[int, tuple[str, str]] = {
    400: ("bad_request", "The request is not valid."),
    401: ("unauthorized", "Authentication required."),
    403: ("forbidden", "You are not authorised to do this."),
    404: ("not_found", "Not found."),
    405: ("method_not_allowed", "Method not allowed."),
    408: ("upload_stalled", "The upload stopped before it finished. Try again."),
    409: ("conflict", "The request conflicts with the current data."),
    413: ("payload_too_large", "The request is too large."),
    415: ("unsupported_media_type", "Send the request body as JSON (Content-Type: application/json)."),
    422: ("invalid_body", "The request body is not valid."),
    429: ("rate_limited", "Too many requests. Try again shortly."),
    500: ("internal_error", "Something went wrong on our side."),
    501: ("not_implemented", "This feature is not available."),
    503: ("unavailable", "The server is busy. Try again shortly."),
    504: ("timeout", "The request took too long. Try again."),
}

#: The caller's own input (a field or column name) is echoed back cut to this many characters.
MAX_ECHO_LENGTH = 64

_TYPE_WORDS = {
    "int": "a whole number",
    "float": "a number",
    "str": "text",
    "bool": "true or false",
    "datetime": "a date and time",
    "date": "a date",
    "time": "a time",
    "UUID": "a valid id",
    "uuid": "a valid id",
    "array": "a list",
    "list": "a list",
    "object": "an object",
    "dict": "an object",
}


def error_body(status: int, message: str | None = None, code: str | None = None, **extra: Any) -> dict[str, Any]:
    default_code, default_message = DEFAULTS.get(status, ("error", "The request could not be completed."))
    return {**extra, "error": message or default_message, "code": code or default_code}


def finish_error(status: int, content: Any) -> Any:
    """Gives an error body its `code` (if it has none) and the request id. Anything that is not an
    error body — a success, or a dict without `error` — is returned untouched."""
    if status < 400 or not isinstance(content, dict) or "error" not in content:
        return content
    body = dict(content)
    if not body.get("code"):
        body["code"] = DEFAULTS.get(status, ("error", ""))[0]
    request_id = current_request_id.get()
    if request_id:
        body["request_id"] = request_id
    return body


def quoted(name: Any) -> str:
    return f"'{str(name)[:MAX_ECHO_LENGTH]}'"


def type_word(type_name: str) -> str | None:
    return _TYPE_WORDS.get(type_name)


def invalid_value_message(name: str, expected: str | None = None) -> str:
    """`expected` is a Python type name ("int"); unknown names are left out rather than shown."""
    word = type_word(expected) if expected else None
    return f"Invalid value for {quoted(name)}: expected {word}." if word else f"Invalid value for {quoted(name)}."


def describe_validation(text: str) -> str:
    """Turns a decoder's message (msgspec's) into ours, keeping only the field name and the kind of
    value wanted."""
    missing = re.search(r"missing required field `([^`]+)`", text)
    if missing:
        return f"Missing required field: {quoted(missing.group(1))}."
    unknown = re.search(r"unknown field `([^`]+)`", text)
    if unknown:
        return f"Unknown field: {quoted(unknown.group(1))}."
    where = re.search(r"at `\$\.?([^`]*)`", text)
    if where and where.group(1):
        expected = re.search(r"Expected `([a-zA-Z]+)", text)
        return invalid_value_message(where.group(1), expected.group(1) if expected else None)
    return "Invalid arguments."
