"""Recognise Jobber permission refusals and point the caller at the permission tools.

Jobber applies the signed-in user's permissions to every API call, so when a call
is refused for that reason the useful next step is ``whoami`` /
``check_my_permissions``. Detection is a heuristic over error text and codes (we
cannot see Jobber's exact wording without a refused call), so it only ever adds
a hint; it never changes or hides the original error.
"""

import re

PERMISSION_HINT = (
    "This looks like a Jobber permission limit on your Jobber user. Call check_my_permissions "
    "(optionally with the area, e.g. 'invoices') to see what your user can and cannot do and "
    "who the account admins are, or whoami for your role. Only an account owner or admin can "
    "change a user's permissions in Jobber."
)

_PERMISSION_CODES = {"FORBIDDEN", "PERMISSION_DENIED", "ACCESS_DENIED", "NOT_AUTHORIZED", "NOT_AUTHORISED"}
_PERMISSION_TEXT = re.compile(
    r"permission|not authori[sz]ed|unauthori[sz]ed to|forbidden|access denied|not allowed"
    r"|(?:do(?:es)? not|don't|doesn't) have (?:access|permission)|was hidden because",
    re.IGNORECASE,
)


def _messages(body: dict) -> list[tuple[str, str]]:
    """``(code, message)`` for every GraphQL error and every mutation userError."""
    found: list[tuple[str, str]] = []
    for error in body.get("errors") or []:
        if isinstance(error, dict):
            code = str((error.get("extensions") or {}).get("code") or "").upper()
            found.append((code, str(error.get("message", ""))))
    data = body.get("data")
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, dict):
                for error in value.get("userErrors") or []:
                    if isinstance(error, dict):
                        found.append(("", str(error.get("message", ""))))
    return found


def looks_like_permission_error(body: dict) -> bool:
    for code, message in _messages(body):
        if code == "UNAUTHENTICATED":
            continue  # a sign-in problem, not a permission one
        if code in _PERMISSION_CODES or _PERMISSION_TEXT.search(message):
            return True
    return False


def with_permission_hint(body: dict) -> dict:
    """Return ``body`` with a ``permission_hint`` added if it looks like a permission refusal."""
    if isinstance(body, dict) and looks_like_permission_error(body):
        body["permission_hint"] = PERMISSION_HINT
    return body
