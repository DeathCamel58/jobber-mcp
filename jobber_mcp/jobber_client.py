"""GraphQL client for the Jobber API."""

import asyncio
import logging
import os

import httpx

from jobber_mcp.jobber_auth import JobberTokenManager, JobberUnavailableError
from jobber_mcp.permissions import with_permission_hint

logger = logging.getLogger(__name__)

JOBBER_GRAPHQL_URL = "https://api.getjobber.com/api/graphql"
# Jobber's GraphQL API is date-versioned; versions are retired about 18 months after
# release. Override with JOBBER_GRAPHQL_VERSION when bumping. Changelog:
# https://developer.getjobber.com/docs/changelog/
JOBBER_GRAPHQL_VERSION = os.environ.get("JOBBER_GRAPHQL_VERSION", "2026-09-26")

REAUTH_MESSAGE = (
    "Jobber session is no longer valid and could not be refreshed. "
    "Please disconnect and reconnect the Jobber connector to sign in again."
)
UNAVAILABLE_MESSAGE = "Jobber is temporarily unavailable. Please try again in a moment."
# A timed-out request may still have been carried out by Jobber, so a blind retry of
# a create could duplicate it. Say so instead of inviting one.
TIMEOUT_MESSAGE = (
    "The request to Jobber timed out. It may or may not have completed; check Jobber "
    "before retrying anything that creates or changes data."
)
BAD_RESPONSE_MESSAGE = "Jobber returned an unexpected response (HTTP {status}). Please try again."

# Jobber throttles by query cost and reports it as a THROTTLED GraphQL error. Wait for the
# bucket to refill and retry a few times, but never hold a tool call for long.
MAX_THROTTLE_RETRIES = 3
MAX_THROTTLE_WAIT_SECONDS = 10.0

IDENTITY_QUERY = """
query ConnectedIdentity {
    account { id name }
    user { id name { full } isCurrentUser isAccountOwner isAccountAdmin }
}
"""


def _headers(access_token: str) -> dict:
    return {
        "Authorization": f"Bearer {access_token}",
        "X-JOBBER-GRAPHQL-VERSION": JOBBER_GRAPHQL_VERSION,
        "Content-Type": "application/json",
    }


async def fetch_identity(http_client: httpx.AsyncClient, access_token: str) -> dict:
    """Return ``{"account_id", "account_name", "user_id", "user_name"}`` for a Jobber token.

    Any field Jobber would not give us is None. This never raises on a bad
    response, so a caller can decide whether an unknown identity is acceptable.
    """
    identity: dict = {"account_id": None, "account_name": None, "user_id": None, "user_name": None}
    try:
        resp = await http_client.post(
            JOBBER_GRAPHQL_URL, json={"query": IDENTITY_QUERY}, headers=_headers(access_token)
        )
        data = (resp.json() or {}).get("data") or {}
    except (httpx.HTTPError, ValueError):
        logger.warning("Could not fetch Jobber identity", exc_info=True)
        return identity
    account = data.get("account") or {}
    user = data.get("user") or {}
    identity["account_id"] = account.get("id")
    identity["account_name"] = account.get("name")
    identity["user_id"] = user.get("id")
    identity["user_name"] = (user.get("name") or {}).get("full")
    return identity


def throttle_wait(status_code: int, body: dict, retry_after: str | None = None) -> float | None:
    """Seconds to wait before retrying a throttled response, or None if it was not throttled."""
    if status_code == 429:
        try:
            return min(max(float(retry_after), 0.0), MAX_THROTTLE_WAIT_SECONDS) if retry_after else 2.0
        except ValueError:
            return 2.0
    errors = body.get("errors") or []
    if not any(
        isinstance(e, dict)
        and ((e.get("extensions") or {}).get("code") == "THROTTLED" or "throttl" in str(e.get("message", "")).lower())
        for e in errors
    ):
        return None
    # Jobber echoes the bucket state: wait until enough credits have refilled.
    cost = (body.get("extensions") or {}).get("cost") or {}
    status = cost.get("throttleStatus") or {}
    deficit = max((cost.get("requestedQueryCost") or 0) - (status.get("currentlyAvailable") or 0), 0)
    restore_rate = status.get("restoreRate") or 500
    wait = deficit / restore_rate + 1.0 if deficit else 2.0
    return min(wait, MAX_THROTTLE_WAIT_SECONDS)


def parse_response(resp: httpx.Response) -> dict:
    """The response body as a GraphQL result, or an error result if it is not one."""
    try:
        body = resp.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        return body
    logger.warning("Jobber sent a non-JSON response (HTTP %s)", resp.status_code)
    return {"errors": [{"message": BAD_RESPONSE_MESSAGE.format(status=resp.status_code)}]}


class JobberClient:
    """Async GraphQL client for Jobber's API."""

    def __init__(self, tokens: JobberTokenManager, http_client: httpx.AsyncClient) -> None:
        self.tokens = tokens
        self.http_client = http_client

    async def execute_query(
        self,
        query: str,
        variables: dict | None,
        mcp_access_token: str,
    ) -> dict:
        """Execute a GraphQL query against Jobber's API.

        Resolves the caller's Jobber access token via the token manager (the
        shared row in shared mode, the caller's own grant otherwise), refreshing it
        proactively when near expiry and once more on a 401.
        """
        grant_id = await self.tokens.grant_for_mcp_token(mcp_access_token)
        payload: dict = {"query": query}
        if variables:
            payload["variables"] = variables

        try:
            access_token = await self.tokens.get_valid_access_token(grant_id)
            if not access_token:
                return {"errors": [{"message": REAUTH_MESSAGE}]}

            refreshed_after_401 = False
            for attempt in range(MAX_THROTTLE_RETRIES + 1):
                resp = await self._post(payload, access_token)

                if resp.status_code == 401 and not refreshed_after_401:
                    refreshed_after_401 = True
                    access_token = await self.tokens.refresh(grant_id, failed_access_token=access_token)
                    if not access_token:
                        return {"errors": [{"message": REAUTH_MESSAGE}]}
                    continue

                body = parse_response(resp)
                wait = throttle_wait(resp.status_code, body, resp.headers.get("retry-after"))
                if wait is None or attempt == MAX_THROTTLE_RETRIES:
                    return with_permission_hint(body)
                logger.info("Jobber throttled the request; retrying in %.1fs", wait)
                await asyncio.sleep(wait)
        except httpx.TimeoutException as exc:
            logger.warning("Jobber request timed out: %r", exc)
            return {"errors": [{"message": TIMEOUT_MESSAGE}]}
        except (JobberUnavailableError, httpx.HTTPError) as exc:
            logger.warning("Jobber request failed: %s", exc)
            return {"errors": [{"message": UNAVAILABLE_MESSAGE}]}

        return {"errors": [{"message": UNAVAILABLE_MESSAGE}]}  # not reached

    async def _post(self, payload: dict, access_token: str) -> httpx.Response:
        return await self.http_client.post(
            JOBBER_GRAPHQL_URL, json=payload, headers=_headers(access_token)
        )
