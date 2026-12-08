"""GraphQL client for the Jobber API."""

import logging
import os

import httpx

from jobber_mcp.jobber_auth import JobberTokenManager, JobberUnavailableError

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
        try:
            access_token = await self.tokens.get_valid_access_token(grant_id)
            if not access_token:
                return {"errors": [{"message": REAUTH_MESSAGE}]}

            payload: dict = {"query": query}
            if variables:
                payload["variables"] = variables

            resp = await self._post(payload, access_token)

            if resp.status_code == 401:
                refreshed = await self.tokens.refresh(grant_id, failed_access_token=access_token)
                if not refreshed:
                    return {"errors": [{"message": REAUTH_MESSAGE}]}
                resp = await self._post(payload, refreshed)
        except (JobberUnavailableError, httpx.HTTPError) as exc:
            logger.warning("Jobber request failed: %s", exc)
            return {"errors": [{"message": UNAVAILABLE_MESSAGE}]}

        return resp.json()

    async def _post(self, payload: dict, access_token: str) -> httpx.Response:
        return await self.http_client.post(
            JOBBER_GRAPHQL_URL, json=payload, headers=_headers(access_token)
        )
