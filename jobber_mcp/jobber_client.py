"""GraphQL client for the Jobber API."""

import logging
import os

import httpx

from jobber_mcp.jobber_auth import JobberTokenManager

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
        shared row in shared mode, the per-user row otherwise), refreshing it
        proactively when near expiry and once more on a 401.
        """
        access_token = await self.tokens.get_valid_access_token(mcp_access_token)
        if not access_token:
            return {"errors": [{"message": REAUTH_MESSAGE}]}

        payload: dict = {"query": query}
        if variables:
            payload["variables"] = variables

        resp = await self._post(payload, access_token)

        if resp.status_code == 401:
            refreshed = await self.tokens.refresh(
                mcp_access_token, failed_access_token=access_token
            )
            if not refreshed:
                return {"errors": [{"message": REAUTH_MESSAGE}]}
            resp = await self._post(payload, refreshed)

        return resp.json()

    async def _post(self, payload: dict, access_token: str) -> httpx.Response:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-JOBBER-GRAPHQL-VERSION": JOBBER_GRAPHQL_VERSION,
            "Content-Type": "application/json",
        }
        return await self.http_client.post(JOBBER_GRAPHQL_URL, json=payload, headers=headers)
