"""Single owner of Jobber access/refresh tokens.

Jobber rotates refresh tokens: every refresh consumes the old one and issues a
new one. Keeping several copies of the same refresh token (one per MCP session
plus a shared row) therefore drifts within an hour. This manager makes one row
the source of truth per mode:

* shared mode  -> the single ``shared_jobber_tokens`` row, for every session
* per-user mode -> the ``jobber_tokens`` row keyed by the MCP access token

All refreshes go through one asyncio lock so concurrent callers cannot both
spend the same refresh token. A failed refresh clears the row, so the next
MCP authorization is sent through Jobber's login page instead of reusing dead
tokens.
"""

import asyncio
import logging
import os
import time

import httpx

from jobber_mcp.token_store import TokenStore

logger = logging.getLogger(__name__)

JOBBER_TOKEN_URL = "https://api.getjobber.com/api/oauth/token"

# Refresh this many seconds before the stored expiry to avoid 401 round trips.
REFRESH_SKEW_SECONDS = 60


def shared_auth_enabled() -> bool:
    return os.environ.get("JOBBER_SHARED_AUTH", "").lower() in ("1", "true", "yes")


class JobberTokenManager:
    def __init__(self, token_store: TokenStore, http_client: httpx.AsyncClient) -> None:
        self.token_store = token_store
        self.http_client = http_client
        self.shared_auth = shared_auth_enabled()
        self._refresh_lock = asyncio.Lock()

    # --- reads ---

    async def get_tokens(self, mcp_access_token: str | None) -> dict | None:
        """Return the authoritative token row for this caller, or None."""
        if self.shared_auth:
            return await self.token_store.get_shared_jobber_tokens()
        if mcp_access_token is None:
            return None
        return await self.token_store.get_jobber_tokens(mcp_access_token)

    async def get_valid_access_token(self, mcp_access_token: str | None) -> str | None:
        """Return a Jobber access token, refreshing first if it is about to expire."""
        tokens = await self.get_tokens(mcp_access_token)
        if not tokens:
            return None
        if self._needs_refresh(tokens):
            return await self.refresh(mcp_access_token, failed_access_token=None)
        return tokens["jobber_access_token"]

    @staticmethod
    def _needs_refresh(tokens: dict) -> bool:
        expires_at = tokens.get("expires_at")
        return bool(expires_at) and expires_at - REFRESH_SKEW_SECONDS <= int(time.time())

    # --- writes ---

    async def save_tokens(
        self,
        mcp_access_token: str | None,
        jobber_access_token: str,
        jobber_refresh_token: str | None,
        expires_at: int | None,
    ) -> None:
        if self.shared_auth:
            await self.token_store.save_shared_jobber_tokens(
                jobber_access_token=jobber_access_token,
                jobber_refresh_token=jobber_refresh_token,
                expires_at=expires_at,
            )
            return
        assert mcp_access_token is not None
        await self.token_store.save_jobber_tokens(
            mcp_access_token=mcp_access_token,
            jobber_access_token=jobber_access_token,
            jobber_refresh_token=jobber_refresh_token,
            expires_at=expires_at,
        )

    async def save_from_token_response(
        self, mcp_access_token: str | None, token_response: dict, previous_refresh: str | None
    ) -> str:
        """Persist a Jobber /oauth/token response and return the new access token."""
        access = token_response["access_token"]
        # If rotation is disabled Jobber may omit refresh_token; keep the old one.
        refresh = token_response.get("refresh_token") or previous_refresh
        expires_at = int(time.time()) + int(token_response.get("expires_in", 3600))
        await self.save_tokens(mcp_access_token, access, refresh, expires_at)
        return access

    async def clear_tokens(self, mcp_access_token: str | None) -> None:
        if self.shared_auth:
            await self.token_store.delete_shared_jobber_tokens()
        elif mcp_access_token is not None:
            await self.token_store.delete_jobber_tokens(mcp_access_token)

    # --- refresh ---

    async def refresh(
        self, mcp_access_token: str | None, failed_access_token: str | None
    ) -> str | None:
        """Refresh the Jobber token for this caller. Returns the new access token or None.

        ``failed_access_token`` is the access token the caller just saw rejected.
        If another coroutine already refreshed while we waited for the lock, the
        stored token will differ from it and we return that one without spending
        another refresh token.
        """
        async with self._refresh_lock:
            tokens = await self.get_tokens(mcp_access_token)
            if not tokens:
                return None

            current = tokens["jobber_access_token"]
            if failed_access_token is not None and current != failed_access_token:
                return current
            if failed_access_token is None and not self._needs_refresh(tokens):
                return current

            refresh_token = tokens.get("jobber_refresh_token")
            if not refresh_token:
                logger.error("No Jobber refresh token stored; clearing tokens")
                await self.clear_tokens(mcp_access_token)
                return None

            resp = await self.http_client.post(
                JOBBER_TOKEN_URL,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": os.environ["JOBBER_CLIENT_ID"],
                    "client_secret": os.environ["JOBBER_CLIENT_SECRET"],
                },
            )
            if resp.status_code != 200:
                logger.error(
                    "Jobber token refresh failed (%s): %s; clearing stored tokens so the "
                    "next authorization goes through Jobber",
                    resp.status_code,
                    resp.text,
                )
                await self.clear_tokens(mcp_access_token)
                return None

            new_access = await self.save_from_token_response(
                mcp_access_token, resp.json(), previous_refresh=refresh_token
            )
            logger.info("Jobber token refreshed (%s mode)", "shared" if self.shared_auth else "per-user")
            return new_access
