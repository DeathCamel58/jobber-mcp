"""Single owner of Jobber access/refresh tokens.

Jobber rotates refresh tokens: every refresh consumes the old one and issues a
new one. Keeping several copies of the same refresh token therefore drifts
within an hour. This manager makes exactly one row the source of truth per
mode:

* per-user mode (default) -> one ``jobber_grant_tokens`` row per MCP connection,
  keyed by a ``grant_id`` that is minted when the connection is authorized and
  carried unchanged through every MCP token rotation. Each employee's requests
  therefore run as their own Jobber user, with that user's Jobber permissions.
* shared mode (``JOBBER_SHARED_AUTH=true``) -> the single
  ``shared_jobber_tokens`` row, for every connection.

Refreshes are serialised per row with an asyncio lock so concurrent callers
cannot both spend the same refresh token. When Jobber definitively rejects a
refresh, the row is cleared (and, per-user, that connection's MCP tokens are
revoked) so the next MCP request is sent back through Jobber's login page
instead of reusing dead tokens. A transient failure (Jobber 5xx, 429, network)
never clears anything.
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

_SHARED_KEY = "shared"


def shared_auth_enabled() -> bool:
    return os.environ.get("JOBBER_SHARED_AUTH", "").lower() in ("1", "true", "yes")


class JobberUnavailableError(Exception):
    """Jobber could not be reached or errored; the stored session is untouched."""


class JobberTokenManager:
    def __init__(self, token_store: TokenStore, http_client: httpx.AsyncClient) -> None:
        self.token_store = token_store
        self.http_client = http_client
        self.shared_auth = shared_auth_enabled()
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock(self, grant_id: str | None) -> asyncio.Lock:
        key = _SHARED_KEY if self.shared_auth else (grant_id or "")
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        return lock

    # --- identifying the caller ---

    async def grant_for_mcp_token(self, mcp_access_token: str | None) -> str | None:
        """Map a presented MCP access token to the grant (connection) it belongs to."""
        if mcp_access_token is None:
            return None
        row = await self.token_store.get_access_token(mcp_access_token)
        return row["grant_id"] if row else None

    # --- reads ---
    # ``grant_id`` is ignored in shared mode, where every caller uses the one row.

    async def get_tokens(self, grant_id: str | None) -> dict | None:
        """Return the authoritative token row for this caller, or None."""
        if self.shared_auth:
            return await self.token_store.get_shared_jobber_tokens()
        if grant_id is None:
            return None
        return await self.token_store.get_grant_jobber_tokens(grant_id)

    async def get_valid_access_token(self, grant_id: str | None) -> str | None:
        """Return a Jobber access token, refreshing first if it is about to expire."""
        tokens = await self.get_tokens(grant_id)
        if not tokens:
            return None
        if self._needs_refresh(tokens):
            return await self.refresh(grant_id, failed_access_token=None)
        return tokens["jobber_access_token"]

    @staticmethod
    def _needs_refresh(tokens: dict) -> bool:
        expires_at = tokens.get("expires_at")
        return bool(expires_at) and expires_at - REFRESH_SKEW_SECONDS <= int(time.time())

    # --- writes ---

    async def save_tokens(
        self,
        grant_id: str | None,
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
        assert grant_id is not None
        await self.token_store.save_grant_jobber_tokens(
            grant_id=grant_id,
            jobber_access_token=jobber_access_token,
            jobber_refresh_token=jobber_refresh_token,
            expires_at=expires_at,
        )

    async def save_from_token_response(
        self, grant_id: str | None, token_response: dict, previous_refresh: str | None
    ) -> str:
        """Persist a Jobber /oauth/token response and return the new access token."""
        access = token_response["access_token"]
        # If rotation is disabled Jobber may omit refresh_token; keep the old one.
        refresh = token_response.get("refresh_token") or previous_refresh
        expires_at = int(time.time()) + int(token_response.get("expires_in", 3600))
        await self.save_tokens(grant_id, access, refresh, expires_at)
        return access

    async def clear_tokens(self, grant_id: str | None) -> None:
        """Forget a dead Jobber session so the next authorization goes through Jobber.

        Per-user, this also revokes the connection's MCP tokens: the client's next
        request gets a 401 and it re-runs the OAuth flow by itself. (In shared mode
        the MCP tokens stay valid; they are all backed by the one shared row.)
        """
        if self.shared_auth:
            await self.token_store.delete_shared_jobber_tokens()
        elif grant_id is not None:
            await self.token_store.delete_grant_jobber_tokens(grant_id)
            await self.token_store.delete_mcp_tokens_for_grant(grant_id)

    # --- refresh ---

    async def refresh(
        self, grant_id: str | None, failed_access_token: str | None
    ) -> str | None:
        """Refresh the Jobber token for this caller.

        Returns the new access token, or None if the Jobber session is gone (the
        row has then been cleared). Raises ``JobberUnavailableError`` if Jobber
        could not be asked, in which case nothing is cleared.

        ``failed_access_token`` is the access token the caller just saw rejected.
        If another coroutine already refreshed while we waited for the lock, the
        stored token will differ from it and we return that one without spending
        another refresh token.
        """
        async with self._lock(grant_id):
            tokens = await self.get_tokens(grant_id)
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
                await self.clear_tokens(grant_id)
                return None

            try:
                resp = await self.http_client.post(
                    JOBBER_TOKEN_URL,
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                        "client_id": os.environ["JOBBER_CLIENT_ID"],
                        "client_secret": os.environ["JOBBER_CLIENT_SECRET"],
                    },
                )
            except httpx.HTTPError as exc:
                logger.warning("Jobber token refresh could not reach Jobber: %s", exc)
                raise JobberUnavailableError(str(exc)) from exc

            if resp.status_code == 429 or resp.status_code >= 500:
                logger.warning("Jobber token refresh got %s; keeping stored tokens", resp.status_code)
                raise JobberUnavailableError(f"Jobber returned {resp.status_code}")

            if resp.status_code != 200:
                logger.error(
                    "Jobber token refresh rejected (%s): %s; clearing stored tokens so the "
                    "next authorization goes through Jobber",
                    resp.status_code,
                    resp.text,
                )
                await self.clear_tokens(grant_id)
                return None

            new_access = await self.save_from_token_response(
                grant_id, resp.json(), previous_refresh=refresh_token
            )
            logger.info("Jobber token refreshed (%s mode)", "shared" if self.shared_auth else "per-user")
            return new_access
