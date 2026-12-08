"""OAuth Authorization Server Provider that proxies to Jobber's OAuth.

Every authorized MCP connection is a *grant* with its own ``grant_id``. All MCP
access/refresh tokens issued for that connection (across rotations) carry the
same ``grant_id``, and in per-user mode the Jobber tokens obtained when the
person signed in to Jobber are stored under it. Requests made with those MCP
tokens therefore run as that person's Jobber user, with their Jobber permissions.
"""

import logging
import os
import time
from urllib.parse import urlencode

import httpx
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthToken,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from jobber_mcp.jobber_auth import JobberTokenManager, JobberUnavailableError
from jobber_mcp.jobber_client import fetch_identity
from jobber_mcp.token_store import TokenStore

logger = logging.getLogger(__name__)

JOBBER_AUTHORIZE_URL = "https://api.getjobber.com/api/oauth/authorize"
JOBBER_TOKEN_URL = "https://api.getjobber.com/api/oauth/token"

MCP_ACCESS_TOKEN_TTL = 3600


def refresh_token_ttl_seconds() -> int | None:
    """Maximum age of an MCP connection before the person must sign in to Jobber again.

    MCP_REFRESH_TOKEN_DAYS, default 30; 0 means connections never expire. The age is
    measured from the original sign-in: refreshing does not extend it.
    """
    try:
        days = int(os.environ.get("MCP_REFRESH_TOKEN_DAYS", "30"))
    except ValueError:
        days = 30
    return days * 86400 if days > 0 else None


class ConnectionNotAllowedError(Exception):
    """The Jobber account that signed in is not the one this server is restricted to."""


def _authcode_key(mcp_code: str) -> str:
    """Temporary grant key for Jobber tokens between Jobber's callback and the code exchange."""
    return f"authcode:{mcp_code}"


class JobberOAuthProvider:
    """MCP OAuth provider that proxies authentication to Jobber."""

    def __init__(
        self,
        token_store: TokenStore,
        http_client: httpx.AsyncClient,
        jobber_tokens: JobberTokenManager,
    ) -> None:
        self.token_store = token_store
        self.http_client = http_client
        self.jobber_tokens = jobber_tokens
        self.jobber_client_id = os.environ["JOBBER_CLIENT_ID"]
        self.jobber_client_secret = os.environ["JOBBER_CLIENT_SECRET"]
        self.server_url = os.environ.get("MCP_SERVER_URL", "http://localhost:8000")
        self.shared_auth = jobber_tokens.shared_auth
        # When set, only people who sign in to this Jobber account may connect.
        self.allowed_account_id = os.environ.get("JOBBER_ALLOWED_ACCOUNT_ID", "").strip() or None
        if self.allowed_account_id is None:
            logger.warning(
                "JOBBER_ALLOWED_ACCOUNT_ID is not set: anyone who can sign in to any Jobber "
                "account can connect to this server (they will only see their own account's data)"
            )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = await self.token_store.get_client(client_id)
        if data is None:
            return None
        return OAuthClientInformationFull(**data)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        assert client_info.client_id is not None
        await self.token_store.save_client(
            client_info.client_id, client_info.model_dump(mode="json")
        )

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        state_key = TokenStore.generate_token()

        await self.token_store.save_pending_auth(
            state_key=state_key,
            client_id=client.client_id,
            redirect_uri=str(params.redirect_uri),
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            code_challenge=params.code_challenge,
            scopes=params.scopes or [],
            mcp_state=params.state,
            resource=str(params.resource) if params.resource else None,
        )

        # In shared mode, skip Jobber OAuth if the shared Jobber session is still usable.
        # get_valid_access_token refreshes a stale token and clears the row if the
        # refresh fails, so a dead shared session falls through to Jobber's login page.
        # Per-user mode always sends the person through Jobber: that login is what
        # ties the connection to their Jobber user.
        if self.shared_auth:
            usable = await self.jobber_tokens.get_valid_access_token(None) is not None
            logger.info("Shared auth mode: shared tokens %s", "usable" if usable else "absent, redirecting to Jobber")
            if usable:
                return await self._issue_mcp_code_from_shared(state_key)

        # Redirect user to Jobber's OAuth authorization page
        jobber_params = {
            "client_id": self.jobber_client_id,
            "redirect_uri": f"{self.server_url}/jobber/callback",
            "response_type": "code",
            "state": state_key,
        }
        return f"{JOBBER_AUTHORIZE_URL}?{urlencode(jobber_params)}"

    async def _issue_mcp_code(self, pending: dict) -> str:
        """Save an MCP authorization code for a pending auth; return the client redirect URL."""
        mcp_code = TokenStore.generate_token()

        await self.token_store.save_authorization_code(
            code=mcp_code,
            client_id=pending["client_id"],
            scopes=pending["scopes"],
            expires_at=time.time() + 300,
            code_challenge=pending["code_challenge"],
            redirect_uri=pending["redirect_uri"],
            redirect_uri_provided_explicitly=pending["redirect_uri_provided_explicitly"],
            resource=pending["resource"],
        )
        return mcp_code

    @staticmethod
    def _client_redirect(pending: dict, mcp_code: str) -> str:
        params = {"code": mcp_code}
        if pending["mcp_state"]:
            params["state"] = pending["mcp_state"]
        redirect_uri = pending["redirect_uri"]
        separator = "&" if "?" in redirect_uri else "?"
        return f"{redirect_uri}{separator}{urlencode(params)}"

    async def _issue_mcp_code_from_shared(self, state_key: str) -> str:
        """Issue an MCP auth code backed by the shared Jobber session (no Jobber redirect)."""
        pending = await self.token_store.get_pending_auth(state_key)
        assert pending is not None

        mcp_code = await self._issue_mcp_code(pending)
        await self.token_store.delete_pending_auth(state_key)
        return self._client_redirect(pending, mcp_code)

    async def handle_jobber_callback(
        self, jobber_code: str, state_key: str
    ) -> str:
        """Handle Jobber's OAuth callback. Returns the redirect URL for the MCP client.

        Raises ``AuthorizeError`` for a bad state / failed exchange and
        ``ConnectionNotAllowedError`` if the signed-in Jobber account is not allowed.
        """
        pending = await self.token_store.get_pending_auth(state_key)
        if not pending:
            raise AuthorizeError(error="invalid_request", error_description="Unknown state")

        # Exchange the Jobber auth code for Jobber tokens
        token_resp = await self.http_client.post(
            JOBBER_TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "code": jobber_code,
                "client_id": self.jobber_client_id,
                "client_secret": self.jobber_client_secret,
                "redirect_uri": f"{self.server_url}/jobber/callback",
            },
        )
        if token_resp.status_code != 200:
            logger.error("Jobber token exchange failed: %s", token_resp.text)
            raise AuthorizeError(
                error="server_error",
                error_description="Failed to exchange Jobber authorization code",
            )

        jobber_tokens = token_resp.json()

        # Who just signed in? Log it, and enforce the account allowlist if configured.
        identity = await fetch_identity(self.http_client, jobber_tokens["access_token"])
        if self.allowed_account_id and identity["account_id"] != self.allowed_account_id:
            logger.warning(
                "Rejected Jobber sign-in from account %r (user %r): not the allowed account",
                identity["account_id"],
                identity["user_name"],
            )
            await self.token_store.delete_pending_auth(state_key)
            raise ConnectionNotAllowedError(
                "This Jobber account is not allowed to use this connector."
            )
        logger.info(
            "Jobber sign-in: user %r (%s) in account %r (%s)",
            identity["user_name"],
            identity["user_id"],
            identity["account_name"],
            identity["account_id"],
        )

        mcp_code = await self._issue_mcp_code(pending)

        # Park the Jobber tokens under the auth code until the client exchanges it for
        # MCP tokens (which is when the permanent grant_id is minted). In shared mode
        # there is one row for everyone and the key is ignored.
        await self.jobber_tokens.save_from_token_response(
            _authcode_key(mcp_code), jobber_tokens, previous_refresh=None
        )
        if self.shared_auth:
            logger.info("Shared Jobber tokens saved")

        # Remember who signed in so tool calls on this connection can be audited.
        await self.token_store.save_grant_identity(
            _authcode_key(mcp_code),
            identity["user_id"],
            identity["user_name"],
            identity["account_id"],
        )

        await self.token_store.delete_pending_auth(state_key)

        # Redirect back to the MCP client's redirect_uri with the MCP auth code
        return self._client_redirect(pending, mcp_code)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        data = await self.token_store.get_authorization_code(authorization_code)
        if data is None:
            return None
        if data["client_id"] != client.client_id:
            return None
        return AuthorizationCode(
            code=data["code"],
            scopes=data["scopes"],
            expires_at=data["expires_at"],
            client_id=data["client_id"],
            code_challenge=data["code_challenge"],
            redirect_uri=AnyUrl(data["redirect_uri"]),
            redirect_uri_provided_explicitly=data["redirect_uri_provided_explicitly"],
            resource=data["resource"],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        grant_id = TokenStore.generate_token()

        if self.shared_auth:
            if await self.jobber_tokens.get_tokens(None) is None:
                raise TokenError(error="invalid_grant", error_description="No Jobber tokens found")
            parked = None
        else:
            # The Jobber tokens parked by the callback under this auth code.
            parked = await self.token_store.get_grant_jobber_tokens(
                _authcode_key(authorization_code.code)
            )
            if not parked:
                raise TokenError(error="invalid_grant", error_description="No Jobber tokens found")

        mcp_access = TokenStore.generate_token()
        mcp_refresh = TokenStore.generate_token()
        now = int(time.time())

        scopes = authorization_code.scopes
        resource = str(authorization_code.resource) if authorization_code.resource else None

        await self.token_store.save_access_token(
            token=mcp_access,
            client_id=client.client_id,
            scopes=scopes,
            expires_at=now + MCP_ACCESS_TOKEN_TTL,
            resource=resource,
            grant_id=grant_id,
        )
        ttl = refresh_token_ttl_seconds()
        await self.token_store.save_refresh_token(
            token=mcp_refresh,
            client_id=client.client_id,
            scopes=scopes,
            expires_at=now + ttl if ttl else None,
            grant_id=grant_id,
        )

        if parked is not None:
            # Promote the parked Jobber tokens to the permanent grant.
            await self.token_store.save_grant_jobber_tokens(
                grant_id=grant_id,
                jobber_access_token=parked["jobber_access_token"],
                jobber_refresh_token=parked["jobber_refresh_token"],
                expires_at=parked["expires_at"],
            )
            await self.token_store.delete_grant_jobber_tokens(
                _authcode_key(authorization_code.code)
            )

        # Move the sign-in identity (if any) onto the permanent grant. A shared-mode
        # connection that skipped the Jobber login has none and is audited as such.
        identity = await self.token_store.pop_grant_identity(_authcode_key(authorization_code.code))
        if identity is not None:
            await self.token_store.save_grant_identity(
                grant_id, identity["user_id"], identity["user_name"], identity["account_id"]
            )

        # Clean up used authorization code
        await self.token_store.delete_authorization_code(authorization_code.code)

        return OAuthToken(
            access_token=mcp_access,
            token_type="Bearer",
            expires_in=MCP_ACCESS_TOKEN_TTL,
            refresh_token=mcp_refresh,
            scope=" ".join(scopes) if scopes else None,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        data = await self.token_store.get_refresh_token(refresh_token)
        if data is None:
            return None
        if data["client_id"] != client.client_id:
            return None
        if data["expires_at"] and data["expires_at"] < time.time():
            # Past its maximum age: end the whole connection, Jobber tokens included.
            logger.info("MCP refresh token expired; ending connection")
            await self._end_connection(data["token"], data["grant_id"])
            return None
        return RefreshToken(
            token=data["token"],
            client_id=data["client_id"],
            scopes=data["scopes"],
            expires_at=data["expires_at"],
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        stored = await self.token_store.get_refresh_token(refresh_token.token)
        grant_id = stored["grant_id"] if stored else None

        # Tokens issued before grants existed carry no grant_id. In shared mode they
        # still work (everyone uses the shared row); per-user they cannot be tied to
        # anyone's Jobber session, so make the client authorize again.
        if grant_id is None and not self.shared_auth:
            await self.token_store.delete_refresh_token(refresh_token.token)
            raise TokenError(
                error="invalid_grant",
                error_description="Connection predates per-user sign-in; please re-authorize",
            )

        # Make sure the Jobber session behind this grant is still alive. A definite
        # rejection clears it (and revokes the grant's MCP tokens), so the client
        # re-runs authorization, which now redirects to Jobber.
        try:
            jobber_access = await self.jobber_tokens.get_valid_access_token(grant_id)
        except JobberUnavailableError as exc:
            # Don't burn the grant over a Jobber outage; the client may retry.
            raise TokenError(
                error="invalid_request",
                error_description="Jobber is temporarily unavailable; try again shortly",
            ) from exc
        if not jobber_access:
            await self.token_store.delete_refresh_token(refresh_token.token)
            raise TokenError(
                error="invalid_grant",
                error_description="Jobber session expired; please re-authorize",
            )

        new_mcp_access = TokenStore.generate_token()
        new_mcp_refresh = TokenStore.generate_token()
        effective_scopes = scopes or refresh_token.scopes

        # Same grant, new MCP tokens: nothing about the Jobber side needs to move.
        if grant_id is not None:
            await self.token_store.delete_access_tokens_for_grant(grant_id)
        await self.token_store.delete_refresh_token(refresh_token.token)

        await self.token_store.save_access_token(
            token=new_mcp_access,
            client_id=client.client_id,
            scopes=effective_scopes,
            expires_at=int(time.time()) + MCP_ACCESS_TOKEN_TTL,
            resource=None,
            grant_id=grant_id,
        )
        # The new refresh token keeps the connection's original expiry (a maximum age,
        # not an inactivity timeout), capped at the currently configured lifetime.
        now = int(time.time())
        ttl = refresh_token_ttl_seconds()
        expires_at = refresh_token.expires_at
        if ttl:
            expires_at = min(expires_at, now + ttl) if expires_at else now + ttl
        await self.token_store.save_refresh_token(
            token=new_mcp_refresh,
            client_id=client.client_id,
            scopes=effective_scopes,
            expires_at=expires_at,
            grant_id=grant_id,
        )

        return OAuthToken(
            access_token=new_mcp_access,
            token_type="Bearer",
            expires_in=MCP_ACCESS_TOKEN_TTL,
            refresh_token=new_mcp_refresh,
            scope=" ".join(effective_scopes) if effective_scopes else None,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        data = await self.token_store.get_access_token(token)
        if data is None:
            return None
        # Check expiry
        if data["expires_at"] and data["expires_at"] < int(time.time()):
            await self.token_store.delete_access_token(token)
            return None
        return AccessToken(
            token=data["token"],
            client_id=data["client_id"],
            scopes=data["scopes"],
            expires_at=data["expires_at"],
            resource=data["resource"],
        )

    async def revoke_token(
        self, token: AccessToken | RefreshToken
    ) -> None:
        # Revoking either token ends the whole connection: both MCP tokens go, and
        # (per-user) so do that connection's Jobber tokens. The shared row outlives
        # any single connection, so it is never revoked here.
        if isinstance(token, AccessToken):
            stored = await self.token_store.get_access_token(token.token)
            await self.token_store.delete_access_token(token.token)
        else:
            stored = await self.token_store.get_refresh_token(token.token)
            await self.token_store.delete_refresh_token(token.token)

        await self._end_connection(None, stored["grant_id"] if stored else None)

    async def _end_connection(self, refresh_token: str | None, grant_id: str | None) -> None:
        """Drop a connection: its MCP tokens and, per-user, its Jobber tokens."""
        if refresh_token is not None:
            await self.token_store.delete_refresh_token(refresh_token)
        if grant_id is not None:
            await self.token_store.delete_mcp_tokens_for_grant(grant_id)
            if not self.shared_auth:
                await self.token_store.delete_grant_jobber_tokens(grant_id)
