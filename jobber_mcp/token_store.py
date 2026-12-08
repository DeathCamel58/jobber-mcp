"""SQLite-backed token and client storage for the Jobber MCP server."""

import json
import logging
import os
import secrets
import time

import aiosqlite

logger = logging.getLogger(__name__)

DB_PATH = "jobber_mcp.db"


class TokenStore:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._db: aiosqlite.Connection | None = None

    def _restrict_db_file(self) -> None:
        """Make the database owner-only: it holds live Jobber and MCP tokens.

        SQLite gives its journal/WAL files the same mode as the database file.
        """
        if self.db_path == ":memory:":
            return
        try:
            if not os.path.exists(self.db_path):
                # Create it private from the start rather than chmod-ing after the fact.
                os.close(os.open(self.db_path, os.O_CREAT | os.O_WRONLY, 0o600))
            os.chmod(self.db_path, 0o600)
        except OSError as exc:
            logger.warning("Could not restrict permissions on %s: %s", self.db_path, exc)

    async def initialize(self) -> None:
        self._restrict_db_file()
        self._db = await aiosqlite.connect(self.db_path)
        self._db.row_factory = aiosqlite.Row
        await self._db.executescript("""
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                client_info_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS authorization_codes (
                code TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                expires_at REAL NOT NULL,
                code_challenge TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                redirect_uri_provided_explicitly INTEGER NOT NULL,
                resource TEXT
            );

            CREATE TABLE IF NOT EXISTS access_tokens (
                token TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                expires_at INTEGER,
                resource TEXT,
                grant_id TEXT
            );

            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                expires_at INTEGER,
                grant_id TEXT
            );

            -- One row per MCP connection ("grant"). The grant_id is minted when the
            -- connection is first authorized and survives every MCP token rotation,
            -- so the Jobber tokens never have to be re-keyed or guessed at. While a
            -- Jobber login is in flight the row is keyed "authcode:<mcp auth code>".
            CREATE TABLE IF NOT EXISTS jobber_grant_tokens (
                grant_id TEXT PRIMARY KEY,
                jobber_access_token TEXT NOT NULL,
                jobber_refresh_token TEXT,
                expires_at INTEGER,
                created_at REAL NOT NULL DEFAULT 0
            );

            -- Who signed in to Jobber for a grant (for the audit trail). Keyed like
            -- jobber_grant_tokens: "authcode:<code>" until the code is exchanged.
            CREATE TABLE IF NOT EXISTS grant_identities (
                grant_id TEXT PRIMARY KEY,
                jobber_user_id TEXT,
                jobber_user_name TEXT,
                jobber_account_id TEXT,
                created_at REAL NOT NULL
            );

            -- One row per tool call. Rows carry their own copy of the user's identity so
            -- they stay meaningful after the connection is revoked.
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                connection TEXT,
                jobber_user_id TEXT,
                jobber_user_name TEXT,
                jobber_account_id TEXT,
                tool TEXT NOT NULL,
                kind TEXT NOT NULL,
                outcome TEXT NOT NULL,
                error TEXT,
                duration_ms INTEGER,
                args_json TEXT
            );
            CREATE INDEX IF NOT EXISTS audit_log_ts ON audit_log (ts);

            CREATE TABLE IF NOT EXISTS shared_jobber_tokens (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                jobber_access_token TEXT NOT NULL,
                jobber_refresh_token TEXT,
                expires_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS pending_auth (
                state_key TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                redirect_uri_provided_explicitly INTEGER NOT NULL,
                code_challenge TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                mcp_state TEXT,
                resource TEXT,
                created_at REAL NOT NULL
            );
        """)
        await self._migrate()
        await self.purge_stale()

    async def _migrate(self) -> None:
        """Bring a database created by an older version up to the current schema."""
        for table in ("access_tokens", "refresh_tokens"):
            cols = {r[1] for r in await self.db.execute_fetchall(f"PRAGMA table_info({table})")}
            if "grant_id" not in cols:
                await self.db.execute(f"ALTER TABLE {table} ADD COLUMN grant_id TEXT")
        # Superseded by jobber_grant_tokens; don't leave stale Jobber secrets behind.
        await self.db.execute("DROP TABLE IF EXISTS jobber_tokens")
        await self.db.commit()

    async def purge_stale(self) -> None:
        """Drop rows that can never be used again (run at startup)."""
        now = time.time()
        await self.db.execute("DELETE FROM access_tokens WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))
        await self.db.execute("DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))
        await self.db.execute("DELETE FROM authorization_codes WHERE expires_at < ?", (now,))
        await self.db.execute("DELETE FROM pending_auth WHERE created_at < ?", (now - 3600,))
        await self.db.execute(
            "DELETE FROM jobber_grant_tokens WHERE grant_id LIKE 'authcode:%' AND created_at < ?",
            (now - 3600,),
        )
        # A grant with no MCP refresh token can no longer be reached by anyone.
        await self.db.execute(
            """DELETE FROM jobber_grant_tokens
               WHERE grant_id NOT LIKE 'authcode:%'
                 AND grant_id NOT IN (SELECT grant_id FROM refresh_tokens WHERE grant_id IS NOT NULL)"""
        )
        await self.db.execute(
            "DELETE FROM grant_identities WHERE grant_id LIKE 'authcode:%' AND created_at < ?",
            (now - 3600,),
        )
        await self.db.execute(
            """DELETE FROM grant_identities
               WHERE grant_id NOT LIKE 'authcode:%'
                 AND grant_id NOT IN (SELECT grant_id FROM refresh_tokens WHERE grant_id IS NOT NULL)"""
        )
        retention_days = self._audit_retention_days()
        if retention_days > 0:
            await self.db.execute(
                "DELETE FROM audit_log WHERE ts < ?", (now - retention_days * 86400,)
            )
        await self.db.commit()

    @staticmethod
    def _audit_retention_days() -> int:
        """Days to keep audit_log rows (AUDIT_RETENTION_DAYS, default 365; 0 keeps forever)."""
        try:
            return int(os.environ.get("AUDIT_RETENTION_DAYS", "365"))
        except ValueError:
            return 365

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    @property
    def db(self) -> aiosqlite.Connection:
        assert self._db is not None, "TokenStore not initialized"
        return self._db

    # --- Client Registration ---

    async def get_client(self, client_id: str) -> dict | None:
        row = await self.db.execute_fetchall(
            "SELECT client_info_json FROM clients WHERE client_id = ?",
            (client_id,),
        )
        if not row:
            return None
        return json.loads(row[0][0])

    async def save_client(self, client_id: str, client_info: dict) -> None:
        await self.db.execute(
            "INSERT OR REPLACE INTO clients (client_id, client_info_json) VALUES (?, ?)",
            (client_id, json.dumps(client_info)),
        )
        await self.db.commit()

    # --- Pending Auth (for Jobber OAuth callback) ---

    async def save_pending_auth(
        self,
        state_key: str,
        client_id: str,
        redirect_uri: str,
        redirect_uri_provided_explicitly: bool,
        code_challenge: str,
        scopes: list[str],
        mcp_state: str | None,
        resource: str | None,
    ) -> None:
        await self.db.execute(
            """INSERT OR REPLACE INTO pending_auth
               (state_key, client_id, redirect_uri, redirect_uri_provided_explicitly,
                code_challenge, scopes_json, mcp_state, resource, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                state_key,
                client_id,
                redirect_uri,
                int(redirect_uri_provided_explicitly),
                code_challenge,
                json.dumps(scopes),
                mcp_state,
                resource,
                time.time(),
            ),
        )
        await self.db.commit()

    async def get_pending_auth(self, state_key: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM pending_auth WHERE state_key = ?",
            (state_key,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "state_key": row[0],
            "client_id": row[1],
            "redirect_uri": row[2],
            "redirect_uri_provided_explicitly": bool(row[3]),
            "code_challenge": row[4],
            "scopes": json.loads(row[5]),
            "mcp_state": row[6],
            "resource": row[7],
            "created_at": row[8],
        }

    async def delete_pending_auth(self, state_key: str) -> None:
        await self.db.execute("DELETE FROM pending_auth WHERE state_key = ?", (state_key,))
        await self.db.commit()

    # --- Authorization Codes ---

    async def save_authorization_code(
        self,
        code: str,
        client_id: str,
        scopes: list[str],
        expires_at: float,
        code_challenge: str,
        redirect_uri: str,
        redirect_uri_provided_explicitly: bool,
        resource: str | None,
    ) -> None:
        await self.db.execute(
            """INSERT INTO authorization_codes
               (code, client_id, scopes_json, expires_at, code_challenge,
                redirect_uri, redirect_uri_provided_explicitly, resource)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                code,
                client_id,
                json.dumps(scopes),
                expires_at,
                code_challenge,
                redirect_uri,
                int(redirect_uri_provided_explicitly),
                resource,
            ),
        )
        await self.db.commit()

    async def get_authorization_code(self, code: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM authorization_codes WHERE code = ?",
            (code,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "code": row[0],
            "client_id": row[1],
            "scopes": json.loads(row[2]),
            "expires_at": row[3],
            "code_challenge": row[4],
            "redirect_uri": row[5],
            "redirect_uri_provided_explicitly": bool(row[6]),
            "resource": row[7],
        }

    async def delete_authorization_code(self, code: str) -> None:
        await self.db.execute("DELETE FROM authorization_codes WHERE code = ?", (code,))
        await self.db.commit()

    # --- Access Tokens ---

    async def save_access_token(
        self,
        token: str,
        client_id: str,
        scopes: list[str],
        expires_at: int | None,
        resource: str | None,
        grant_id: str | None = None,
    ) -> None:
        await self.db.execute(
            """INSERT INTO access_tokens (token, client_id, scopes_json, expires_at, resource, grant_id)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (token, client_id, json.dumps(scopes), expires_at, resource, grant_id),
        )
        await self.db.commit()

    async def get_access_token(self, token: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM access_tokens WHERE token = ?",
            (token,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "token": row[0],
            "client_id": row[1],
            "scopes": json.loads(row[2]),
            "expires_at": row[3],
            "resource": row[4],
            "grant_id": row[5],
        }

    async def delete_access_token(self, token: str) -> None:
        await self.db.execute("DELETE FROM access_tokens WHERE token = ?", (token,))
        await self.db.commit()

    # --- Refresh Tokens ---

    async def save_refresh_token(
        self,
        token: str,
        client_id: str,
        scopes: list[str],
        expires_at: int | None = None,
        grant_id: str | None = None,
    ) -> None:
        await self.db.execute(
            """INSERT INTO refresh_tokens (token, client_id, scopes_json, expires_at, grant_id)
               VALUES (?, ?, ?, ?, ?)""",
            (token, client_id, json.dumps(scopes), expires_at, grant_id),
        )
        await self.db.commit()

    async def get_refresh_token(self, token: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM refresh_tokens WHERE token = ?",
            (token,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "token": row[0],
            "client_id": row[1],
            "scopes": json.loads(row[2]),
            "expires_at": row[3],
            "grant_id": row[4],
        }

    async def delete_refresh_token(self, token: str) -> None:
        await self.db.execute("DELETE FROM refresh_tokens WHERE token = ?", (token,))
        await self.db.commit()

    # --- MCP grants (one per authorized connection) ---

    async def delete_mcp_tokens_for_grant(self, grant_id: str) -> None:
        """Revoke every MCP access and refresh token issued under this grant."""
        await self.db.execute("DELETE FROM access_tokens WHERE grant_id = ?", (grant_id,))
        await self.db.execute("DELETE FROM refresh_tokens WHERE grant_id = ?", (grant_id,))
        await self.db.execute("DELETE FROM grant_identities WHERE grant_id = ?", (grant_id,))
        await self.db.commit()

    async def delete_access_tokens_for_grant(self, grant_id: str) -> None:
        await self.db.execute("DELETE FROM access_tokens WHERE grant_id = ?", (grant_id,))
        await self.db.commit()

    # --- Jobber Tokens (upstream tokens, one row per grant) ---

    async def save_grant_jobber_tokens(
        self,
        grant_id: str,
        jobber_access_token: str,
        jobber_refresh_token: str | None,
        expires_at: int | None,
    ) -> None:
        await self.db.execute(
            """INSERT OR REPLACE INTO jobber_grant_tokens
               (grant_id, jobber_access_token, jobber_refresh_token, expires_at, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (grant_id, jobber_access_token, jobber_refresh_token, expires_at, time.time()),
        )
        await self.db.commit()

    async def get_grant_jobber_tokens(self, grant_id: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM jobber_grant_tokens WHERE grant_id = ?",
            (grant_id,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "grant_id": row[0],
            "jobber_access_token": row[1],
            "jobber_refresh_token": row[2],
            "expires_at": row[3],
        }

    async def delete_grant_jobber_tokens(self, grant_id: str) -> None:
        await self.db.execute("DELETE FROM jobber_grant_tokens WHERE grant_id = ?", (grant_id,))
        await self.db.commit()

    # --- Audit trail ---

    async def save_grant_identity(
        self, grant_id: str, user_id: str | None, user_name: str | None, account_id: str | None
    ) -> None:
        await self.db.execute(
            """INSERT OR REPLACE INTO grant_identities
               (grant_id, jobber_user_id, jobber_user_name, jobber_account_id, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (grant_id, user_id, user_name, account_id, time.time()),
        )
        await self.db.commit()

    async def pop_grant_identity(self, grant_id: str) -> dict | None:
        rows = await self.db.execute_fetchall(
            """SELECT jobber_user_id, jobber_user_name, jobber_account_id
               FROM grant_identities WHERE grant_id = ?""",
            (grant_id,),
        )
        if not rows:
            return None
        await self.db.execute("DELETE FROM grant_identities WHERE grant_id = ?", (grant_id,))
        await self.db.commit()
        return {"user_id": rows[0][0], "user_name": rows[0][1], "account_id": rows[0][2]}

    async def get_caller_identity(self, mcp_access_token: str) -> dict:
        """Who is behind this MCP access token? Fields are None when unknown."""
        rows = await self.db.execute_fetchall(
            """SELECT a.grant_id, g.jobber_user_id, g.jobber_user_name, g.jobber_account_id
               FROM access_tokens a
               LEFT JOIN grant_identities g ON g.grant_id = a.grant_id
               WHERE a.token = ?""",
            (mcp_access_token,),
        )
        if not rows:
            return {"grant_id": None, "user_id": None, "user_name": None, "account_id": None}
        r = rows[0]
        return {"grant_id": r[0], "user_id": r[1], "user_name": r[2], "account_id": r[3]}

    async def record_audit(
        self,
        *,
        connection: str | None,
        user_id: str | None,
        user_name: str | None,
        account_id: str | None,
        tool: str,
        kind: str,
        outcome: str,
        error: str | None,
        duration_ms: int,
        args_json: str,
    ) -> None:
        await self.db.execute(
            """INSERT INTO audit_log
               (ts, connection, jobber_user_id, jobber_user_name, jobber_account_id,
                tool, kind, outcome, error, duration_ms, args_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                time.time(), connection, user_id, user_name, account_id,
                tool, kind, outcome, error, duration_ms, args_json,
            ),
        )
        await self.db.commit()

    # --- Shared Jobber Tokens (single-tenant mode) ---

    async def save_shared_jobber_tokens(
        self,
        jobber_access_token: str,
        jobber_refresh_token: str | None,
        expires_at: int | None,
    ) -> None:
        await self.db.execute(
            """INSERT OR REPLACE INTO shared_jobber_tokens
               (id, jobber_access_token, jobber_refresh_token, expires_at)
               VALUES (1, ?, ?, ?)""",
            (jobber_access_token, jobber_refresh_token, expires_at),
        )
        await self.db.commit()

    async def get_shared_jobber_tokens(self) -> dict | None:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM shared_jobber_tokens WHERE id = 1",
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "jobber_access_token": row[1],
            "jobber_refresh_token": row[2],
            "expires_at": row[3],
        }

    async def delete_shared_jobber_tokens(self) -> None:
        await self.db.execute("DELETE FROM shared_jobber_tokens WHERE id = 1")
        await self.db.commit()

    # --- Helpers ---

    @staticmethod
    def generate_token() -> str:
        """Generate a cryptographically secure token (>=160 bits entropy)."""
        return secrets.token_urlsafe(32)
