"""Database access for Domain Pack #1, standard library only.

Every call runs through psql in a single transaction, after `SET ROLE` to one
Core plane role (openguard_app or openguard_guidance). The login role named
by the libpq environment (PGUSER etc.) must be a member of that plane role.

Values are never interpolated into SQL text. They are passed as psql
variables and referenced as :'name', which psql quotes as a literal.
"""

import json
import os
import re
import shutil
import subprocess

_ERROR = re.compile(r"ERROR:\s+([0-9A-Z]{5}):\s+(.*)")
_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
PLANE_ROLES = ("openguard_app", "openguard_guidance")


class DbError(Exception):
    """A database error with its SQLSTATE, so callers can tell which guard fired."""

    def __init__(self, sqlstate, message):
        super().__init__("%s: %s" % (sqlstate, message))
        self.sqlstate = sqlstate
        self.message = message


def _psql_path():
    pg_bin = os.environ.get("PG_BIN")
    if pg_bin:
        return os.path.join(pg_bin, "psql")
    found = shutil.which("psql")
    if found:
        return found
    app = "/Applications/Postgres.app/Contents/Versions/latest/bin/psql"
    if os.path.exists(app):
        return app
    raise RuntimeError("psql not found: install PostgreSQL 14+ or set PG_BIN")


class Database:
    def __init__(self, role, timeout=30, pguser=None):
        """`pguser` overrides the login role, e.g. a separate login for the guidance plane."""
        if role not in PLANE_ROLES:
            raise ValueError("role must be one of %s" % (PLANE_ROLES,))
        self.role = role
        self.timeout = timeout
        self.psql = _psql_path()
        self.env = dict(os.environ)
        if pguser:
            self.env["PGUSER"] = pguser

    def transaction(self, statements, params=None):
        """Run statements in one transaction and return the rows of the last one.

        `statements` is a list of SQL strings. The last one must be a query;
        its rows are returned as a list of dicts.
        """
        params = params or {}
        args = [self.psql, "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "--single-transaction"]
        for name, value in params.items():
            if not _NAME.match(name):
                raise ValueError("bad parameter name %r" % name)
            if value is None:
                raise ValueError("parameter %r is None; pass SQL NULL explicitly in the statement" % name)
            text = value if isinstance(value, str) else json.dumps(value) if isinstance(value, (dict, list)) else str(value)
            if "\x00" in text:
                raise ValueError("parameter %r contains NUL" % name)
            args += ["-v", "%s=%s" % (name, text)]
        *head, last = statements
        script = ["\\set VERBOSITY verbose", "SET ROLE %s;" % self.role]
        script += [s.rstrip().rstrip(";") + ";" for s in head]
        # jsonb renders on one line (json_agg puts newlines between elements).
        script.append("SELECT coalesce(jsonb_agg(t), '[]'::jsonb) FROM (%s) t;" % last.rstrip().rstrip(";"))
        proc = subprocess.run(args, input="\n".join(script) + "\n", capture_output=True, text=True,
                              timeout=self.timeout, env=self.env)
        if proc.returncode != 0:
            match = _ERROR.search(proc.stderr)
            if match:
                raise DbError(match.group(1), match.group(2).strip())
            raise DbError("XX000", proc.stderr.strip() or "psql failed")
        out = [line for line in proc.stdout.splitlines() if line.strip()]
        return json.loads(out[-1]) if out else []

    def query(self, sql, **params):
        return self.transaction([sql], params)

    def one(self, sql, **params):
        rows = self.query(sql, **params)
        return rows[0] if rows else None
