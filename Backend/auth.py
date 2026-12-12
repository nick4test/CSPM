"""Authentication for the CDE API: PBKDF2 password hashing, JWT bearer tokens,
long-lived API keys (`csk_...`) and a SQLite-backed user store (see db.py).

No framework coupling beyond FastAPI, so the module can be unit tested on its own.
Tokens are HS256 JWTs signed with a secret that is read from $CSPM_JWT_SECRET or
generated once and persisted with 0600 permissions -- never committed.

API keys are the non-expiring credential for MCP clients and scripts: they are
accepted anywhere a bearer JWT is (`Authorization: Bearer csk_...` or the
`X-API-Key` header), are stored as sha256 hashes, and can be revoked at will.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import uuid
from pathlib import Path

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

import db

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DATA_DIR = Path(os.getenv("CSPM_DATA_DIR") or (Path(__file__).parent / "data"))
SECRET_PATH = DATA_DIR / ".jwt_secret"

JWT_ALG = "HS256"
JWT_ISS = "cspm-api"
JWT_AUD = "cspm-frontend"

ACCESS_TTL = int(os.getenv("CSPM_ACCESS_TTL", 3600))          # 1 hour
REFRESH_TTL = int(os.getenv("CSPM_REFRESH_TTL", 604800))      # 7 days

PBKDF2_ALGO = "pbkdf2_sha256"
PBKDF2_ROUNDS = int(os.getenv("CSPM_PBKDF2_ROUNDS", 600_000))

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
MIN_PASSWORD = 8
MAX_PASSWORD = 256

LOGIN_WINDOW = 300          # brute-force accounting window, seconds
LOGIN_MAX_ATTEMPTS = 10     # per ip+username inside the window

_secret_lock = threading.Lock()


def get_secret():
    """Return the signing secret, creating and persisting one on first use."""
    env = os.getenv("CSPM_JWT_SECRET")
    if env:
        if len(env.encode()) < 32:
            raise RuntimeError("CSPM_JWT_SECRET must be at least 32 bytes")
        return env.encode()

    with _secret_lock:
        if not SECRET_PATH.exists():
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            fd = os.open(SECRET_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_urlsafe(48).encode())
        return SECRET_PATH.read_bytes().strip()


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def _b64e(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password):
    """PBKDF2-HMAC-SHA256, per-user salt, encoded as a self-describing string."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"{PBKDF2_ALGO}${PBKDF2_ROUNDS}${_b64e(salt)}${_b64e(dk)}"


def verify_password(password, stored):
    """Constant-time verification; never raises on a malformed stored hash."""
    try:
        algo, rounds, salt_b64, dk_b64 = stored.split("$")
        if algo != PBKDF2_ALGO:
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), _b64d(salt_b64), int(rounds)
        )
    except (AttributeError, ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, _b64d(dk_b64))


# ---------------------------------------------------------------------------
# User store (SQLite, guarded by a re-entrant lock)
# ---------------------------------------------------------------------------

USER_FIELDS = ("id", "username", "password_hash", "role", "created_at", "last_login")


def _user_row(row):
    """A user dict shaped exactly like the old JSON record (minus `refresh`)."""
    if row is None:
        return None
    return {k: row[k] for k in USER_FIELDS}


class UserStore:
    def __init__(self, database=None):
        self.db = database if database is not None else DB

    def _key(self, username):
        return username.strip().lower()

    # -- reads ------------------------------------------------------------

    def get_by_username(self, username):
        return _user_row(
            self.db.query_one(
                "SELECT * FROM users WHERE username_key = ?",
                (self._key(username),),
            )
        )

    def get_by_id(self, user_id):
        return _user_row(
            self.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        )

    def count(self):
        return self.db.query_one("SELECT COUNT(*) AS n FROM users")["n"]

    # -- writes -----------------------------------------------------------

    def create_user(self, username, password, role="user"):
        username = username.strip()
        if not USERNAME_RE.match(username):
            raise ValueError(
                "username must be 3-32 characters using letters, digits, '.', '_' or '-'"
            )
        if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            raise ValueError(
                f"password must be {MIN_PASSWORD}-{MAX_PASSWORD} characters"
            )

        user = {
            "id": uuid.uuid4().hex,
            "username": username,
            "password_hash": hash_password(password),
            "role": role,
            "created_at": _now(),
            "last_login": None,
        }
        try:
            self.db.execute(
                "INSERT INTO users (id, username_key, username, password_hash,"
                " role, created_at, last_login) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    user["id"],
                    self._key(username),
                    username,
                    user["password_hash"],
                    role,
                    user["created_at"],
                    None,
                ),
            )
        except Exception as e:  # sqlite3.IntegrityError: username_key UNIQUE
            if "username_key" in str(e) or "UNIQUE" in str(e):
                raise LookupError("username already taken") from e
            raise
        return user

    def touch_login(self, user_id):
        """Stamp last_login and return the refreshed user (or None)."""
        self.db.execute(
            "UPDATE users SET last_login = ? WHERE id = ?",
            (_now(), user_id),
        )
        return self.get_by_id(user_id)

    # -- refresh tokens ----------------------------------------------------

    def add_refresh(self, user, token):
        self.db.execute(
            "INSERT OR REPLACE INTO refresh_tokens"
            " (jti, user_id, hash, expires_at, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                token["jti"],
                user["id"],
                token["hash"],
                token["expires_at"],
                _now(),
            ),
        )
        self._prune(user["id"])

    def consume_refresh(self, user_id, jti, presented_hash):
        """Single-use rotation: the presented token is removed when it matches."""
        row = self.db.query_one(
            "SELECT * FROM refresh_tokens WHERE jti = ? AND user_id = ?",
            (jti, user_id),
        )
        if row is None:
            return None
        if row["expires_at"] <= time.time():
            self.db.execute("DELETE FROM refresh_tokens WHERE jti = ?", (jti,))
            return None
        if not hmac.compare_digest(row["hash"], presented_hash):
            return None
        self.db.execute("DELETE FROM refresh_tokens WHERE jti = ?", (jti,))
        self._prune(user_id)
        return self.get_by_id(user_id)

    def revoke_refresh(self, user_id, jti=None):
        if jti is None:
            self.db.execute(
                "DELETE FROM refresh_tokens WHERE user_id = ?", (user_id,)
            )
        else:
            self.db.execute(
                "DELETE FROM refresh_tokens WHERE user_id = ? AND jti = ?",
                (user_id, jti),
            )

    def _prune(self, user_id):
        self.db.execute(
            "DELETE FROM refresh_tokens WHERE expires_at <= ?", (time.time(),)
        )


DB = db.Database()
STORE = UserStore()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def public_user(user):
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user.get("role", "user"),
        "created_at": user.get("created_at"),
        "last_login": user.get("last_login"),
    }


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

class AuthError(HTTPException):
    def __init__(self, detail="invalid credentials"):
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED,
                         detail=detail,
                         headers={"WWW-Authenticate": "Bearer"})


def _encode(user, typ, ttl):
    now = int(time.time())
    jti = uuid.uuid4().hex
    payload = {
        "sub": user["id"],
        "username": user["username"],
        "role": user.get("role", "user"),
        "typ": typ,
        "jti": jti,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "iss": JWT_ISS,
        "aud": JWT_AUD,
    }
    return jwt.encode(payload, get_secret(), algorithm=JWT_ALG), jti, now + ttl


def issue_tokens(user):
    """Return the access/refresh pair plus the hashed refresh record to store."""
    access, _, access_exp = _encode(user, "access", ACCESS_TTL)
    refresh, refresh_jti, refresh_exp = _encode(user, "refresh", REFRESH_TTL)
    refresh_hash = hashlib.sha256(refresh.encode()).hexdigest()
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": access_exp - int(time.time()),
        "refresh_expires_in": refresh_exp - int(time.time()),
    }, {"jti": refresh_jti, "hash": refresh_hash, "expires_at": refresh_exp}


def decode_token(token, expected_type="access"):
    """Decode and validate a token. Raises AuthError on any problem."""
    try:
        claims = jwt.decode(
            token,
            get_secret(),
            algorithms=[JWT_ALG],       # pinned: rejects alg=none / key confusion
            audience=JWT_AUD,
            issuer=JWT_ISS,
            options={"require": ["exp", "iat", "nbf", "sub", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        raise AuthError("token expired")
    except jwt.InvalidTokenError:
        raise AuthError("invalid token")
    if claims.get("typ") != expected_type:
        raise AuthError(f"expected a {expected_type} token")
    return claims


# ---------------------------------------------------------------------------
# Login throttling (in-process; enough for a single-worker deployment)
# ---------------------------------------------------------------------------

_attempts = {}
_attempt_lock = threading.Lock()


def check_rate_limit(key):
    now = time.time()
    with _attempt_lock:
        hits = [t for t in _attempts.get(key, []) if now - t < LOGIN_WINDOW]
        if len(hits) >= LOGIN_MAX_ATTEMPTS:
            retry = int(LOGIN_WINDOW - (now - hits[0])) + 1
            _attempts[key] = hits
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="too many failed login attempts",
                headers={"Retry-After": str(retry)},
            )
        _attempts[key] = hits


def record_failure(key):
    with _attempt_lock:
        _attempts.setdefault(key, []).append(time.time())


def clear_failures(key):
    with _attempt_lock:
        _attempts.pop(key, None)


def login(username, password, ip):
    """Verify credentials. Raises ValueError on bad input, AuthError on mismatch."""
    if not isinstance(username, str) or not isinstance(password, str):
        raise AuthError()
    key = f"{ip}|{username.strip().lower()}"
    check_rate_limit(key)

    user = STORE.get_by_username(username)
    ok = user is not None and verify_password(password, user["password_hash"])
    if not ok:
        record_failure(key)
        raise AuthError()

    clear_failures(key)
    return STORE.touch_login(user["id"]) or user


# ---------------------------------------------------------------------------
# API keys (long-lived, revocable credentials for MCP clients and scripts)
# ---------------------------------------------------------------------------

API_KEY_PREFIX = "csk_"
API_KEY_RE = re.compile(r"^csk_[A-Za-z0-9_-]{32,128}$")
KEY_LASTUSED_THROTTLE = 600  # seconds between last_used_at writes per key


def is_api_key(value):
    """Structural check for a presented credential (`csk_...`)."""
    return isinstance(value, str) and bool(API_KEY_RE.match(value.strip()))


def hash_api_key(key):
    return hashlib.sha256(key.strip().encode()).hexdigest()


def key_view(record):
    """Public metadata for one key - the plaintext exists only at creation."""
    return {
        "id": record["id"],
        "name": record.get("name", ""),
        "created_at": record.get("created_at", ""),
        "expires_at": record.get("expires_at"),
        "last_used_at": record.get("last_used_at"),
        "revoked": bool(record.get("revoked")),
    }


class ApiKeyStore:
    """SQLite store of hashed API keys."""

    def __init__(self, database=None):
        self.db = database if database is not None else DB

    def create(self, user_id, name="", expires_in=0):
        """Mint a new key. The plaintext is returned once and never stored."""
        key = API_KEY_PREFIX + secrets.token_urlsafe(32)
        record = {
            "id": uuid.uuid4().hex,
            "user_id": user_id,
            "name": (name or "").strip()[:64] or "unnamed",
            "hash": hash_api_key(key),
            "created_at": _now(),
            "expires_at": int(time.time()) + int(expires_in) if expires_in else None,
            "last_used_at": None,
            "last_used_at_epoch": None,
            "revoked": False,
        }
        self.db.execute(
            "INSERT INTO api_keys (id, user_id, name, hash, created_at,"
            " expires_at, last_used_at, last_used_at_epoch, revoked)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (
                record["id"],
                record["user_id"],
                record["name"],
                record["hash"],
                record["created_at"],
                record["expires_at"],
                None,
                None,
            ),
        )
        return {"key": key, **key_view(record)}

    def list_for(self, user_id):
        rows = self.db.query(
            "SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        )
        return [key_view(dict(r)) for r in rows]

    def revoke(self, user_id, key_id):
        """Revoke one of this user's keys; returns False when unknown."""
        if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{32}", key_id):
            return False
        cur = self.db.execute(
            "UPDATE api_keys SET revoked = 1 WHERE id = ? AND user_id = ?",
            (key_id, user_id),
        )
        return cur.rowcount > 0

    def verify(self, presented):
        """Return the owning user id for a valid key, else None.

        Revoked, expired and unknown keys all fail; the sha256 comparison is
        constant-time and `last_used_at` is only written once per throttle window.
        """
        if not is_api_key(presented):
            return None
        digest = hash_api_key(presented)
        row = self.db.query_one("SELECT * FROM api_keys WHERE hash = ?", (digest,))
        if row is None:
            return None
        if not hmac.compare_digest(row["hash"], digest):
            return None
        if row["revoked"]:
            return None
        expires_at = row["expires_at"]
        if expires_at and expires_at <= time.time():
            return None
        last = row["last_used_at_epoch"] or 0
        if time.time() - last >= KEY_LASTUSED_THROTTLE:
            self.db.execute(
                "UPDATE api_keys SET last_used_at = ?, last_used_at_epoch = ?"
                " WHERE id = ?",
                (_now(), time.time(), row["id"]),
            )
        return row["user_id"]


KEYS = ApiKeyStore()


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
):
    """Authenticated caller: an API key (X-API-Key header or Bearer csk_...)
    or a bearer JWT. API keys carry the same identity - and therefore the same
    report - as a session for that user."""
    bearer_val = ""
    if creds is not None and (creds.scheme or "").lower() == "bearer":
        bearer_val = creds.credentials
    presented_key = (request.headers.get("x-api-key") or "").strip()
    if not presented_key and is_api_key(bearer_val):
        presented_key = bearer_val.strip()

    if presented_key:
        user_id = KEYS.verify(presented_key)
        user = STORE.get_by_id(user_id) if user_id else None
        if not user:
            raise AuthError("invalid or expired api key")
        return user

    if not bearer_val:
        raise AuthError("missing bearer token")
    claims = decode_token(bearer_val)
    user = STORE.get_by_id(claims["sub"])
    if not user:
        raise AuthError("unknown user")
    return user


def get_current_user_id(user=Depends(get_current_user)):
    return user["id"]


def client_ip(request: Request):
    return request.client.host if request.client else "unknown"