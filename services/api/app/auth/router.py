import os, re, jwt, httpx, secrets, logging
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode, quote
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse
from app.auth.models import LoginRequest, TokenResponse
from app.core.audit import audit

log = logging.getLogger(__name__)
router = APIRouter()

AUTH_ENABLED       = os.getenv("AUTH_ENABLED", "false").lower() == "true"
SECRET_KEY         = os.getenv("SECRET_KEY", "changeme")

# SECURITY: every JWT is HS256-signed with SECRET_KEY. With the shipped
# default ("changeme") anyone can mint an admin token offline, so refuse to
# start rather than run "authenticated" with a publicly known signing key.
if AUTH_ENABLED and (SECRET_KEY.lower().startswith("change") or len(SECRET_KEY) < 32):
    raise RuntimeError(
        "AUTH_ENABLED=true requires SECRET_KEY to be set to a random value of at "
        "least 32 characters (e.g. `openssl rand -hex 32`)."
    )
JWT_EXPIRE_HOURS   = int(os.getenv("JWT_EXPIRE_HOURS", "8"))
LOCAL_ADMIN_USER   = os.getenv("LOCAL_ADMIN_USERNAME", "admin")
LOCAL_ADMIN_PASS   = os.getenv("LOCAL_ADMIN_PASSWORD", "")
AZURE_TENANT_ID    = os.getenv("AZURE_TENANT_ID", "")
AZURE_CLIENT_ID    = os.getenv("AZURE_CLIENT_ID", "")
AZURE_CLIENT_SECRET= os.getenv("AZURE_CLIENT_SECRET", "")
APP_BASE_URL       = os.getenv("APP_BASE_URL", "http://localhost:3000")

MSAL_REDIRECT_URI  = f"{APP_BASE_URL}/api/v1/auth/callback"
MSAL_AUTH_URL      = f"https://login.microsoftonline.com/{AZURE_TENANT_ID}/oauth2/v2.0/authorize"
MSAL_TOKEN_URL     = f"https://login.microsoftonline.com/{AZURE_TENANT_ID}/oauth2/v2.0/token"
MSAL_SCOPES        = "openid profile email User.Read"
# Comma-separated UPNs that get role=admin on Microsoft sign-in. Every other
# MSAL user starts as viewer and can be promoted from the Users page.
MSAL_ADMIN_USERS   = {u.strip().lower() for u in os.getenv("MSAL_ADMIN_USERS", "").split(",") if u.strip()}
# Entra app roles (defined on the app registration, assigned to users or
# groups under Enterprise applications). Their values arrive in the ID
# token's `roles` claim and take precedence over MSAL_ADMIN_USERS and the
# Users page. MSAL_REQUIRE_APP_ROLE=true refuses sign-in without one.
MSAL_ADMIN_ROLE    = os.getenv("MSAL_ADMIN_ROLE", "EntraGuard.Admin").strip()
MSAL_VIEWER_ROLE   = os.getenv("MSAL_VIEWER_ROLE", "EntraGuard.Viewer").strip()
MSAL_REQUIRE_APP_ROLE = os.getenv("MSAL_REQUIRE_APP_ROLE", "false").lower() == "true"
MSAL_STATE_COOKIE  = "eg_oauth_state"
ROLE_SOURCE_ENTRA  = "entra_app_role"

# Misconfigurations that leave the app open or unusable are easy to miss in
# a wall of container logs — say so once, loudly, at startup.
if not AUTH_ENABLED:
    log.warning("AUTH_ENABLED=false: every API endpoint is open to anyone who can reach it. "
                "Set AUTH_ENABLED=true unless this instance is only reachable from a trusted network.")
elif not LOCAL_ADMIN_PASS and not (AZURE_TENANT_ID and AZURE_CLIENT_ID):
    log.warning("AUTH_ENABLED=true but neither LOCAL_ADMIN_PASSWORD nor Microsoft sign-in is configured: nobody can log in.")
elif LOCAL_ADMIN_PASS and len(LOCAL_ADMIN_PASS) < 12:
    log.warning("LOCAL_ADMIN_PASSWORD is shorter than 12 characters. Use a long random password for the built-in admin.")


def constant_time_equals(a: str, b: str) -> bool:
    # compare_digest raises TypeError on non-ASCII str, which turned any
    # login with e.g. "é" in the password into a 500 — compare bytes instead.
    return secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def create_token(payload: dict, expires_hours: int = JWT_EXPIRE_HOURS) -> str:
    exp = datetime.now(timezone.utc) + timedelta(hours=expires_hours)
    return jwt.encode({**payload, "exp": exp, "iat": datetime.now(timezone.utc)},
                      SECRET_KEY, algorithm="HS256")


def verify_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid token")


def get_token_from_request(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    token = request.cookies.get("eg_token")
    if token:
        return token
    raise HTTPException(401, "Not authenticated")


def _current_account(claims: dict) -> dict:
    """Re-checks the signed-in account against the user store on every
    request. A JWT is valid for JWT_EXPIRE_HOURS, so without this a user who
    was disabled, deleted or demoted kept their old access (and old role)
    until the token expired. The role always comes from the store, never
    from the token. Imported lazily because routers/users.py imports this
    module."""
    from app.routers.users import load_users, msal_store_key
    if claims.get("auth_type") == "msal":
        upn = (claims.get("email") or "").lower()
        record = load_users().get(msal_store_key(upn))
        if record is not None and not record.get("active", True):
            raise HTTPException(401, "Account is disabled or no longer exists")
        from_entra = record is not None and record.get("role_source") == ROLE_SOURCE_ENTRA
        if MSAL_REQUIRE_APP_ROLE and not from_entra:
            raise HTTPException(401, "An EntraGuard app role assignment is required")
        # An Entra app role is authoritative: an Entra viewer stays a viewer
        # even if listed in MSAL_ADMIN_USERS.
        if not from_entra and upn in MSAL_ADMIN_USERS:
            return {**claims, "role": "admin"}
    else:
        record = load_users().get(claims.get("sub"))
    if record is None or not record.get("active", True):
        raise HTTPException(401, "Account is disabled or no longer exists")
    return {**claims, "role": record.get("role", "viewer")}


def require_auth(request: Request):
    """Dependency — skip if AUTH_ENABLED is false"""
    if not AUTH_ENABLED:
        return {"sub": "anonymous", "name": "Anonymous", "auth_type": "disabled", "role": "admin"}
    token = get_token_from_request(request)
    return _current_account(verify_token(token))


def require_admin(user=Depends(require_auth)):
    """Dependency for every state-changing endpoint. Role-only check — see
    the history note in UPGRADE-NOTES.md about the old De Morgan bug."""
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin access required")
    return user


def _login_error_redirect(code: str) -> RedirectResponse:
    return RedirectResponse(f"{APP_BASE_URL}/login?error={quote(code, safe='')}")


def role_from_app_roles(app_roles) -> str | None:
    """Maps the ID token's `roles` claim to an EntraGuard role. Admin wins
    if both are assigned; any other app role value is ignored."""
    if not isinstance(app_roles, (list, tuple)):
        return None
    values = {r for r in app_roles if isinstance(r, str)}
    if MSAL_ADMIN_ROLE and MSAL_ADMIN_ROLE in values:
        return "admin"
    if MSAL_VIEWER_ROLE and MSAL_VIEWER_ROLE in values:
        return "viewer"
    return None


_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def id_token_claims(id_token: str, expected_oid: str | None = None) -> dict:
    """Claims from the ID token returned by the token endpoint. The token
    comes straight from login.microsoftonline.com over TLS in exchange for
    our client secret, so per OIDC Core 3.1.3.7 the TLS server check stands
    in for the signature check; the audience, tenant, expiry and user are
    still verified so a token for another app, tenant or user is refused."""
    if not id_token:
        raise ValueError("token response had no id_token")
    claims = jwt.decode(id_token, options={"verify_signature": False, "verify_exp": True,
                                           "verify_aud": True}, audience=AZURE_CLIENT_ID)
    if _GUID_RE.match(AZURE_TENANT_ID or "") and claims.get("tid", "").lower() != AZURE_TENANT_ID.lower():
        raise ValueError("id_token is for a different tenant")
    if expected_oid and claims.get("oid") != expected_oid:
        raise ValueError("id_token is for a different user")
    return claims


def _resolve_msal_role(upn: str, display_name: str, app_roles=None) -> str:
    """Decides the role at Microsoft sign-in and records it in the shared
    JSON user store (as msal:<upn>), which every later request re-reads.

    1. An EntraGuard app role in the ID token decides the role and is saved
       with role_source=entra_app_role, so the Users page can't override it.
    2. No app role: with MSAL_REQUIRE_APP_ROLE=true sign-in is refused. A
       user whose role came from Entra before has lost the assignment and
       drops to viewer. Otherwise MSAL_ADMIN_USERS, then the stored role,
       then viewer.
    Imported lazily because routers/users.py imports this module."""
    from app.routers.users import load_users, save_users, msal_store_key
    upn = (upn or "").lower()
    entra_role = role_from_app_roles(app_roles)
    users = load_users()
    key = msal_store_key(upn)
    record = users.get(key)
    is_new = record is None
    if is_new:
        record = {
            "username": key, "name": display_name or upn, "role": "viewer",
            "active": True, "builtin": False, "auth_type": "msal",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        users[key] = record
    elif not record.get("active", True):
        raise HTTPException(403, "Account is disabled")

    before = (record.get("role"), record.get("role_source"))
    if entra_role:
        record["role"], record["role_source"] = entra_role, ROLE_SOURCE_ENTRA
    else:
        if MSAL_REQUIRE_APP_ROLE:
            raise HTTPException(403, "No EntraGuard app role is assigned to this account")
        if record.get("role_source") == ROLE_SOURCE_ENTRA:
            record["role"] = "viewer"
            record.pop("role_source", None)
    if is_new:
        save_users(users)
        log.info("Registered Microsoft sign-in user %r as %s", upn, record["role"])
    elif (record.get("role"), record.get("role_source")) != before:
        save_users(users)
        if before[0] != record.get("role"):
            audit("role_changed", upn, old=before[0], new=record.get("role"),
                  source=record.get("role_source") or "store")

    if not entra_role and upn in MSAL_ADMIN_USERS:
        return "admin"
    return record.get("role", "viewer")


@router.get("/auth/config")
async def auth_config():
    """Returns auth configuration for the frontend to know what to show"""
    return {
        "auth_enabled": AUTH_ENABLED,
        "msal_enabled": bool(AZURE_TENANT_ID and AZURE_CLIENT_ID),
        "local_admin_enabled": bool(LOCAL_ADMIN_PASS),
        "msal_app_roles": {"admin": MSAL_ADMIN_ROLE, "viewer": MSAL_VIEWER_ROLE,
                           "required": MSAL_REQUIRE_APP_ROLE} if AUTH_ENABLED else None,
        "tenant_id": AZURE_TENANT_ID if AUTH_ENABLED else None,
        "client_id": AZURE_CLIENT_ID if AUTH_ENABLED else None,
    }


@router.post("/auth/login", response_model=TokenResponse)
async def local_login(req: LoginRequest):
    if not AUTH_ENABLED:
        raise HTTPException(400, "Authentication is not enabled")
    if not LOCAL_ADMIN_PASS:
        raise HTTPException(400, "Local admin account not configured. Set LOCAL_ADMIN_PASSWORD in .env")

    user_match = constant_time_equals(req.username.strip(), LOCAL_ADMIN_USER)
    pass_match = constant_time_equals(req.password, LOCAL_ADMIN_PASS)

    if not (user_match and pass_match):
        audit("login_failed", req.username, method="local")
        raise HTTPException(401, "Invalid username or password")

    user = {"sub": LOCAL_ADMIN_USER, "name": "Local Administrator", "auth_type": "local", "role": "admin"}
    token = create_token(user)
    audit("login", user, method="local")
    return TokenResponse(access_token=token, user=user)


# Note: POST /auth/login/extended is defined in app/routers/users.py, not here —
# that version checks both the env admin AND the JSON file-based user store
# users.py manages. Keeping only one definition avoids FastAPI route shadowing.


@router.get("/auth/msal/login")
async def msal_login():
    """Redirect user to Microsoft Entra ID login page"""
    if not AUTH_ENABLED:
        raise HTTPException(400, "Authentication is not enabled")
    if not AZURE_TENANT_ID or not AZURE_CLIENT_ID:
        raise HTTPException(400, "MSAL not configured. Set AZURE_TENANT_ID and AZURE_CLIENT_ID in .env")

    state = secrets.token_urlsafe(32)
    params = {
        "client_id": AZURE_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": MSAL_REDIRECT_URI,
        "response_mode": "query",
        "scope": MSAL_SCOPES,
        "state": state,
        "prompt": "select_account",
    }
    response = RedirectResponse(f"{MSAL_AUTH_URL}?{urlencode(params)}")
    # SECURITY: the state was previously generated but never checked, so the
    # callback would accept any attacker-initiated code (login CSRF). Bind
    # it to this browser and verify it in msal_callback.
    response.set_cookie(MSAL_STATE_COOKIE, state, httponly=True, samesite="lax",
                        max_age=600, secure=APP_BASE_URL.startswith("https://"))
    return response


@router.get("/auth/callback")
async def msal_callback(request: Request, code: str = None, state: str = None, error: str = None):
    """Handle Microsoft Entra ID OAuth callback"""
    if error:
        log.error(f"MSAL auth error: {error}")
        return _login_error_redirect(error)

    if not code:
        return _login_error_redirect("no_code")

    expected_state = request.cookies.get(MSAL_STATE_COOKIE)
    if not state or not expected_state or not secrets.compare_digest(state, expected_state):
        log.warning("MSAL callback rejected: missing or mismatched state")
        return _login_error_redirect("invalid_state")

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(MSAL_TOKEN_URL, data={
                "client_id": AZURE_CLIENT_ID,
                "client_secret": AZURE_CLIENT_SECRET,
                "code": code,
                "redirect_uri": MSAL_REDIRECT_URI,
                "grant_type": "authorization_code",
                "scope": MSAL_SCOPES,
            }, timeout=15)
            resp.raise_for_status()
            token_data = resp.json()

        access_token = token_data.get("access_token")
        async with httpx.AsyncClient() as client:
            me = await client.get("https://graph.microsoft.com/v1.0/me",
                                  headers={"Authorization": f"Bearer {access_token}"}, timeout=10)
            me.raise_for_status()
            profile = me.json()

        # Role: Entra app role from the ID token, else MSAL_ADMIN_USERS or
        # the shared user store. Nobody is an admin by default.
        claims = id_token_claims(token_data.get("id_token"), expected_oid=profile.get("id"))
        app_roles = claims.get("roles") or []
        upn = profile.get("userPrincipalName")
        user = {
            "sub": profile.get("id"),
            "name": profile.get("displayName"),
            "email": upn,
            "auth_type": "msal",
            "role": _resolve_msal_role(upn, profile.get("displayName"), app_roles),
        }

        eg_token = create_token(user)
        audit("login", user.get("email"), method="msal", role=user["role"],
              role_source="entra_app_role" if role_from_app_roles(app_roles) else "store")

        response = RedirectResponse(f"{APP_BASE_URL}/")
        response.set_cookie("eg_token", eg_token, httponly=True, samesite="lax",
                            max_age=JWT_EXPIRE_HOURS * 3600,
                            secure=APP_BASE_URL.startswith("https://"))
        response.delete_cookie(MSAL_STATE_COOKIE)
        return response

    except HTTPException as e:
        log.warning("MSAL login refused: %r", e.detail)
        return _login_error_redirect("no_app_role" if "app role" in str(e.detail) else "account_disabled")
    except Exception as e:
        log.error(f"MSAL callback error: {e}")
        return _login_error_redirect("auth_failed")


@router.post("/auth/logout")
async def logout():
    response = JSONResponse({"message": "Logged out"})
    response.delete_cookie("eg_token")
    return response


@router.get("/auth/me")
async def me(user=Depends(require_auth)):
    return user
