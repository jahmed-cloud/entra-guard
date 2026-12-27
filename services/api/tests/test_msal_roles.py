"""Microsoft sign-in roles: Entra app roles map to admin/viewer, nobody is an
admin by default, and an Entra assignment can't be overridden or kept after
it is removed. History: in builds before PR #1 every Microsoft sign-in
became an admin."""
import time

import jwt
import pytest

import app.auth.router as router
from conftest import bearer

OID = "11111111-1111-1111-1111-111111111111"
TENANT = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"


def id_token(roles=None, aud="client", oid=OID, tid=TENANT, exp_in=600):
    claims = {"aud": aud, "oid": oid, "tid": tid, "exp": int(time.time()) + exp_in,
              "iss": f"https://login.microsoftonline.com/{tid}/v2.0"}
    if roles is not None:
        claims["roles"] = roles
    # The callback doesn't check the signature (the token comes straight from
    # the token endpoint over TLS), so any key works here.
    return jwt.encode(claims, "test-key-not-used-for-verification-0123456789", algorithm="HS256")


@pytest.fixture
def entra(monkeypatch, client):
    """Fakes the token endpoint and Graph /me. Set .token to the id_token
    the next sign-in should return."""
    state = {"token": id_token(), "upn": "user@contoso.com", "oid": OID}

    class Resp:
        def __init__(self, body):
            self._body = body

        def raise_for_status(self):
            pass

        def json(self):
            return self._body

    class FakeAsyncClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, data=None, **k):
            assert url == router.MSAL_TOKEN_URL
            return Resp({"access_token": "graph-token", "id_token": state["token"]})

        async def get(self, url, headers=None, **k):
            assert url == "https://graph.microsoft.com/v1.0/me"
            return Resp({"id": state["oid"], "displayName": "User", "userPrincipalName": state["upn"]})

    monkeypatch.setattr(router.httpx, "AsyncClient", FakeAsyncClient)
    return state


def sign_in(client):
    client.cookies.set("eg_oauth_state", "s")
    r = client.get("/api/v1/auth/callback?code=c&state=s", follow_redirects=False)
    return r.headers["location"]


def me(client):
    r = client.get("/api/v1/auth/me")
    return r.status_code, (r.json().get("role") if r.status_code == 200 else None)


def stored(upn="user@contoso.com"):
    from app.routers.users import load_users
    return load_users().get(f"msal:{upn}")


def test_app_role_values_map_to_roles():
    assert router.role_from_app_roles(["EntraGuard.Admin"]) == "admin"
    assert router.role_from_app_roles(["EntraGuard.Viewer"]) == "viewer"
    assert router.role_from_app_roles(["EntraGuard.Viewer", "EntraGuard.Admin"]) == "admin"
    for none in ([], None, ["Admin"], ["entraguard.admin"], "EntraGuard.Admin", [1, None]):
        assert router.role_from_app_roles(none) is None, none


def test_no_app_role_signs_in_as_viewer(client, entra):
    assert sign_in(client).endswith("/")
    assert me(client) == (200, "viewer")
    assert stored()["role"] == "viewer" and "role_source" not in stored()


def test_admin_app_role_signs_in_as_admin(client, entra):
    entra["token"] = id_token(["EntraGuard.Admin"])
    sign_in(client)
    assert me(client) == (200, "admin")
    assert stored()["role_source"] == router.ROLE_SOURCE_ENTRA


def test_viewer_app_role_cannot_reach_admin_endpoints(client, entra):
    entra["token"] = id_token(["EntraGuard.Viewer"])
    sign_in(client)
    assert me(client) == (200, "viewer")
    assert client.get("/api/v1/users").status_code == 403
    assert client.post("/api/v1/assessments/run", json={}).status_code == 403


def test_entra_demotion_and_removal_take_effect_at_next_sign_in(client, entra):
    entra["token"] = id_token(["EntraGuard.Admin"])
    sign_in(client)
    entra["token"] = id_token(["EntraGuard.Viewer"])
    sign_in(client)
    assert me(client) == (200, "viewer")
    entra["token"] = id_token(["EntraGuard.Admin"])
    sign_in(client)
    entra["token"] = id_token([])  # assignment removed in Entra
    sign_in(client)
    assert me(client) == (200, "viewer")
    assert "role_source" not in stored()


def test_entra_role_beats_msal_admin_users(client, entra):
    entra["upn"] = "boss@contoso.com"  # listed in MSAL_ADMIN_USERS (conftest)
    entra["token"] = id_token(["EntraGuard.Viewer"])
    sign_in(client)
    assert me(client) == (200, "viewer")


def test_msal_admin_users_still_work_without_app_roles(client, entra):
    entra["upn"] = "boss@contoso.com"
    sign_in(client)
    assert me(client) == (200, "admin")


def test_disabled_account_is_refused_even_if_listed_as_admin(client, entra):
    from app.routers.users import load_users, save_users
    entra["upn"] = "boss@contoso.com"
    sign_in(client)
    users = load_users()
    users["msal:boss@contoso.com"]["active"] = False
    save_users(users)
    assert me(client)[0] == 401
    assert "error=account_disabled" in sign_in(client)


def test_require_app_role_refuses_users_without_one(client, entra, monkeypatch):
    monkeypatch.setattr(router, "MSAL_REQUIRE_APP_ROLE", True)
    assert "error=no_app_role" in sign_in(client)
    entra["upn"] = "boss@contoso.com"  # MSAL_ADMIN_USERS doesn't bypass it
    assert "error=no_app_role" in sign_in(client)
    entra["token"] = id_token(["EntraGuard.Viewer"])
    assert sign_in(client).endswith("/")
    assert me(client) == (200, "viewer")


def test_require_app_role_rejects_sessions_from_before_it_was_enabled(client, entra, monkeypatch):
    sign_in(client)  # store-managed viewer
    monkeypatch.setattr(router, "MSAL_REQUIRE_APP_ROLE", True)
    assert me(client)[0] == 401


def test_users_page_cannot_override_an_entra_role(client, entra):
    entra["token"] = id_token(["EntraGuard.Viewer"])
    sign_in(client)
    client.cookies.clear()
    r = client.put("/api/v1/users/msal:user@contoso.com", json={"role": "admin"}, headers=bearer())
    assert r.status_code == 400
    assert stored()["role"] == "viewer"
    listed = client.get("/api/v1/users", headers=bearer()).json()["items"]
    assert {u["username"]: u["role_source"] for u in listed}["msal:user@contoso.com"] == router.ROLE_SOURCE_ENTRA


@pytest.mark.parametrize("token", [
    id_token(["EntraGuard.Admin"], aud="some-other-app"),
    id_token(["EntraGuard.Admin"], oid="22222222-2222-2222-2222-222222222222"),
    id_token(["EntraGuard.Admin"], exp_in=-600),
    "not-a-jwt",
    "",
])
def test_bad_id_tokens_are_refused(client, entra, token):
    entra["token"] = token
    assert "error=auth_failed" in sign_in(client)
    assert stored() is None


def test_id_token_from_another_tenant_is_refused(client, entra, monkeypatch):
    monkeypatch.setattr(router, "AZURE_TENANT_ID", TENANT)
    entra["token"] = id_token(["EntraGuard.Admin"], tid="99999999-9999-9999-9999-999999999999")
    assert "error=auth_failed" in sign_in(client)
    entra["token"] = id_token(["EntraGuard.Admin"])
    assert sign_in(client).endswith("/")
