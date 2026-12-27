"""Regressions found by the first scan of a real tenant (a free Entra ID
tenant with security defaults on, 2026-11-24). Each test is a bug that made
a check pass or fail on data it never saw."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import tasks  # noqa: E402


def graph_error(status, code="Forbidden", path="/x"):
    return tasks.GraphError(status, code, "nope", path)


class Graph:
    """Answers by path prefix; a value that is an exception is raised."""

    def __init__(self, routes):
        self.routes = routes
        self.paths = []

    def _answer(self, path):
        self.paths.append(path)
        for prefix, value in self.routes.items():
            if path.startswith(prefix):
                if isinstance(value, Exception):
                    raise value
                return value(path) if callable(value) else value
        return {"value": []}

    def get(self, path, headers=None, **kwargs):
        return self._answer(path)

    def get_all_pages(self, path, headers=None):
        res = self._answer(path)
        return res.get("value", []) if isinstance(res, dict) else res

    def get_conditional_access_policies(self):
        return self.get_all_pages("/identity/conditionalAccess/policies")

    get_role_definitions = tasks.GraphClient.get_role_definitions
    get_privileged_role_assignments = tasks.GraphClient.get_privileged_role_assignments


GA_ROLE = {"value": [{"id": "r1", "displayName": "Global Administrator"}]}


# ── Graph errors ──────────────────────────────────────────────────────────────

def test_graph_error_keeps_graph_code_and_status():
    class R:
        status_code = 403

        def json(self):
            return {"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant", "message": "needs P1"}}
    e = tasks.GraphError.from_response(R(), "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=1")
    assert e.status_code == 403
    assert "Authentication_RequestFromNonPremiumTenantOrB2CTenant" in str(e)
    assert "/v1.0/auditLogs/signIns" in str(e) and "$top" not in str(e)


def test_lookup_failures_only_skip_404():
    tasks._lookup_failed(graph_error(404))
    for status in (400, 401, 403, 500):
        with pytest.raises(tasks.GraphError):
            tasks._lookup_failed(graph_error(status))
    with pytest.raises(ValueError):
        tasks._lookup_failed(ValueError("bad data"))


# ── Checks that passed on data they never saw ────────────────────────────────

def test_stale_admins_is_an_error_not_a_pass_when_sign_in_activity_is_refused():
    g = Graph({"/directoryRoles/r1/members": {"value": [{"id": "u1", "userPrincipalName": "a@x.com"}]},
               "/directoryRoles": GA_ROLE,
               "/users/u1": graph_error(403, "Authentication_RequestFromNonPremiumTenantOrB2CTenant")})
    assert tasks.check_stale_privileged_users(g, {})["status"] == "error"


def test_role_assignments_do_not_use_the_rejected_double_expand():
    g = Graph({"/roleManagement/directory/roleAssignments": {"value": [
                   {"principalId": "u1", "roleDefinitionId": "d1", "principal": {"displayName": "Ann"}}]},
               "/roleManagement/directory/roleDefinitions": {"value": [{"id": "d1", "displayName": "Global Administrator"}]}})
    out = g.get_privileged_role_assignments()
    assert out[0]["roleDefinition"]["displayName"] == "Global Administrator"
    assert not any("principal,roleDefinition" in p for p in g.paths)


def test_role_assignment_errors_propagate_instead_of_looking_like_an_empty_tenant():
    g = Graph({"/roleManagement/directory/roleAssignments": graph_error(400, "BadRequest")})
    with pytest.raises(tasks.GraphError):
        g.get_privileged_role_assignments()
    assert tasks.check_no_disabled_users_with_roles(g, {})["status"] == "error"


def test_permanent_assignments_are_found():
    g = Graph({"/roleManagement/directory/roleAssignmentScheduleInstances": {"value": [
                   {"principalId": "u1", "roleDefinitionId": "d1", "endDateTime": None, "principal": {"displayName": "Ann"}},
                   {"principalId": "u2", "roleDefinitionId": "d1", "endDateTime": "2027-01-01T00:00:00Z"}]},
               "/roleManagement/directory/roleDefinitions": {"value": [{"id": "d1", "displayName": "Global Administrator"}]}})
    res = tasks.check_no_permanent_roles(g, {})
    assert res["status"] == "failed"
    assert res["affected_resources"] == [{"user": "Ann", "role": "Global Administrator", "id": "u1"}]


def test_role_member_queries_select_the_fields_checks_read():
    g = Graph({"/directoryRoles/r1/members": {"value": [
                   {"id": "u1", "displayName": "Guest", "userPrincipalName": "g_x.com#EXT#@t.onmicrosoft.com", "userType": "Guest"}]},
               "/directoryRoles": GA_ROLE})
    res = tasks.check_no_guest_global_admin(g, {})
    assert res["status"] == "failed"
    member_calls = [p for p in g.paths if p.startswith("/directoryRoles/r1/members")]
    assert member_calls and all("userType" in p and "onPremisesSyncEnabled" in p for p in member_calls)


def test_pim_policy_queries_include_scope_id():
    import inspect
    src = inspect.getsource(tasks)
    assert "roleManagementPolicies?$filter=scopeType eq 'Directory'\"" not in src
    assert 'get_all_pages("/privilegedAccess/aadroles' not in src  # retired API


# ── Checks that failed on things that aren't weaknesses ──────────────────────

def test_number_matching_is_not_reported_as_disabled():
    g = Graph({"/policies/authenticationMethodsPolicy": {"state": "enabled", "featureSettings": {}}})
    assert tasks.check_authenticator_features_enabled(g, {})["status"] == "passed"


def test_guest_admins_are_not_reported_as_unregistered_for_mfa():
    g = Graph({"/directoryRoles/r1/members": {"value": [
                   {"id": "u1", "userPrincipalName": "me_outlook.com#EXT#@t.onmicrosoft.com", "userType": "Member"},
                   {"id": "u2", "userPrincipalName": "admin@t.onmicrosoft.com", "userType": "Member"}]},
               "/directoryRoles": GA_ROLE,
               "/users/u2/authentication/methods": {"value": [{"@odata.type": "#microsoft.graph.passwordAuthenticationMethod"}]}})
    res = tasks.check_privileged_admins_mfa(g, {})
    assert [r["upn"] for r in res["affected_resources"]] == ["admin@t.onmicrosoft.com"]
    assert res["evidence"]["external_admins_not_checked"][0]["upn"].startswith("me_outlook.com")


@pytest.mark.parametrize("check", [tasks.check_mfa_privileged_roles, tasks.check_block_legacy_auth,
                                   tasks.check_ca_mfa_all_users])
def test_security_defaults_satisfy_the_basic_ca_checks(check):
    on = Graph({"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": True}})
    off = Graph({"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False}})
    res = check(on, {})
    assert res["status"] == "passed" and res["evidence"]["covered_by"] == "security_defaults"
    assert check(off, {})["status"] == "failed"


def test_microsoft_first_party_apps_are_not_flagged_for_missing_owners():
    sps = {"value": [
        {"id": "s1", "displayName": "Azure Maps Resource Provider", "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a"},
        {"id": "s2", "displayName": "My API", "appOwnerOrganizationId": "11111111-1111-1111-1111-111111111111"},
        {"id": "s3", "displayName": "vm-identity", "servicePrincipalType": "ManagedIdentity"}]}
    g = Graph({"/servicePrincipals?": sps, "/servicePrincipals/": {"value": []}})
    res = tasks.check_service_principal_owned_by_users(g, {})
    assert [r["sp"] for r in res["affected_resources"]] == ["My API"]
    res = tasks.check_app_assignment_required(Graph({"/servicePrincipals?": sps}), {})
    assert [r["app"] for r in res["affected_resources"]] == ["My API"]


# ── Checks that passed unconditionally ───────────────────────────────────────

def _password_rules(**values):
    return {"/groupSettings": {"value": [{"templateId": tasks.PASSWORD_RULE_TEMPLATE_ID,
                                     "values": [{"name": k, "value": v} for k, v in values.items()]}]}}


def test_smart_lockout_is_actually_read():
    assert tasks.check_password_protection_enabled(Graph({}), {})["status"] == "passed"  # Entra defaults
    weak = tasks.check_password_protection_enabled(Graph(_password_rules(LockoutThreshold="50")), {})
    assert weak["status"] == "failed" and weak["evidence"]["lockout_threshold"] == 50
    short = tasks.check_password_protection_enabled(Graph(_password_rules(LockoutDurationInSeconds="5")), {})
    assert short["status"] == "failed"


def test_banned_password_list_is_actually_read():
    assert tasks.check_banned_password_list(Graph({}), {})["status"] == "failed"
    on = Graph(_password_rules(EnableBannedPasswordCheck="True", BannedPasswordList="contoso\tfabrikam"))
    res = tasks.check_banned_password_list(on, {})
    assert res["status"] == "passed" and res["evidence"]["custom_list_entries"] == 2
    off = Graph(_password_rules(EnableBannedPasswordCheck="False", BannedPasswordList="contoso"))
    assert tasks.check_banned_password_list(off, {})["status"] == "failed"


def test_cross_tenant_default_is_evaluated():
    closed = Graph({"/policies/crossTenantAccessPolicy/default": {"b2bDirectConnectInbound": {"usersAndGroups": {
        "accessType": "blocked", "targets": [{"target": "AllUsers"}]}}}})
    assert tasks.check_b2c_policies_reviewed(closed, {})["status"] == "passed"
    opened = Graph({"/policies/crossTenantAccessPolicy/default": {"b2bDirectConnectInbound": {"usersAndGroups": {
        "accessType": "allowed", "targets": [{"target": "AllUsers"}]}}}})
    assert tasks.check_b2c_policies_reviewed(opened, {})["status"] == "failed"


def test_orphaned_role_assignments_are_found():
    g = Graph({"/roleManagement/directory/roleAssignments": {"value": [
                   {"principalId": "gone", "roleDefinitionId": "d1"},
                   {"principalId": "u1", "roleDefinitionId": "d1", "principal": {"id": "u1"}}]},
               "/roleManagement/directory/roleDefinitions": {"value": [{"id": "d1", "displayName": "Global Administrator"}]}})
    res = tasks.check_directory_role_assignments_reviewed(g, {})
    assert res["status"] == "failed"
    assert res["affected_resources"] == [{"principal_id": "gone", "role": "Global Administrator"}]


def test_no_check_passes_without_reading_anything():
    """A check that returns "passed" for a tenant where every Graph call
    fails is passing on nothing. Only the checks listed here may do that, and
    each has a reason."""
    class Broken(Graph):
        def _answer(self, path):
            raise graph_error(403)
    passing = []
    for fn in tasks.ALL_CHECKS:
        try:
            res = fn(Broken({}), {})
        except Exception:
            continue  # the runner records this as an error
        if isinstance(res, dict) and res.get("status") == "passed":
            passing.append(res["check_id"])
    assert sorted(passing) == [], passing


# ── Checks that failed on things that aren't weaknesses (2) ──────────────────

def test_shared_account_heuristic():
    for upn in ("admin@contoso.com", "it-support@contoso.com", "shared.mailbox@contoso.com",
                "svc_backup@contoso.com", "helpdesk@contoso.com", "Administrator@contoso.onmicrosoft.com"):
        assert tasks._looks_shared(upn), upn
    for upn in ("jane.admin@contoso.com", "adm-jane.doe@contoso.com", "jane@contoso.com",
                "me_outlook.com#EXT#@contoso.onmicrosoft.com", "", None):
        assert not tasks._looks_shared(upn), upn


def test_token_lifetime_check_flags_long_tokens_not_missing_policies():
    assert tasks.check_token_lifetime_policy(Graph({}), {})["status"] == "passed"
    long = Graph({"/policies/tokenLifetimePolicies": {"value": [{"displayName": "long", "definition": [
        '{"TokenLifetimePolicy":{"Version":1,"AccessTokenLifetime":"1.00:00:00"}}']}]}})
    res = tasks.check_token_lifetime_policy(long, {})
    assert res["status"] == "failed" and res["affected_resources"][0]["access_token_minutes"] == 1440
    short = Graph({"/policies/tokenLifetimePolicies": {"value": [{"definition": [
        '{"TokenLifetimePolicy":{"Version":1,"AccessTokenLifetime":"00:30:00"}}']}]}})
    assert tasks.check_token_lifetime_policy(short, {})["status"] == "passed"


def test_unlicensed_users_ignores_guests_and_licence_free_tenants():
    users = {"value": [{"userPrincipalName": "a@x.com", "assignedLicenses": []},
                       {"userPrincipalName": "g_y.com#EXT#@x.com", "assignedLicenses": [], "userType": "Guest"},
                       {"userPrincipalName": "b@x.com", "assignedLicenses": [{"skuId": "s"}]}]}
    free = Graph({"/subscribedSkus": {"value": []}, "/users": users})
    assert tasks.check_no_users_with_default_role_only(free, {})["status"] == "not_applicable"
    paid = Graph({"/subscribedSkus": {"value": [{"skuPartNumber": "E3"}]}, "/users": users})
    res = tasks.check_no_users_with_default_role_only(paid, {})
    assert [r["upn"] for r in res["affected_resources"]] == ["a@x.com"]


def test_security_defaults_read_errors_are_errors_not_failures():
    g = Graph({"/policies/identitySecurityDefaultsEnforcementPolicy": graph_error(403)})
    with pytest.raises(tasks.GraphError):
        tasks.check_ca_mfa_all_users(g, {})


# ── Licence awareness and error classification ───────────────────────────────

def _result(check_id, status, evidence=None):
    return tasks.normalize_result({"check_id": check_id, "severity": "High", "status": status, "score": 7,
                                   "affected_resources": [{"x": 1}], "evidence": evidence or {},
                                   "risk_description": "r", "remediation_steps": "s",
                                   "estimated_effort": "Low"}, "t")


def test_detect_licences():
    free = Graph({"/subscribedSkus": {"value": []}})
    assert tasks.detect_licences(free) == {"P1": False, "P2": False}
    p1 = Graph({"/subscribedSkus": {"value": [{"capabilityStatus": "Enabled", "servicePlans": [
        {"servicePlanName": "AAD_PREMIUM", "provisioningStatus": "Success"}]}]}})
    assert tasks.detect_licences(p1) == {"P1": True, "P2": False}
    expired = Graph({"/subscribedSkus": {"value": [{"capabilityStatus": "Suspended", "servicePlans": [
        {"servicePlanName": "AAD_PREMIUM_P2", "provisioningStatus": "Success"}]}]}})
    assert tasks.detect_licences(expired) == {"P1": False, "P2": False}
    assert tasks.detect_licences(Graph({"/subscribedSkus": graph_error(403)})) is None


def test_licence_gated_checks_are_not_applicable_without_the_licence():
    free = {"P1": False, "P2": False}
    for status in ("failed", "passed", "error"):
        out = tasks.apply_scan_context(_result("AZURE-CA-011", status), free)
        assert out["status"] == "not_applicable" and out["affected_resources"] == []
        assert out["evidence"]["requires"] == "Microsoft Entra ID P1"
    assert tasks.apply_scan_context(_result("AZURE-PIM-001", "failed"), {"P1": True, "P2": False})["status"] == "not_applicable"
    # With the licence, or when licences are unknown, the result stands.
    assert tasks.apply_scan_context(_result("AZURE-CA-011", "failed"), {"P1": True, "P2": False})["status"] == "failed"
    assert tasks.apply_scan_context(_result("AZURE-CA-011", "failed"), None)["status"] == "failed"
    # Checks that don't need a licence are never touched.
    assert tasks.apply_scan_context(_result("AZURE-CONSENT-002", "failed"), free)["status"] == "failed"
    assert tasks.apply_scan_context(_result("AZURE-CA-LEGACY", "failed"), free)["status"] == "failed"


def test_a_403_is_an_error_with_useful_remediation_not_a_failure():
    out = tasks.apply_scan_context(_result("AZURE-IDENTITY-010", "failed", {"error": "Graph 403 on /v1.0/agreements: Forbidden"}),
                                   {"P1": True, "P2": True})
    assert out["status"] == "error" and out["score"] == 0.0
    assert "permission" in out["remediation_steps"] and "licence" in out["remediation_steps"]
    bug = tasks.apply_scan_context(_result("AZURE-X", "error", {"error": "Graph 400 on /v1.0/x: BadRequest"}), None)
    assert "EntraGuard bug" in bug["remediation_steps"]


def test_graph_licence_errors_mean_not_applicable_even_when_skus_are_unknown():
    # Real response from a free tenant for the PIM policy API.
    err = ("Graph 400 on /v1.0/policies/roleManagementPolicies: AadPremiumLicenseRequired: "
           "The tenant needs to have Microsoft Entra ID P2 or Microsoft Entra ID Governance license.")
    out = tasks.apply_scan_context(_result("AZURE-PIM-003", "error", {"error": err}), None)
    assert out["status"] == "not_applicable" and out["evidence"]["requires"] == "Microsoft Entra ID P2"
    # An ungated check with the same error is an error, explained as a licence gap, not a bug.
    out = tasks.apply_scan_context(_result("AZURE-X", "error", {"error": err}), None)
    assert out["status"] == "error" and "licence" in out["remediation_steps"]
    assert "EntraGuard bug" not in out["remediation_steps"]


def test_licence_map_only_names_real_checks():
    import inspect
    ids = {tasks._check_id_of(fn) for fn in tasks.ALL_CHECKS}
    assert set(tasks.LICENCE_REQUIREMENTS) - ids == set()
    # The checks that work on free tenants via security defaults stay ungated.
    for check_id in ("AZURE-CA-002", "AZURE-CA-LEGACY", "AZURE-MFA-002", "AZURE-MFA-002-V2",
                     "AZURE-IDENTITY-012", "AZURE-RISK-LICENSE"):
        assert check_id not in tasks.LICENCE_REQUIREMENTS


def test_a_check_that_raises_is_recorded_as_an_error():
    def check_boom(graph, cfg):
        """AZURE-BOOM-001 — Explodes"""
        raise tasks.GraphError(400, "BadRequest", "no", "/x")
    try:
        check_boom(None, {})
    except Exception as e:
        res = tasks.error_result(check_boom, e)
    assert res["check_id"] == "AZURE-BOOM-001" and res["status"] == "error"
    assert tasks.normalize_result(res, "check_boom") is not None
