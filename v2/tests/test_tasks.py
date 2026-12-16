import json

import httpx
import pytest
import respx

from vicarius_v2_mcp.client import _base
from vicarius_v2_mcp.tools_tasks import check_cve, explain_machine, what_to_fix_first

UUID = "01a27a04-9d91-7f29-8e10-0be04e7b40ec"
API = "https://acme.vicarius.cloud/api"


def finding(i, cve, risk=90.0, asset="a-1", status="ACTIVE", token="tok"):
    return {"id": f"f-{i}", "findingId": cve, "findingType": "CVE", "assetId": asset, "assetName": f"host-{asset}",
            "assetAttributes": [{"key": "noise", "value": "x" * 500}], "status": status, "severity": "CRITICAL",
            "riskScore": risk, "inCisaKev": True, "exploitationStatus": "ACTIVE", "epssScore": 0.9,
            "productName": "Windows", "paginationToken": token}


def options(*patches, scripts=()):
    return {"patches": {"state": "AVAILABLE", "options": [
                {"patchIdentifier": kb, "patchTitle": f"Update {kb}", "match": match, "requiresReboot": False} for kb, match in patches]},
            "scripts": {"options": [{"name": s} for s in scripts]},
            "patchlessProtection": {"eligible": False, "availableModes": None}}


def ok(body):
    return httpx.Response(200, json=body)


def grouped(*rows):
    return respx.get(f"{API}/findings/grouped-by-vulnerability").mock(
        return_value=ok([{"findingId": c, "type": "CVE", "count": n} for c, n in rows]))


# what_to_fix_first


@respx.mock
def test_what_to_fix_first_ranks_groups_and_separates_proven_fixes(vicarius_v2_env):
    assert _base("acme") == API
    search = respx.get(f"{API}/findings").mock(return_value=ok([
        finding(1, "CVE-2025-0001", 95), finding(2, "CVE-2025-0001", 91, "a-2"), finding(3, "CVE-2025-0002", 90)]))
    grouped(("CVE-2025-0001", 7), ("CVE-2025-0002", 1))
    respx.get(f"{API}/findings/f-1/remediation-options").mock(return_value=ok(options(("KB1", "CVE"), ("KB9", "SOFTWARE"), scripts=["Fix it"])))
    respx.get(f"{API}/findings/f-3/remediation-options").mock(return_value=ok(options(("KB1", "CVE"))))
    out = json.loads(what_to_fix_first(limit=2))
    first, second = out["fix_first"]
    assert (first["cve"], first["affected_count"], first["machines"]) == ("CVE-2025-0001", 7, ["host-a-1", "host-a-2"])
    assert [p["id"] for p in first["fix"]["patches_confirmed_for_this_cve"]] == ["KB1"]
    assert [p["id"] for p in first["fix"]["patches_same_software_unconfirmed"]] == ["KB9"]
    assert first["fix"]["scripts"] == ["Fix it"]
    assert second["cve"] == "CVE-2025-0002"
    assert out["patches_that_fix_several"] == {"KB1": ["CVE-2025-0001", "CVE-2025-0002"]}
    params = search.calls.last.request.url.params
    assert (params["sort"], params["sortDirection"]) == ("riskScore", "-1")
    assert params.get_list("currentStateIn") == ["NEW", "ACTIVE", "RESURFACED"]
    assert "noise" not in json.dumps(out) and "problems" not in out


@respx.mock
def test_what_to_fix_first_pages_until_it_has_enough_cves(vicarius_v2_env):
    page1 = [finding(i, "CVE-2025-0001", 95, f"a-{i}", token=f"t{i}") for i in range(100)]
    search = respx.get(f"{API}/findings").mock(side_effect=[ok(page1), ok([finding(200, "CVE-2025-0002", 80)])])
    grouped(("CVE-2025-0001", 100), ("CVE-2025-0002", 1))
    respx.get(url__regex=r".*/remediation-options").mock(return_value=ok(options()))
    out = json.loads(what_to_fix_first(limit=2, site_id="s-1"))
    assert [r["cve"] for r in out["fix_first"]] == ["CVE-2025-0001", "CVE-2025-0002"]
    assert search.calls.last.request.url.params["searchAfter"] == "t99"
    assert search.calls.last.request.url.params["siteId"] == "s-1"
    assert len(out["fix_first"][0]["machines"]) == 10


@respx.mock
def test_what_to_fix_first_keeps_going_when_a_detail_fails(vicarius_v2_env):
    respx.get(f"{API}/findings").mock(return_value=ok([finding(1, "CVE-2025-0001")]))
    respx.get(f"{API}/findings/grouped-by-vulnerability").mock(return_value=httpx.Response(500, text="boom"))
    respx.get(f"{API}/findings/f-1/remediation-options").mock(return_value=httpx.Response(403, text="Forbidden"))
    out = json.loads(what_to_fix_first())
    assert out["fix_first"][0]["fix"] is None and out["fix_first"][0]["affected_count"] is None
    assert len(out["problems"]) == 2 and "403" in " ".join(out["problems"])


@respx.mock
def test_main_search_failure_is_an_error(vicarius_v2_env):
    respx.get(f"{API}/findings").mock(return_value=httpx.Response(403, text="Forbidden"))
    for reply in (what_to_fix_first(), check_cve("CVE-2025-0001"), explain_machine(UUID)):
        assert reply.startswith("ERROR")


@pytest.mark.parametrize("limit", [0, 21])
def test_what_to_fix_first_limits(vicarius_v2_env, limit):
    assert what_to_fix_first(limit=limit).startswith("ERROR")


# check_cve


@respx.mock
def test_check_cve_open_machines_states_and_patches(vicarius_v2_env):
    search = respx.get(f"{API}/findings").mock(return_value=ok([
        finding(1, "CVE-2025-0001", 80), finding(2, "CVE-2025-0001", 95, "a-2", "NEW"), finding(3, "CVE-2025-0001", 99, "a-3", "RESOLVED")]))
    patches = respx.post(f"{API}/availablePatches/searchGroupedByPatchDefinition").mock(return_value=ok([
        {"patchIdentifier": "KB1", "patchTitle": "Update", "requiresReboot": True, "assetCount": 2, "cveStrings": ["CVE-2025-0001"] * 300}]))
    respx.get(f"{API}/findings/f-2/remediation-options").mock(return_value=ok(options(("KB1", "CVE"))))
    out = json.loads(check_cve(" cve-2025-0001 "))
    assert out["affected_now"] is True and out["open_machine_count"] == 2
    assert [m["machine"] for m in out["open_machines"]] == ["host-a-2", "host-a-1"]
    assert out["findings_by_state"] == {"ACTIVE": 1, "NEW": 1, "RESOLVED": 1}
    assert out["patches_that_fix_it"] == [{"id": "KB1", "title": "Update", "requires_reboot": True, "machines_waiting": 2}]
    assert search.calls.last.request.url.params["cveIds"] == "CVE-2025-0001"
    assert json.loads(patches.calls.last.request.content) == {"cveIds": ["CVE-2025-0001"]}


@respx.mock
def test_check_cve_not_found_does_not_claim_safety(vicarius_v2_env):
    respx.get(f"{API}/findings").mock(return_value=ok([]))
    out = json.loads(check_cve("CVE-2025-9999"))
    assert out["affected_now"] is False and "not proof" in out["note"]


@respx.mock
def test_check_cve_says_when_the_list_is_cut(vicarius_v2_env):
    respx.get(f"{API}/findings").mock(return_value=ok([finding(i, "CVE-2025-0001", 50, f"a-{i}", token=f"t{i}") for i in range(100)]))
    respx.post(f"{API}/availablePatches/searchGroupedByPatchDefinition").mock(return_value=ok([]))
    respx.get(url__regex=r".*/remediation-options").mock(return_value=ok(options()))
    out = json.loads(check_cve("CVE-2025-0001"))
    assert len(out["open_machines"]) == 25 and any("first 1000" in p for p in out["problems"])


def test_check_cve_rejects_a_bad_id(vicarius_v2_env):
    assert check_cve("log4shell").startswith("ERROR")


# explain_machine


def machine_routes(asset_id=UUID):
    respx.get(f"{API}/asset/{asset_id}").mock(return_value=ok({
        "id": asset_id, "name": "web-01", "siteId": "s-1", "sitePath": "s-0.s-1", "siteName": "Bali", "osName": "Windows Server 2025", "riskScore": 99.5,
        "online": False, "activityStatus": "ACTIVE", "lastSeenAt": 1797345671306, "attributes": [{"key": "noise", "value": "x"}]}))
    sev = respx.get(f"{API}/findings/severity-distribution").mock(return_value=ok({"totalFindings": 3, "buckets": [{"severity": "CRITICAL", "count": 3}]}))
    respx.get(f"{API}/findings").mock(return_value=ok([finding(1, "CVE-2025-0001")]))
    respx.post(f"{API}/availablePatches/searchGroupedByPatchDefinition").mock(return_value=ok([
        {"patchIdentifier": "KB-small", "cveStrings": ["a"]}, {"patchIdentifier": "KB-big", "cveStrings": ["a", "b"]}]))
    return sev


@respx.mock
def test_explain_machine_by_id(vicarius_v2_env):
    sev = machine_routes()
    out = json.loads(explain_machine(UUID))
    assert (out["machine"], out["site"], out["last_seen"]) == ("web-01", "Bali", "2026-12-15T14:41:11Z")
    assert out["active_findings_by_risk_band"] == {"CRITICAL": 3}
    assert [(p["id"], p["cves_fixed"]) for p in out["waiting_patches"]] == [("KB-big", 2), ("KB-small", 1)]
    assert out["worst_findings"][0]["cve"] == "CVE-2025-0001"
    assert (sev.calls.last.request.url.params["siteId"], sev.calls.last.request.url.params["assetId"]) == ("s-0", UUID)
    assert "noise" not in json.dumps(out)


@respx.mock
def test_explain_machine_by_exact_name(vicarius_v2_env):
    machine_routes("a-1")
    respx.post(f"{API}/assets/search").mock(return_value=ok([{"id": "a-2", "name": "web-01-old"}, {"id": "a-1", "name": "WEB-01"}]))
    assert json.loads(explain_machine("web-01"))["asset_id"] == "a-1"


@respx.mock
@pytest.mark.parametrize("rows", [
    [{"id": "a-1", "name": "web-01"}, {"id": "a-2", "name": "web-01"}],
    [{"id": "a-3", "name": "web-011"}],
])
def test_explain_machine_never_guesses(vicarius_v2_env, rows):
    respx.post(f"{API}/assets/search").mock(return_value=ok(rows))
    out = json.loads(explain_machine("web-01"))
    assert [c["asset_id"] for c in out["choose_one"]] == [r["id"] for r in rows]


@respx.mock
def test_explain_machine_not_found(vicarius_v2_env):
    respx.post(f"{API}/assets/search").mock(return_value=ok([]))
    assert explain_machine("nope").startswith("ERROR")


@respx.mock
def test_severity_counts_use_the_site_the_key_belongs_to(vicarius_v2_env):
    machine_routes()
    def only_s1(request):
        return ok({"totalFindings": 3, "buckets": [{"severity": "CRITICAL", "count": 3}]}) if request.url.params["siteId"] == "s-1" else httpx.Response(403, json={"error": "siteId must match"})
    respx.get(f"{API}/findings/severity-distribution").mock(side_effect=only_s1)
    out = json.loads(explain_machine(UUID))
    assert out["active_findings_by_risk_band"] == {"CRITICAL": 3} and "problems" not in out
