"""Tools that answer a whole question, where the other modules offer one tool per API route.

Each tool makes the API calls itself, joins the results and returns a short answer. They only read,
and they use only routes in the published reference (https://documentation.vicarius.cloud/).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .app import read_tool
from .client import _get, _post, seg

# The states the API reference counts as active, without MITIGATED (somebody already acted on it).
OPEN_STATES = ["NEW", "ACTIVE", "RESURFACED"]
VULNERABILITY_TYPES = ["CVE", "SAINT_VULNERABILITY"]
PAGE = 100
MAX_PAGES = 10
MAX_FIXES = 20
MAX_MACHINES = 25

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_UUID_RE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


class _ApiError(Exception):
    pass


def _load(text: str):
    if text.startswith("ERROR"):
        raise _ApiError(text)
    try:
        return json.loads(text)
    except ValueError:
        raise _ApiError("ERROR: vRx returned a reply that is not JSON") from None


def _optional(problems: list, what: str, fetch):
    """The result of fetch(), or None with a line in `problems`, so one failed detail is reported
    and does not lose the rest of the answer."""
    try:
        return fetch()
    except _ApiError as exc:
        problems.append(f"{what}: {exc}")
        return None


def _findings(tenant: str | None, filters: dict, enough) -> tuple[list, bool]:
    """Findings, highest risk first, page by page until enough(rows) or the end. The second value is
    False when the page limit cut the list."""
    rows: list = []
    params = {"size": PAGE, "sort": "riskScore", "sortDirection": -1, **filters}
    for _ in range(MAX_PAGES):
        page = _load(_get("/findings", tenant=tenant, params=params))
        rows.extend(page)
        if len(page) < PAGE or enough(rows):
            return rows, True
        params["searchAfter"] = page[-1]["paginationToken"]
    return rows, False


def _why(finding: dict) -> dict:
    return {
        "risk_score": round(finding["riskScore"], 1) if finding.get("riskScore") is not None else None,
        "severity": finding.get("severity"),
        "in_cisa_kev": finding.get("inCisaKev"),
        "exploitation": finding.get("exploitationStatus"),
        "epss": finding.get("epssScore"),
        "software": finding.get("productName"),
    }


def _patch(patch: dict) -> dict:
    return {"id": patch.get("patchIdentifier"), "title": patch.get("patchTitle"), "requires_reboot": patch.get("requiresReboot")}


def _fix(finding_id: str, tenant: str | None) -> dict:
    """The ways to fix one finding. vRx lists a patch with match=CVE when it fixes this CVE, and
    with match=SOFTWARE when it is only another patch for the same software."""
    reply = _load(_get(f"/findings/{seg(finding_id)}/remediation-options", tenant=tenant))
    patches = (reply.get("patches") or {}).get("options") or []
    scripts = (reply.get("scripts") or {}).get("options") or []
    shield = reply.get("patchlessProtection") or {}
    return {
        "patches_confirmed_for_this_cve": [_patch(p) for p in patches if p.get("match") == "CVE"],
        "patches_same_software_unconfirmed": [_patch(p) for p in patches if p.get("match") != "CVE"],
        "scripts": [s.get("name") for s in scripts],
        "patchless_protection_modes": (shield.get("availableModes") or []) if shield.get("eligible") else [],
    }


def _answer(result: dict, problems: list) -> str:
    if problems:
        result["problems"] = problems
    return json.dumps(result, indent=2)


@read_tool
def what_to_fix_first(limit: int = 5, site_id: str | None = None, tenant: str | None = None) -> str:
    """Answer "what should I fix first?": the open vulnerabilities with the highest vRx risk score,
    one row per CVE, with why it matters, the machines, and how to fix it. The fix is read from the
    riskiest machine. limit is 1 to 20. patches_that_fix_several lists patches that fix more than
    one row."""
    if not 1 <= limit <= MAX_FIXES:
        return f"ERROR: limit must be from 1 to {MAX_FIXES}"
    problems: list = []
    filters = {"currentStateIn": OPEN_STATES, "findingTypeIn": VULNERABILITY_TYPES}
    if site_id:
        filters["siteId"] = site_id
    try:
        rows, complete = _findings(tenant, filters, lambda found: len({r["findingId"] for r in found}) >= limit)
    except _ApiError as exc:
        return str(exc)
    by_cve: dict = {}
    for row in rows:
        by_cve.setdefault(row["findingId"], []).append(row)
    top = list(by_cve.items())[:limit]
    if not complete:
        problems.append(f"Only the {len(rows)} riskiest findings were read, so there are fewer CVEs than asked for.")
    if not top:
        return _answer({"fix_first": [], "note": "vRx has no open vulnerability findings here."}, problems)

    counts = _optional(problems, "affected_count", lambda: {
        r["findingId"]: r["count"]
        for r in _load(_get("/findings/grouped-by-vulnerability", tenant=tenant,
                            params={**filters, "findingIdIn": [cve for cve, _ in top], "size": PAGE}))
    }) or {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        fixes = list(pool.map(
            lambda item: _optional(problems, f"fix for {item[0]}", lambda: _fix(item[1][0]["id"], tenant)), top))

    fixed_by: dict = {}
    result = []
    for (cve, found), fix in zip(top, fixes):
        for patch in (fix or {}).get("patches_confirmed_for_this_cve", []):
            cves = fixed_by.setdefault(patch["id"], [])
            if cve not in cves:
                cves.append(cve)
        result.append({
            "cve": cve, **_why(found[0]),
            "affected_count": counts.get(cve),
            "machines": list(dict.fromkeys(r.get("assetName") for r in found))[:10],
            "finding_id": found[0]["id"],
            "fix": fix,
        })
    return _answer({
        "fix_first": result,
        "patches_that_fix_several": {patch: cves for patch, cves in fixed_by.items() if len(cves) > 1},
    }, problems)


@read_tool
def check_cve(cve_id: str, tenant: str | None = None) -> str:
    """Answer "are we affected by this CVE?": which machines have it open now, how many findings are
    in each state, the patches that fix it and other ways to fix it. cve_id is like CVE-2025-59287."""
    cve = cve_id.strip().upper()
    if not _CVE_RE.fullmatch(cve):
        return f'ERROR: cve_id must look like CVE-2025-59287, got "{cve_id}"'
    problems: list = []
    try:
        rows, complete = _findings(tenant, {"cveIds": [cve]}, lambda found: False)
    except _ApiError as exc:
        return str(exc)
    if not rows:
        return _answer({"cve": cve, "affected_now": False,
                        "note": "vRx has no finding for this CVE. That is not proof that no machine has it: "
                                "vRx only knows the machines and software it scans."}, problems)
    if not complete:
        problems.append(f"Only the first {len(rows)} findings were read. The counts are too low.")
    open_rows = [r for r in rows if r.get("status") in OPEN_STATES]
    machines = {r["assetId"]: r for r in reversed(open_rows)}  # reversed: the riskiest row of a machine wins
    ranked = sorted(machines.values(), key=lambda r: r.get("riskScore") or 0, reverse=True)
    result = {
        "cve": cve,
        "affected_now": bool(open_rows),
        "findings_by_state": dict(sorted(Counter(r.get("status") for r in rows).items())),
        "open_machine_count": len(machines),
        "open_machines": [{"machine": r.get("assetName"), "asset_id": r["assetId"], "state": r.get("status"), **_why(r)}
                          for r in ranked[:MAX_MACHINES]],
    }
    if open_rows:
        patches = _optional(problems, "patches", lambda: _load(_post(
            "/availablePatches/searchGroupedByPatchDefinition", tenant=tenant, params={"size": PAGE}, body={"cveIds": [cve]})))
        result["patches_that_fix_it"] = None if patches is None else [
            {**_patch(p), "machines_waiting": p.get("assetCount")} for p in patches]
        result["fix_on_riskiest_machine"] = _optional(problems, "fix", lambda: _fix(ranked[0]["id"], tenant))
    return _answer(result, problems)


def _find_machine(machine: str, tenant: str | None) -> tuple[str | None, list]:
    """(asset id, candidates). Only one exact name is accepted; anything else is for the user to choose."""
    if _UUID_RE.fullmatch(machine):
        return machine, []
    rows = _load(_post("/assets/search", tenant=tenant, params={"size": 50}, body={"fullTextSearch": machine}))
    exact = [r for r in rows if str(r.get("name", "")).lower() == machine.lower()]
    if len(exact) == 1:
        return exact[0]["id"], []
    return None, exact or rows


def _when(epoch_ms) -> str | None:
    return datetime.fromtimestamp(epoch_ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if epoch_ms else None


def _risk_bands(asset: dict, tenant: str | None):
    """Active finding counts of one machine per band of vRx risk score. The route is called
    severity-distribution, but its bands are not the CVE severity. It accepts only the site the API key was made
    in, which is the machine's site or one above it, so try the sites in its path from the top."""
    sites = (asset.get("sitePath") or asset.get("siteId") or "").split(".")
    for site in sites:
        reply = _get("/findings/severity-distribution", tenant=tenant, params={"siteId": site, "assetId": asset["id"]})
        if not reply.startswith("ERROR 403"):
            break
    return {b["severity"]: b["count"] for b in _load(reply).get("buckets", [])}


@read_tool
def explain_machine(machine: str, tenant: str | None = None) -> str:
    """Answer "how is this machine doing?": its risk score, active findings per risk score band, its 10 worst
    findings and the patches waiting for it. machine is its name or its asset id. If the name is not
    an exact match for one machine, it returns choose_one: ask the user which one."""
    machine = machine.strip()
    if not machine:
        return "ERROR: machine must be a name or an asset id"
    problems: list = []
    try:
        asset_id, candidates = _find_machine(machine, tenant)
        if candidates:
            return _answer({"choose_one": [{"machine": c.get("name"), "asset_id": c["id"], "site": c.get("siteName"), "os": c.get("osName")}
                                           for c in candidates[:MAX_MACHINES]]}, problems)
        if not asset_id:
            return f'ERROR: no machine matches "{machine}"'
        asset = _load(_get(f"/asset/{seg(asset_id)}", tenant=tenant))
    except _ApiError as exc:
        return str(exc)
    bands = _optional(problems, "active_findings_by_risk_band", lambda: _risk_bands(asset, tenant))
    worst = _optional(problems, "worst_findings", lambda: _load(_get("/findings", tenant=tenant, params={
        "assetId": asset_id, "currentStateIn": OPEN_STATES, "findingTypeIn": VULNERABILITY_TYPES,
        "size": 10, "sort": "riskScore", "sortDirection": -1})))
    patches = _optional(problems, "waiting_patches", lambda: _load(_post(
        "/availablePatches/searchGroupedByPatchDefinition", tenant=tenant, params={"size": 500}, body={"assetId": asset_id})))
    ranked = sorted(patches or [], key=lambda p: len(p.get("cveStrings") or []), reverse=True)
    return _answer({
        "machine": asset.get("name"), "asset_id": asset_id, "site": asset.get("siteName"), "os": asset.get("osName"),
        "risk_score": round(asset["riskScore"], 1) if asset.get("riskScore") is not None else None,
        "online": asset.get("online"), "activity": asset.get("activityStatus"), "last_seen": _when(asset.get("lastSeenAt")),
        "active_findings_by_risk_band": bands,
        "worst_findings": None if worst is None else [{"cve": f["findingId"], "finding_id": f["id"], "state": f.get("status"), **_why(f)} for f in worst],
        "waiting_patch_count": None if patches is None else len(patches),
        "waiting_patches": None if patches is None else [{**_patch(p), "cves_fixed": len(p.get("cveStrings") or [])} for p in ranked[:10]],
    }, problems)
