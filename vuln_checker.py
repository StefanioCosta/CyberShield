# vuln_checker.py
import json, os
SIG_FILE = os.path.join("data", "vuln_signatures.json")

def load_signatures():
    if not os.path.exists(SIG_FILE):
        return {"services": {}, "banners": []}
    with open(SIG_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

SIGS = load_signatures()

def check_service_by_name(service_name):
    s = SIGS.get("services", {}).get(service_name.lower())
    if not s:
        return None
    return {"service": service_name, "risk": s.get("risk", "desconhecido"), "notes": s.get("notes","")}

def check_banner(banner):
    results = []
    for b in SIGS.get("banners", []):
        pat = b.get("pattern")
        if pat and pat.lower() in banner.lower():
            results.append({"pattern": pat, "risk": b.get("risk","desconhecido"), "notes": b.get("notes","")})
    for sname, sdesc in SIGS.get("services", {}).items():
        vchecks = sdesc.get("version_checks", [])
        for rule in vchecks:
            if "match_contains" in rule and rule["match_contains"].lower() in banner.lower():
                results.append({"pattern": rule["match_contains"], "risk": rule.get("risk","desconhecido"), "notes": rule.get("notes",""), "service": sname})
    return results

def aggregate_vulnerabilities(open_ports, banner_map):
    vulns = []
    for port, service in open_ports:
        svc_check = check_service_by_name(service or "")
        if svc_check:
            vulns.append({"port": port, "service": service, "risk": svc_check["risk"], "notes": svc_check["notes"], "evidence": "service_name"})
        banner = banner_map.get(port, "")
        if banner:
            bres = check_banner(banner)
            for r in bres:
                rcopy = dict(r)
                rcopy.update({"port": port, "service": service, "evidence": "banner", "banner": banner})
                vulns.append(rcopy)
    return vulns
