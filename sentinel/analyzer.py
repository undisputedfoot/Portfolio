from __future__ import annotations
from collections import Counter,defaultdict
from typing import Any
SUSPICIOUS_PATHS=("../","%2e%2e","/.env","/wp-config","/phpmyadmin","/admin","/etc/passwd","config.php")
def analyze_events(events:list[dict[str,Any]])->list[dict[str,Any]]:
    findings=[]; failed=defaultdict(list); success=defaultdict(list); web=defaultdict(list)
    for e in events:
        ip=e.get("source_ip","")
        if e.get("type")=="ssh_failed":failed[ip].append(e)
        elif e.get("type")=="ssh_success":success[ip].append(e)
        elif e.get("type")=="http":web[ip].append(e)
    for ip,attempts in failed.items():
        if len(attempts)>=5:
            findings.append({"rule_id":"AUTH-001","title":"Repeated SSH authentication failures","severity":"High","confidence":"High","source":ip,"description":f"{len(attempts)} failed SSH authentication attempts were observed from this source.","evidence":[e.get("raw","") for e in attempts[:5]],"recommendations":["Verify whether this source is expected to access the host.","Review account lockout, MFA, and SSH access policies.","Correlate with identity and endpoint telemetry before blocking the source."]})
        if success.get(ip) and len(attempts)>=3:
            findings.append({"rule_id":"AUTH-002","title":"Repeated failures and successful SSH login from same source","severity":"High","confidence":"Medium","source":ip,"description":"A successful SSH login and multiple failed attempts share a source IP. Exact temporal ordering is not inferred by this version.","evidence":[e.get("raw","") for e in attempts[:3]+success[ip][:2]],"recommendations":["Confirm the login with the account owner and review session activity.","Inspect timestamps and endpoint telemetry to establish event order.","Revoke sessions and rotate credentials if activity is unauthorized."]})
    for ip,requests in web.items():
        suspicious=[e for e in requests if any(t in e.get("path","").lower() for t in SUSPICIOUS_PATHS)]
        if suspicious:
            findings.append({"rule_id":"WEB-001","title":"Requests for sensitive or suspicious web paths","severity":"Medium","confidence":"Medium","source":ip,"description":f"{len(suspicious)} request(s) matched sensitive or commonly probed paths.","evidence":[f'{e.get("status")} {e.get("path")}' for e in suspicious[:5]],"recommendations":["Check whether requested paths exist and whether access succeeded.","Review application and WAF logs for related requests.","Ensure secrets and administrative interfaces are not publicly exposed."]})
        count=sum(e.get("status") in {401,403,404} for e in requests)
        if count>=10:
            counts=Counter(e.get("status") for e in requests)
            findings.append({"rule_id":"WEB-002","title":"Burst of HTTP authorization or not-found errors","severity":"Medium","confidence":"Medium","source":ip,"description":f"{count} HTTP 401/403/404 responses were observed from this source.","evidence":[f"HTTP {s}: {n}" for s,n in sorted(counts.items()) if s in {401,403,404}],"recommendations":["Review request paths, user agents, and timestamps for scanning patterns.","Check authentication and rate-limiting controls.","Correlate with application and reverse-proxy logs."]})
    return sorted(findings,key=lambda f:({"High":0,"Medium":1,"Low":2}.get(f["severity"],3),f["rule_id"]))
