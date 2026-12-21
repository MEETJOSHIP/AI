"""Simulated telemetry for the modules that have no real data source yet.

Every generator is seeded from a time bucket, so repeated calls within a few
seconds return the same numbers (no flicker between polls) while values still
drift over time. Nothing here touches the database.
"""
import random
import time
from datetime import datetime, timedelta, timezone


def _now_ts() -> float:
    return time.time()


def _rng(key: str, bucket_seconds: int = 15) -> random.Random:
    bucket = int(_now_ts() // bucket_seconds)
    return random.Random(f"{key}:{bucket}")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


# --------------------------------------------------------------------------- alerts

ALERT_POOL = [
    {"text": "Malware detected on WS-114", "severity": "critical", "source": "EDR", "technique": "T1204"},
    {"text": "Brute force attempt on VPN gateway", "severity": "critical", "source": "Firewall", "technique": "T1110"},
    {"text": "Unusual outbound network traffic", "severity": "high", "source": "NDR", "technique": "T1041"},
    {"text": "Privileged login from new device", "severity": "high", "source": "IAM", "technique": "T1078"},
    {"text": "Cloud storage misconfiguration found", "severity": "medium", "source": "CSPM", "technique": "T1530"},
    {"text": "New IOC ingested: 198.51.100.0/24", "severity": "medium", "source": "Threat Intel", "technique": None},
    {"text": "TLS certificate nearing expiry", "severity": "low", "source": "PKI", "technique": None},
    {"text": "Anomalous DNS query volume", "severity": "high", "source": "DNS", "technique": "T1071"},
    {"text": "Failed MFA challenge on admin account", "severity": "critical", "source": "IAM", "technique": "T1621"},
    {"text": "Suspicious lateral movement flagged", "severity": "critical", "source": "EDR", "technique": "T1021"},
    {"text": "PowerShell encoded command executed", "severity": "high", "source": "EDR", "technique": "T1059"},
    {"text": "Phishing email reported by user", "severity": "medium", "source": "Email Gateway", "technique": "T1566"},
]

ALERT_INTERVAL_SECONDS = 40


def recent_alerts(count: int = 6) -> list[dict]:
    """A feed where a new alert 'arrives' every ALERT_INTERVAL_SECONDS; older ones keep their timestamps."""
    now = _now_ts()
    current_slot = int(now // ALERT_INTERVAL_SECONDS)
    alerts = []
    for slot in range(current_slot, current_slot - count, -1):
        r = random.Random(f"alert:{slot}")
        base = r.choice(ALERT_POOL)
        ts = slot * ALERT_INTERVAL_SECONDS + r.uniform(0, ALERT_INTERVAL_SECONDS * 0.8)
        ts = min(ts, now)
        alerts.append({"id": f"AL-{slot}", "timestamp": _iso(ts), **base})
    return alerts


# --------------------------------------------------------------------------- dashboard

RECOMMENDATIONS = [
    "Isolate infected host 192.168.1.45",
    "Block IOC 198.51.100.15 at the perimeter firewall",
    "Patch CVE-2024-3094 (xz-utils) on build servers",
    "Review AWS S3 bucket policy for public access",
    "Enable MFA for all privileged accounts",
]


def dashboard_overview() -> dict:
    r = _rng("dashboard", 10)
    kpi_defs = [
        ("security_score", "Security Score", 83, "/100"),
        ("infrastructure_health", "Infrastructure Health", 92, "%"),
        ("network_health", "Network Health", 95, "%"),
        ("cloud_health", "Cloud Health", 82, "%"),
    ]
    kpis = []
    for key, label, base, suffix in kpi_defs:
        value = round(_clamp(base + r.uniform(-2.5, 2.5), 0, 100))
        kpis.append({"key": key, "label": label, "value": value, "suffix": suffix, "trend": r.randint(-3, 8)})

    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    traffic = []
    for i in range(23, -1, -1):
        hour = now - timedelta(hours=i)
        hr = random.Random(f"traffic:{hour.isoformat()}")
        traffic.append({"time": hour.strftime("%H:00"), "gbps": round(40 + hr.random() * 45, 1)})

    return {
        "kpis": kpis,
        "alerts": recent_alerts(6),
        "traffic": traffic,
        "recommendations": RECOMMENDATIONS,
        "threat_map": {"attack_sources": 60 + r.randint(0, 15), "targeted_regions": 11 + r.randint(0, 4)},
    }


# --------------------------------------------------------------------------- SOC

MITRE_TECHNIQUES = {
    "T1566": ("Phishing", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1204": ("User Execution", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1621": ("MFA Request Generation", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
}

TACTIC_ORDER = [
    "Initial Access", "Execution", "Credential Access", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]


def soc_overview() -> dict:
    r = _rng("soc", 20)
    techniques = []
    for tid, (name, tactic) in MITRE_TECHNIQUES.items():
        techniques.append({"id": tid, "name": name, "tactic": tactic, "detections": r.randint(0, 40)})
    techniques.sort(key=lambda t: t["detections"], reverse=True)

    tactics = []
    for tactic in TACTIC_ORDER:
        tactics.append({"tactic": tactic, "detections": sum(t["detections"] for t in techniques if t["tactic"] == tactic)})

    sources = []
    for i in range(6):
        prefix = "198.51.100" if i % 2 == 0 else "203.0.113"
        sources.append({
            "ip": f"{prefix}.{r.randint(2, 254)}",
            "country": r.choice(["RU", "CN", "BR", "NL", "US", "IR", "KP", "VN"]),
            "events": r.randint(40, 900),
        })
    sources.sort(key=lambda s: s["events"], reverse=True)

    alerts = recent_alerts(12)
    open_cases = r.randint(8, 18)
    return {
        "stats": {
            "events_per_second": r.randint(1800, 4200),
            "alerts_24h": r.randint(220, 480),
            "open_cases": open_cases,
            "mean_time_to_detect_min": round(r.uniform(4, 14), 1),
        },
        "alerts": alerts,
        "techniques": techniques,
        "tactics": tactics,
        "top_sources": sources,
    }


# --------------------------------------------------------------------------- NOC

DEVICES = [
    ("core-rtr-01", "router", "HQ", "10.0.0.1"),
    ("core-rtr-02", "router", "HQ", "10.0.0.2"),
    ("edge-fw-01", "firewall", "HQ", "10.0.1.1"),
    ("dist-sw-01", "switch", "HQ", "10.0.2.1"),
    ("dist-sw-02", "switch", "HQ", "10.0.2.2"),
    ("br-rtr-blr", "router", "Bengaluru", "10.10.0.1"),
    ("br-sw-blr", "switch", "Bengaluru", "10.10.2.1"),
    ("br-rtr-amd", "router", "Ahmedabad", "10.20.0.1"),
    ("br-sw-amd", "switch", "Ahmedabad", "10.20.2.1"),
    ("wlc-01", "wireless", "HQ", "10.0.3.1"),
    ("dc-esx-01", "server", "Datacenter", "10.30.0.11"),
    ("dc-esx-02", "server", "Datacenter", "10.30.0.12"),
]

LINKS = [
    ("HQ", "Bengaluru", 1000),
    ("HQ", "Ahmedabad", 1000),
    ("HQ", "Datacenter", 10000),
    ("HQ", "Internet (ISP-A)", 2000),
    ("HQ", "Internet (ISP-B)", 1000),
]


def _device_status(r: random.Random) -> str:
    roll = r.random()
    if roll < 0.06:
        return "down"
    if roll < 0.18:
        return "degraded"
    return "up"


def noc_overview() -> dict:
    r = _rng("noc", 15)
    devices = []
    for name, dtype, site, ip in DEVICES:
        status = _device_status(r)
        up = status != "down"
        devices.append({
            "name": name,
            "type": dtype,
            "site": site,
            "ip": ip,
            "status": status,
            "cpu": round(r.uniform(5, 95 if status == "degraded" else 60)) if up else None,
            "memory": round(r.uniform(20, 85)) if up else None,
            "latency_ms": round(r.uniform(1, 120 if status == "degraded" else 25), 1) if up else None,
            "packet_loss": round(r.uniform(1, 6) if status == "degraded" else r.uniform(0, 0.5), 2) if up else 100.0,
        })

    links = []
    for a, b, capacity in LINKS:
        util = round(r.uniform(10, 92))
        links.append({"from": a, "to": b, "capacity_mbps": capacity, "utilization": util,
                      "status": "congested" if util > 85 else "ok"})

    up_count = sum(1 for d in devices if d["status"] == "up")
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    bandwidth = []
    for i in range(29, -1, -1):
        t = now - timedelta(minutes=i * 2)
        br = random.Random(f"bw:{t.isoformat()}")
        bandwidth.append({"time": t.strftime("%H:%M"), "inbound": round(300 + br.random() * 500),
                          "outbound": round(150 + br.random() * 300)})

    return {
        "stats": {
            "devices_total": len(devices),
            "devices_up": up_count,
            "devices_degraded": sum(1 for d in devices if d["status"] == "degraded"),
            "devices_down": sum(1 for d in devices if d["status"] == "down"),
            "availability": round(99 + r.uniform(0.2, 0.98), 2),
        },
        "devices": devices,
        "links": links,
        "bandwidth": bandwidth,
    }


# --------------------------------------------------------------------------- CloudOps

CLOUD_FINDINGS = [
    ("critical", "AWS", "s3://aegis-backups", "Bucket allows public read access"),
    ("high", "AWS", "iam-user/ci-deployer", "Access key older than 90 days"),
    ("high", "Azure", "nsg-web-prod", "Port 22 open to 0.0.0.0/0"),
    ("medium", "GCP", "gke-cluster-prod", "Legacy ABAC authorization enabled"),
    ("medium", "AWS", "rds-orders", "Automated backups retention below 7 days"),
    ("low", "Azure", "storage-logs", "Soft delete disabled"),
    ("medium", "GCP", "bucket-analytics", "Uniform bucket-level access disabled"),
    ("high", "AWS", "ec2/i-0a1b2c3d", "IMDSv1 enabled"),
]


def cloud_overview() -> dict:
    r = _rng("cloud", 60)
    providers = []
    for name, base_cost in (("AWS", 18400), ("Azure", 9600), ("GCP", 5200)):
        providers.append({
            "provider": name,
            "resources": r.randint(80, 420),
            "monthly_cost": round(base_cost * r.uniform(0.92, 1.08)),
            "health": round(r.uniform(85, 99)),
        })

    services = []
    for svc, base in (("Compute", 12800), ("Storage", 5400), ("Database", 7100), ("Networking", 3300),
                      ("Kubernetes", 4100), ("Other", 1500)):
        services.append({"service": svc, "cost": round(base * r.uniform(0.9, 1.1))})

    findings_count = r.randint(5, len(CLOUD_FINDINGS))
    findings = [
        {"severity": s, "provider": p, "resource": res, "issue": issue}
        for s, p, res, issue in r.sample(CLOUD_FINDINGS, findings_count)
    ]
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank[f["severity"]])

    compliance = [
        {"framework": "CIS Benchmarks", "score": r.randint(72, 94)},
        {"framework": "SOC 2", "score": r.randint(78, 96)},
        {"framework": "ISO 27001", "score": r.randint(70, 92)},
        {"framework": "PCI DSS", "score": r.randint(65, 90)},
    ]
    return {
        "stats": {
            "total_resources": sum(p["resources"] for p in providers),
            "monthly_cost": sum(p["monthly_cost"] for p in providers),
            "open_findings": len(findings),
            "posture_score": round(sum(c["score"] for c in compliance) / len(compliance)),
        },
        "providers": providers,
        "cost_by_service": services,
        "findings": findings,
        "compliance": compliance,
    }


# --------------------------------------------------------------------------- DevSecOps

REPOS = ["aegis-api", "aegis-dashboard", "payments-service", "auth-gateway", "data-pipeline", "mobile-app"]
PIPELINE_STAGES = ["build", "unit-tests", "sast", "dependency-scan", "container-scan", "deploy"]


def devsecops_overview() -> dict:
    r = _rng("devsecops", 30)
    repos = []
    for name in REPOS:
        vulns = {"critical": r.randint(0, 2), "high": r.randint(0, 6), "medium": r.randint(0, 14), "low": r.randint(0, 20)}
        repos.append({
            "name": name,
            "vulnerabilities": vulns,
            "secrets_found": r.choice([0, 0, 0, 1, 2]),
            "last_scan": _iso(_now_ts() - r.randint(300, 86400)),
            "coverage": r.randint(45, 92),
        })

    pipelines = []
    for i in range(8):
        failed_stage = r.choice(PIPELINE_STAGES[1:5]) if r.random() < 0.25 else None
        pipelines.append({
            "id": f"run-{4820 - i}",
            "repo": r.choice(REPOS),
            "branch": r.choice(["main", "develop", "feature/sso", "fix/cve-patch"]),
            "status": "failed" if failed_stage else "passed",
            "failed_stage": failed_stage,
            "duration_s": r.randint(90, 720),
            "started_at": _iso(_now_ts() - i * r.randint(600, 2400)),
        })

    images = []
    for img in ("aegis-api:1.4.2", "dashboard:2.0.1", "payments:3.1.0", "nginx:1.25"):
        images.append({"image": img, "critical": r.randint(0, 2), "high": r.randint(0, 7), "base": r.choice(["alpine", "debian-slim", "distroless"])})

    total = {k: sum(repo["vulnerabilities"][k] for repo in repos) for k in ("critical", "high", "medium", "low")}
    return {
        "stats": {
            "repositories": len(repos),
            "open_vulnerabilities": sum(total.values()),
            "secrets_exposed": sum(repo["secrets_found"] for repo in repos),
            "pipeline_pass_rate": round(100 * sum(1 for p in pipelines if p["status"] == "passed") / len(pipelines)),
        },
        "vulnerability_totals": total,
        "repositories": repos,
        "pipelines": pipelines,
        "images": images,
    }


# --------------------------------------------------------------------------- Digital Twin

TWIN_NODES = [
    ("internet", "Internet", "internet", "external"),
    ("isp-a", "ISP-A", "internet", "external"),
    ("edge-fw-01", "Edge Firewall", "firewall", "edge"),
    ("waf", "WAF / CDN", "firewall", "edge"),
    ("core-rtr-01", "Core Router 1", "router", "core"),
    ("core-rtr-02", "Core Router 2", "router", "core"),
    ("dist-sw-01", "Distribution SW 1", "switch", "core"),
    ("web-01", "Web Server 1", "server", "servers"),
    ("web-02", "Web Server 2", "server", "servers"),
    ("app-01", "App Server", "server", "servers"),
    ("db-01", "PostgreSQL Primary", "database", "servers"),
    ("aws-vpc", "AWS VPC", "cloud", "cloud"),
    ("azure-vnet", "Azure VNet", "cloud", "cloud"),
    ("s3", "S3 Storage", "storage", "cloud"),
]

TWIN_EDGES = [
    ("internet", "isp-a"), ("isp-a", "edge-fw-01"), ("internet", "waf"), ("waf", "edge-fw-01"),
    ("edge-fw-01", "core-rtr-01"), ("edge-fw-01", "core-rtr-02"), ("core-rtr-01", "dist-sw-01"),
    ("core-rtr-02", "dist-sw-01"), ("dist-sw-01", "web-01"), ("dist-sw-01", "web-02"),
    ("dist-sw-01", "app-01"), ("app-01", "db-01"), ("core-rtr-01", "aws-vpc"),
    ("core-rtr-02", "azure-vnet"), ("aws-vpc", "s3"),
]

TWIN_ZONES = ["external", "edge", "core", "servers", "cloud"]


def twin_topology() -> dict:
    r = _rng("twin", 15)
    nodes = []
    for node_id, label, ntype, zone in TWIN_NODES:
        status = "up" if ntype == "internet" else _device_status(r)
        nodes.append({"id": node_id, "label": label, "type": ntype, "zone": zone, "status": status,
                      "cpu": None if status == "down" or ntype == "internet" else r.randint(5, 95)})
    status_by_id = {n["id"]: n["status"] for n in nodes}
    edges = []
    for a, b in TWIN_EDGES:
        down = "down" in (status_by_id[a], status_by_id[b])
        util = 0 if down else r.randint(5, 95)
        edges.append({"source": a, "target": b, "utilization": util,
                      "status": "down" if down else ("congested" if util > 85 else "ok")})
    return {"zones": TWIN_ZONES, "nodes": nodes, "edges": edges}


# --------------------------------------------------------------------------- Attack simulator

SCENARIOS = {
    "phishing": {
        "name": "Phishing Campaign",
        "description": "Credential-harvesting email leading to account takeover.",
        "severity": "high",
        "steps": [
            ("T1566", "Spear-phishing email delivered to finance team", "Email Gateway"),
            ("T1204", "User opens link and submits credentials", "Browser Isolation"),
            ("T1078", "Attacker signs in with stolen credentials", "IAM / Conditional Access"),
            ("T1621", "MFA fatigue push-bombing", "MFA number matching"),
        ],
    },
    "ransomware": {
        "name": "Ransomware Outbreak",
        "description": "Malicious macro drops a loader that encrypts file shares.",
        "severity": "critical",
        "steps": [
            ("T1566", "Malicious attachment received", "Email Gateway"),
            ("T1059", "Encoded PowerShell launches loader", "EDR script control"),
            ("T1021", "SMB lateral movement to file servers", "Network segmentation"),
            ("T1486", "Files encrypted on shared drives", "EDR ransomware protection"),
        ],
    },
    "brute_force": {
        "name": "VPN Brute Force",
        "description": "Password spraying against the remote access gateway.",
        "severity": "high",
        "steps": [
            ("T1110", "Password spray against VPN portal", "Rate limiting / lockout"),
            ("T1078", "Valid account compromised", "Impossible-travel detection"),
            ("T1021", "RDP to internal jump host", "Jump host MFA"),
        ],
    },
    "data_exfiltration": {
        "name": "Data Exfiltration",
        "description": "Insider stages and exfiltrates customer data to cloud storage.",
        "severity": "critical",
        "steps": [
            ("T1530", "Bulk download from cloud storage", "CASB anomaly detection"),
            ("T1071", "Data tunneled over HTTPS to unknown domain", "DNS / proxy filtering"),
            ("T1041", "Large outbound transfer over C2 channel", "DLP egress policy"),
        ],
    },
}


def list_scenarios() -> list[dict]:
    return [{"id": k, "name": v["name"], "description": v["description"], "severity": v["severity"],
             "steps": len(v["steps"])} for k, v in SCENARIOS.items()]


def run_scenario(scenario_id: str) -> dict:
    scenario = SCENARIOS[scenario_id]
    r = random.Random()  # each run is independent
    steps = []
    elapsed = 0
    chain_stopped = False
    for technique, action, control in scenario["steps"]:
        step = {
            "technique": technique,
            "technique_name": MITRE_TECHNIQUES.get(technique, (technique, ""))[0],
            "action": action,
            "control": control,
            "reached": not chain_stopped,
            "detected": False,
            "blocked": False,
            "time_offset_s": None,
        }
        if not chain_stopped:
            # Once a control blocks a stage, the attacker never reaches the later stages
            elapsed += r.randint(5, 90)
            step["time_offset_s"] = elapsed
            step["detected"] = r.random() < 0.7
            step["blocked"] = step["detected"] and r.random() < 0.6
            chain_stopped = step["blocked"]
        steps.append(step)

    reached = [s for s in steps if s["reached"]]
    detected_count = sum(s["detected"] for s in reached)
    first_block = next((i for i, s in enumerate(steps) if s["blocked"]), None)
    if first_block is not None:
        verdict = "contained"
    elif detected_count:
        verdict = "detected_not_contained"
    else:
        verdict = "missed"

    recommendations = [f"Strengthen control '{s['control']}' for {s['technique']} ({s['technique_name']})"
                       for s in reached if not s["detected"]]
    if not recommendations:
        recommendations = ["Every executed stage was detected. Keep validating with more advanced variants."]

    return {
        "scenario": {"id": scenario_id, "name": scenario["name"], "severity": scenario["severity"]},
        "steps": steps,
        # Share of the stages the attacker actually executed that were detected
        "detection_rate": round(100 * detected_count / len(reached)),
        "verdict": verdict,
        "contained_at_step": None if first_block is None else first_block + 1,
        "recommendations": recommendations,
    }
