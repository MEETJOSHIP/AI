"""Simulated data for the parts of AegisAI that have no real source to connect to.

* CloudOps: there is no cloud account connected, so posture, cost and compliance figures are
  generated. Every API response that uses them is flagged `simulated: true`.
* Attack simulator: runs a scripted attack chain against randomised control outcomes; it is a
  tabletop exercise by design.

Cloud figures are seeded from a time bucket, so repeated calls within a minute return the same
numbers (no flicker between polls) while values still drift over time.
"""
import random
import time

from backend.services import mitre


def _rng(key: str, bucket_seconds: int = 15) -> random.Random:
    bucket = int(time.time() // bucket_seconds)
    return random.Random(f"{key}:{bucket}")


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
            "technique_name": mitre.technique_name(technique),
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
