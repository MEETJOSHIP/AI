"""Admin commands. Run from the repository root:

    python -m backend.manage migrate                  apply database migrations (Alembic)
    python -m backend.manage seed                     load demo users, incidents and SOC activity
    python -m backend.manage make-admin you@company.com

`seed` is safe to run more than once: existing users are left alone (their passwords are not
changed) and incidents / security events are only added to empty tables. Demo users get the
password in SEED_PASSWORD, or a random one that is printed once.
"""
import os
import secrets
import sys
from datetime import timedelta

from backend import models
from backend.auth import hash_password
from backend.database import SessionLocal
from backend.migrate import upgrade_to_head
from backend.services import detection, noc
from backend.services.timeutil import utcnow

DEMO_USERS = [
    ("admin@example.com", "Ada Admin", models.Role.admin),
    ("maya.manager@example.com", "Maya Manager", models.Role.manager),
    ("sam.analyst@example.com", "Sam Analyst", models.Role.soc_analyst),
    ("nikhil.noc@example.com", "Nikhil NOC", models.Role.noc_engineer),
    ("chloe.cloud@example.com", "Chloe Cloud", models.Role.cloud_engineer),
]

# (title, description, severity, status, assignee email or None, days ago, hours to resolve/update)
DEMO_INCIDENTS = [
    ("Ransomware note found on FS-01 file share", "EDR quarantined the encryptor on FS-01; 214 files renamed with .lck before containment. Backups from 02:00 verified.",
     "critical", "investigating", "sam.analyst@example.com", 0.2, None),
    ("Brute force against VPN gateway from 203.0.113.45", "Password spraying across 40 accounts in 15 minutes. Source blocked at the edge firewall.",
     "high", "resolved", "sam.analyst@example.com", 1.1, 3.5),
    ("Privileged login from new country for finance admin", "Impossible-travel alert: Mumbai and Frankfurt sign-ins 20 minutes apart. Session revoked, MFA reset pending.",
     "critical", "open", None, 0.5, None),
    ("Public read access on S3 bucket aegis-backups", "CSPM flagged ACL granting AllUsers READ. 3 objects downloaded from unknown IPs before the fix.",
     "high", "resolved", "chloe.cloud@example.com", 2.3, 6.0),
    ("Core router core-rtr-02 BGP session flapping", "Session to ISP-B reset 14 times in an hour; traffic failed over to ISP-A.",
     "medium", "resolved", "nikhil.noc@example.com", 3.0, 2.0),
    ("Phishing campaign impersonating payroll", "27 users received 'salary revision' emails; 2 submitted credentials. Both accounts reset.",
     "high", "investigating", "sam.analyst@example.com", 0.9, None),
    ("TLS certificate for api.example.com expires in 7 days", "Renewal ticket raised with the PKI team.",
     "low", "open", "nikhil.noc@example.com", 4.2, None),
    ("Encoded PowerShell executed on WS-114", "Base64 command downloading a script from a paste site. Host isolated for forensics.",
     "high", "resolved", "sam.analyst@example.com", 5.5, 9.0),
    ("Database replication lag above 30s on orders cluster", "Caused by a long-running analytics query; query killed and moved to the replica.",
     "medium", "resolved", "nikhil.noc@example.com", 6.1, 1.5),
    ("IAM access key older than 365 days on ci-deployer", "Key rotated and old key disabled after pipeline update.",
     "medium", "resolved", "chloe.cloud@example.com", 7.4, 26.0),
    ("Suspicious OAuth app consent in Microsoft 365", "Unverified app requested Mail.Read for 3 users. Consent revoked tenant-wide.",
     "high", "resolved", "sam.analyst@example.com", 8.0, 4.0),
    ("Port 22 open to the internet on nsg-web-prod", "Rule added during an emergency fix and never removed.",
     "high", "open", None, 1.8, None),
    ("Spike in 5xx errors on checkout service", "Error rate reached 12% after deploy 4.18.2; rolled back.",
     "medium", "resolved", "nikhil.noc@example.com", 9.3, 0.8),
    ("Outdated OpenSSL on legacy reporting server", "Server is scheduled for decommissioning; compensating firewall rule applied.",
     "low", "investigating", "chloe.cloud@example.com", 10.5, None),
    ("Data exfiltration attempt over DNS tunnelling", "High-entropy subdomain queries to a newly registered domain from WS-203. Domain sinkholed.",
     "critical", "resolved", "sam.analyst@example.com", 11.2, 12.0),
    ("Wireless controller wlc-01 high CPU", "CPU at 95% after firmware update; vendor case opened.",
     "low", "resolved", "nikhil.noc@example.com", 12.0, 30.0),
    ("Unapproved crypto-miner container in staging cluster", "Image pulled from a public registry by a test job. Namespace locked down.",
     "high", "resolved", "chloe.cloud@example.com", 12.8, 5.0),
    ("Service account password found in wiki page", "Credential removed from the page history and rotated.",
     "medium", "open", None, 2.9, None),
    ("Repeated MFA push prompts reported by CFO", "MFA fatigue attempt; number matching enforced for executives.",
     "high", "resolved", "sam.analyst@example.com", 13.5, 2.5),
    ("Backup job failed for HR database", "Disk full on the backup target; old snapshots pruned and job re-run successfully.",
     "medium", "resolved", "nikhil.noc@example.com", 4.8, 7.0),
]


def make_admin(email: str) -> int:
    upgrade_to_head()
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.email == email.strip().lower()).first()
        if not user:
            print(f"No user with email {email!r}. Register the account in the app first.")
            return 1
        user.role = models.Role.admin
        db.commit()
        print(f"{user.email} is now an admin.")
        return 0
    finally:
        db.close()


def _seed_users(db) -> dict:
    password = os.getenv("SEED_PASSWORD") or None
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(12)
    hashed = hash_password(password)
    created = []
    users = {}
    for email, name, role in DEMO_USERS:
        user = db.query(models.User).filter(models.User.email == email).first()
        if user is None:
            user = models.User(email=email, full_name=name, role=role, hashed_password=hashed)
            db.add(user)
            created.append(email)
        users[email] = user
    db.commit()
    if created:
        print(f"Created {len(created)} demo user(s): {', '.join(created)}")
        if generated:
            print(f"Their password (shown once; set SEED_PASSWORD to choose one): {password}")
        else:
            print("Their password is the value of SEED_PASSWORD.")
    else:
        print("Demo users already exist; left unchanged.")
    return users


def _seed_incidents(db, users: dict) -> None:
    if db.query(models.Incident).count():
        print("Incidents table is not empty; skipped sample incidents.")
        return
    now = utcnow()
    for title, desc, sev, status, assignee, days_ago, hours in DEMO_INCIDENTS:
        created = now - timedelta(days=days_ago)
        updated = created + timedelta(hours=hours) if hours else created + timedelta(minutes=20)
        db.add(models.Incident(
            title=title, description=desc, severity=models.Severity(sev), status=models.Status(status),
            assigned_to=users[assignee].id if assignee else None, created_at=created, updated_at=min(updated, now),
        ))
    db.commit()
    print(f"Added {len(DEMO_INCIDENTS)} sample incidents across the last 14 days.")


def _seed_security_activity(db) -> None:
    """Replays a realistic sequence of events through the real detection rules."""
    if db.query(models.SecurityEvent).count():
        print("Security events table is not empty; skipped sample SOC activity.")
        return
    now = utcnow()
    seeded = {"seeded": True}

    def ev(event_type, minutes_ago, **kw):
        detection.record_event(db, event_type, at=now - timedelta(minutes=minutes_ago), detail={**seeded, **kw.pop("detail", {})},
                               commit=False, **kw)

    # Password spraying from one address (TEST-NET-3 documentation range) -> brute-force alerts
    for i, target in enumerate(["admin@example.com"] * 4 + ["maya.manager@example.com", "sam.analyst@example.com"] * 2):
        ev(detection.LOGIN_FAILED, 300 - i, src_ip="203.0.113.45", username=target, message=f"Failed login for {target}")
    # Three failures then a success for one account -> possible account takeover
    for i in range(3):
        ev(detection.LOGIN_FAILED, 95 - i, src_ip="198.51.100.23", username="sam.analyst@example.com",
           message="Failed login for sam.analyst@example.com")
    ev(detection.LOGIN_SUCCEEDED, 91, src_ip="198.51.100.23", username="sam.analyst@example.com",
       message="Login for sam.analyst@example.com")
    # Events from external sensors, as they would arrive through POST /api/soc/events
    ev("ingest.edr.process_blocked", 1500, source="edr-sensor", severity=models.Severity.high, src_ip="10.0.4.114",
       technique="T1059", message="Encoded PowerShell blocked on WS-114")
    ev("ingest.ids.c2_beacon", 700, source="suricata", severity=models.Severity.critical, src_ip="10.0.4.203",
       technique="T1071", message="C2 beacon pattern to 192.0.2.77 over HTTPS")
    ev("ingest.email.phish_reported", 400, source="mail-gateway", severity=models.Severity.medium, technique="T1566",
       message="User reported phishing email 'Salary revision 2026'")
    ev("ingest.casb.bulk_download", 2600, source="casb", severity=models.Severity.high, username="chloe.cloud@example.com",
       technique="T1530", message="Bulk download of 1,240 objects from finance bucket")
    db.commit()
    print(f"Added {db.query(models.SecurityEvent).count()} security events; "
          f"detection rules raised {db.query(models.Alert).count()} alert(s).")


def seed() -> int:
    upgrade_to_head()
    db = SessionLocal()
    try:
        users = _seed_users(db)
        _seed_incidents(db, users)
        _seed_security_activity(db)
        noc.ensure_default_targets(db)
        print(f"NOC is monitoring {db.query(models.MonitoredTarget).count()} target(s).")
        return 0
    finally:
        db.close()


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "make-admin":
        return make_admin(argv[1])
    if argv == ["migrate"]:
        upgrade_to_head()
        print("Database is at the latest migration.")
        return 0
    if argv == ["seed"]:
        return seed()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
