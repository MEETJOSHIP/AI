"""The MITRE ATT&CK techniques AegisAI's detection rules and simulator refer to."""

TECHNIQUES = {
    "T1566": ("Phishing", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1204": ("User Execution", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1621": ("MFA Request Generation", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
}

TACTIC_ORDER = [
    "Initial Access", "Execution", "Persistence", "Credential Access", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]


def technique_name(technique_id: str | None) -> str:
    return TECHNIQUES.get(technique_id or "", (technique_id or "", ""))[0]


def tactic_of(technique_id: str | None) -> str | None:
    base = (technique_id or "").split(".")[0]
    entry = TECHNIQUES.get(base)
    return entry[1] if entry else None
