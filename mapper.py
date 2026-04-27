#!/usr/bin/env python3
"""
====================================================
  MITRE ATT&CK Mapper
  Author: [Your Name]
  Description: Maps SOC threat findings to MITRE
  ATT&CK tactics and techniques, generates a
  structured report for threat intelligence and
  incident response documentation.
====================================================

  What is MITRE ATT&CK?
  ─────────────────────
  MITRE ATT&CK is a globally recognized framework
  that categorizes the tactics (WHY) and techniques
  (HOW) that adversaries use to attack systems.
  SOC analysts use it to classify threats, document
  incidents, and improve detection coverage.
====================================================
"""

import json
import os
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
CONFIG = {
    "input_file":  "input/findings.json",
    "report_file": "reports/attack_map_report.json",
}

# ─────────────────────────────────────────────
# MITRE ATT&CK KNOWLEDGE BASE
# ─────────────────────────────────────────────
# This maps indicator types (from your SOC tools)
# to MITRE ATT&CK Tactics and Techniques.
# Each entry includes:
#   - tactic:      The adversary's goal (WHY they do it)
#   - tactic_id:   MITRE Tactic ID (TA####)
#   - technique:   The specific method used (HOW)
#   - tech_id:     MITRE Technique ID (T####)
#   - subtechnique: More specific variation (optional)
#   - sub_id:      Sub-technique ID (T####.###)
#   - severity:    How critical this is in a SOC context
#   - description: Plain-English explanation
#   - mitigation:  How defenders can stop or detect it
# ─────────────────────────────────────────────
ATTACK_KNOWLEDGE_BASE = {

    "brute_force": {
        "tactic":        "Credential Access",
        "tactic_id":     "TA0006",
        "technique":     "Brute Force",
        "tech_id":       "T1110",
        "subtechnique":  "Password Guessing",
        "sub_id":        "T1110.001",
        "severity":      "HIGH",
        "description":   (
            "The adversary attempted multiple failed logins against a system, "
            "trying to guess valid credentials. This is one of the most common "
            "initial access techniques seen in SOC environments."
        ),
        "mitigation": [
            "Implement account lockout after N failed attempts",
            "Enable Multi-Factor Authentication (MFA)",
            "Use a SIEM rule to alert on >5 failures from same IP",
            "Block offending IPs via firewall or WAF",
        ],
        "detection": "Monitor for EventID 4625 (Windows) or 'Failed password' in auth.log (Linux)",
    },

    "user_enumeration": {
        "tactic":        "Reconnaissance",
        "tactic_id":     "TA0043",
        "technique":     "Gather Victim Identity Information",
        "tech_id":       "T1589",
        "subtechnique":  "Email Addresses / Usernames",
        "sub_id":        "T1589.003",
        "severity":      "HIGH",
        "description":   (
            "The adversary probed the system with invalid usernames to discover "
            "which accounts exist. This is a pre-attack reconnaissance step often "
            "seen before credential attacks."
        ),
        "mitigation": [
            "Return generic error messages — never confirm if a username exists",
            "Rate-limit login attempts per IP",
            "Alert on 'invalid user' entries in auth.log",
        ],
        "detection": "Monitor auth logs for 'invalid user' entries from the same IP in short timeframes",
    },

    "successful_login_after_failures": {
        "tactic":        "Initial Access",
        "tactic_id":     "TA0001",
        "technique":     "Valid Accounts",
        "tech_id":       "T1078",
        "subtechnique":  "Local Accounts",
        "sub_id":        "T1078.003",
        "severity":      "CRITICAL",
        "description":   (
            "After multiple failed attempts, the adversary successfully authenticated. "
            "This pattern strongly suggests credential stuffing or a successful brute "
            "force attack — the attacker now has a foothold in the environment."
        ),
        "mitigation": [
            "Immediately investigate — treat as confirmed compromise",
            "Reset credentials for the affected account",
            "Review all actions taken after the successful login",
            "Enable MFA on all remote access services",
        ],
        "detection": "Correlate failed login events with subsequent success from the same IP",
    },

    "external_ip_login": {
        "tactic":        "Initial Access",
        "tactic_id":     "TA0001",
        "technique":     "External Remote Services",
        "tech_id":       "T1133",
        "subtechnique":  None,
        "sub_id":        None,
        "severity":      "HIGH",
        "description":   (
            "A successful login originated from an external (non-private) IP address "
            "via a remote service such as SSH. Adversaries abuse externally facing "
            "remote services to gain initial access to networks."
        ),
        "mitigation": [
            "Restrict SSH access to known IP ranges via firewall rules",
            "Disable direct root login over SSH (PermitRootLogin no)",
            "Use VPN or jump host for all remote access",
            "Alert on any external IP successful login",
        ],
        "detection": "Monitor for successful logins from IPs outside known corporate ranges",
    },

    "sudo_usage": {
        "tactic":        "Privilege Escalation",
        "tactic_id":     "TA0004",
        "technique":     "Abuse Elevation Control Mechanism",
        "tech_id":       "T1548",
        "subtechnique":  "Sudo and Sudo Caching",
        "sub_id":        "T1548.003",
        "severity":      "HIGH",
        "description":   (
            "A user executed commands with elevated privileges via sudo. Adversaries "
            "use sudo to escalate from a standard user account to root, enabling "
            "full control of the compromised system."
        ),
        "mitigation": [
            "Apply principle of least privilege — restrict sudo to specific commands",
            "Log all sudo usage (already enabled in most Linux distros)",
            "Alert on sudo /bin/bash or /bin/sh — signs of full shell escalation",
            "Audit /etc/sudoers regularly",
        ],
        "detection": "Monitor sudo logs for unrestricted shell commands (/bin/bash, /bin/sh)",
    },

    "phishing_email": {
        "tactic":        "Initial Access",
        "tactic_id":     "TA0001",
        "technique":     "Phishing",
        "tech_id":       "T1566",
        "subtechnique":  "Spearphishing Link",
        "sub_id":        "T1566.002",
        "severity":      "CRITICAL",
        "description":   (
            "A phishing email was detected with multiple authentication failures "
            "(SPF/DKIM/DMARC) and social engineering indicators. Phishing is the "
            "most common initial access vector used by threat actors globally."
        ),
        "mitigation": [
            "Enable and enforce DMARC with reject policy",
            "Deploy email security gateway (Proofpoint, Mimecast)",
            "Train users to recognize phishing indicators",
            "Report to abuse@[sending-domain] and block sender",
        ],
        "detection": "Monitor email gateway logs for SPF/DKIM/DMARC failures combined with urgency language",
    },

    "hyperlink_spoofing": {
        "tactic":        "Defense Evasion",
        "tactic_id":     "TA0005",
        "technique":     "Masquerading",
        "tech_id":       "T1036",
        "subtechnique":  "Match Legitimate Name or Location",
        "sub_id":        "T1036.005",
        "severity":      "CRITICAL",
        "description":   (
            "The email contained a hyperlink where the visible text showed a trusted "
            "URL (e.g. paypal.com) but the actual href pointed to a malicious domain. "
            "This is a core phishing technique designed to deceive users into clicking "
            "malicious links."
        ),
        "mitigation": [
            "Enable link scanning in email security gateway",
            "Use browser extensions that show real URL destinations",
            "Train users to hover over links before clicking",
            "Sandbox all URLs in incoming emails",
        ],
        "detection": "Parse email HTML for anchor tags where display text differs from href value",
    },

    "url_shortener": {
        "tactic":        "Defense Evasion",
        "tactic_id":     "TA0005",
        "technique":     "Obfuscated Files or Information",
        "tech_id":       "T1027",
        "subtechnique":  None,
        "sub_id":        None,
        "severity":      "MEDIUM",
        "description":   (
            "A URL shortener service was used to hide the true destination of a link. "
            "Adversaries use URL shorteners to bypass URL reputation checks and "
            "prevent defenders from easily identifying malicious destinations."
        ),
        "mitigation": [
            "Block known URL shortener domains at the email gateway",
            "Automatically expand and scan shortened URLs",
            "Flag all shortened URLs for analyst review",
        ],
        "detection": "Scan email body for known URL shortener domains (bit.ly, tinyurl.com, etc.)",
    },
}


# ─────────────────────────────────────────────
# STEP 1: Load Findings from Input File
# ─────────────────────────────────────────────
def load_findings(filepath):
    """
    Reads the JSON findings file produced by your
    soc-log-analyzer or phishing-analyzer tools.
    """
    print(f"[*] Loading findings from: {filepath}")
    with open(filepath, "r") as f:
        data = json.load(f)
    print(f"[+] Loaded {len(data['indicators'])} indicator(s) from {data['source']}\n")
    return data


# ─────────────────────────────────────────────
# STEP 2: Map Findings to ATT&CK Techniques
# ─────────────────────────────────────────────
def map_to_attack(indicators):
    """
    Takes each indicator and looks it up in the
    ATT&CK knowledge base. Returns a list of mapped
    techniques with full context.
    """
    mapped = []
    unmapped = []

    for indicator in indicators:
        itype = indicator.get("type")

        if itype in ATTACK_KNOWLEDGE_BASE:
            technique = ATTACK_KNOWLEDGE_BASE[itype].copy()
            technique["indicator"]   = indicator
            technique["indicator_type"] = itype
            mapped.append(technique)
        else:
            unmapped.append(itype)

    if unmapped:
        print(f"[!] Could not map {len(unmapped)} indicator(s): {unmapped}")

    print(f"[+] Successfully mapped {len(mapped)} indicator(s) to ATT&CK techniques.\n")
    return mapped


# ─────────────────────────────────────────────
# STEP 3: Print the ATT&CK Map to Terminal
# ─────────────────────────────────────────────
COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[93m",
    "MEDIUM":   "\033[94m",
    "INFO":     "\033[92m",
    "RESET":    "\033[0m",
    "BOLD":     "\033[1m",
    "CYAN":     "\033[96m",
    "WHITE":    "\033[97m",
}

def print_attack_map(mapped, metadata):
    print("\n" + "=" * 68)
    print("       MITRE ATT&CK MAPPING REPORT")
    print("=" * 68)
    print(f"  Analyst : {metadata.get('analyst', 'Unknown')}")
    print(f"  Source  : {metadata.get('source', 'Unknown')}")
    print(f"  Date    : {metadata.get('date', 'Unknown')}")
    print(f"  Total   : {len(mapped)} technique(s) mapped")
    print("=" * 68)

    # Group by tactic so the output reads like an attack chain
    tactic_groups = defaultdict(list)
    for m in mapped:
        tactic_groups[m["tactic"]].append(m)

    # Print each tactic group
    for tactic, techniques in tactic_groups.items():
        tactic_id = techniques[0]["tactic_id"]
        print(f"\n{COLORS['BOLD']}{COLORS['CYAN']}▌ TACTIC: {tactic} ({tactic_id}){COLORS['RESET']}")
        print(f"  {'─' * 60}")

        for t in techniques:
            color = COLORS.get(t["severity"], COLORS["RESET"])

            # Technique header
            sub = f" → {t['subtechnique']} ({t['sub_id']})" if t.get("subtechnique") else ""
            print(f"\n  {color}[{t['severity']}]{COLORS['RESET']} "
                  f"{COLORS['BOLD']}{t['technique']} ({t['tech_id']}){COLORS['RESET']}{sub}")

            # Indicator detail
            ind = t["indicator"]
            detail = ind.get("detail", "")
            tool   = ind.get("tool", "")
            print(f"  {COLORS['WHITE']}► Observed : {detail}{COLORS['RESET']}")
            print(f"  {COLORS['WHITE']}► Source   : {tool}{COLORS['RESET']}")

            # Description
            print(f"\n  What it means:")
            # Word wrap description at 60 chars
            words = t["description"].split()
            line  = "    "
            for word in words:
                if len(line) + len(word) > 64:
                    print(line)
                    line = "    " + word + " "
                else:
                    line += word + " "
            if line.strip():
                print(line)

            # Detection
            print(f"\n  {COLORS['CYAN']}Detection:{COLORS['RESET']}")
            print(f"    {t['detection']}")

            # Mitigations
            print(f"\n  {COLORS['CYAN']}Mitigations:{COLORS['RESET']}")
            for m in t["mitigation"]:
                print(f"    • {m}")

    print("\n" + "=" * 68)


# ─────────────────────────────────────────────
# STEP 4: Print Attack Chain Summary
# ─────────────────────────────────────────────
def print_attack_chain(mapped):
    """
    Shows the full attack chain in order — from
    reconnaissance all the way to privilege escalation.
    This is what you'd present in an incident report.
    """
    # Define tactic order (kill chain sequence)
    tactic_order = [
        "Reconnaissance",
        "Resource Development",
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Impact",
    ]

    tactic_groups = defaultdict(list)
    for m in mapped:
        tactic_groups[m["tactic"]].append(m)

    # Only show tactics that were detected
    detected_tactics = [t for t in tactic_order if t in tactic_groups]

    print(f"\n{COLORS['BOLD']}⛓  ATTACK CHAIN SUMMARY{COLORS['RESET']}")
    print("  " + " → ".join(
        f"{COLORS['CYAN']}{t}{COLORS['RESET']}" for t in detected_tactics
    ))

    print(f"\n{COLORS['BOLD']}📋 TECHNIQUES DETECTED:{COLORS['RESET']}")
    seen = set()
    for tactic in detected_tactics:
        for m in tactic_groups[tactic]:
            tid = m["tech_id"]
            if tid not in seen:
                seen.add(tid)
                color = COLORS.get(m["severity"], COLORS["RESET"])
                sub = f" / {m['sub_id']}" if m.get("sub_id") else ""
                print(f"  {color}[{m['severity']}]{COLORS['RESET']} "
                      f"{m['tech_id']}{sub} — {m['technique']}"
                      + (f" → {m['subtechnique']}" if m.get("subtechnique") else ""))

    print("\n" + "=" * 68)


# ─────────────────────────────────────────────
# STEP 5: Save JSON Report
# ─────────────────────────────────────────────
def save_report(mapped, metadata):
    """
    Saves the full ATT&CK mapping as a JSON file.
    This format can be imported into tools like
    TheHive, MISP, or ATT&CK Navigator.
    """
    # Build tactic summary
    tactic_summary = defaultdict(list)
    for m in mapped:
        tactic_summary[m["tactic"]].append({
            "technique":    m["technique"],
            "tech_id":      m["tech_id"],
            "subtechnique": m.get("subtechnique"),
            "sub_id":       m.get("sub_id"),
            "severity":     m["severity"],
            "indicator":    m["indicator"],
            "mitigation":   m["mitigation"],
            "detection":    m["detection"],
        })

    report = {
        "generated_at":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "analyst":       metadata.get("analyst"),
        "source":        metadata.get("source"),
        "incident_date": metadata.get("date"),
        "total_techniques_mapped": len(set(m["tech_id"] for m in mapped)),
        "total_tactics_covered":   len(set(m["tactic"] for m in mapped)),
        "severity_summary": {
            "CRITICAL": sum(1 for m in mapped if m["severity"] == "CRITICAL"),
            "HIGH":     sum(1 for m in mapped if m["severity"] == "HIGH"),
            "MEDIUM":   sum(1 for m in mapped if m["severity"] == "MEDIUM"),
        },
        "attack_map": dict(tactic_summary),
    }

    with open(CONFIG["report_file"], "w") as f:
        json.dump(report, f, indent=4)

    print(f"\n[+] Report saved to: {CONFIG['report_file']}")


# ─────────────────────────────────────────────
# MAIN — Run the full mapper pipeline
# ─────────────────────────────────────────────
def main():
    print("\n[*] Starting MITRE ATT&CK Mapper...\n")

    # Step 1: Load
    data       = load_findings(CONFIG["input_file"])
    metadata   = {k: v for k, v in data.items() if k != "indicators"}
    indicators = data["indicators"]

    # Step 2: Map
    mapped = map_to_attack(indicators)

    # Step 3: Print full technique details
    print_attack_map(mapped, metadata)

    # Step 4: Print attack chain
    print_attack_chain(mapped)

    # Step 5: Save
    save_report(mapped, metadata)

    print("\n[*] Mapping complete.\n")


if __name__ == "__main__":
    main()
