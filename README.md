# 🛡️ MITRE ATT&CK Mapper

A Python automation script that maps SOC threat findings to the **MITRE ATT&CK framework** — producing a full technique breakdown, attack chain summary, and structured JSON report for incident documentation and threat intelligence.

Designed to work alongside [soc-log-analyzer](https://github.com/MartyDickerson/soc-log-analyzer) and [phishing-analyzer](https://github.com/MartyDickerson/phishing-analyzer) as part of a complete SOC Python portfolio.

---

## 📌 What It Does

| Step | Action |
|------|--------|
| 1️⃣ Load | Reads threat findings JSON from your SOC tools |
| 2️⃣ Map | Matches each indicator to a MITRE ATT&CK Tactic + Technique |
| 3️⃣ Report | Prints color-coded breakdown with detections and mitigations |
| 4️⃣ Chain | Outputs the full adversary kill chain in sequence |
| 5️⃣ Save | Exports a structured JSON report for SIEM/TheHive/MISP |

---

## 🗺️ ATT&CK Techniques Covered

| Indicator | Tactic | Technique | ID |
|-----------|--------|-----------|-----|
| Brute Force | Credential Access | Brute Force: Password Guessing | T1110.001 |
| User Enumeration | Reconnaissance | Gather Victim Identity Information | T1589.003 |
| Login After Failures | Initial Access | Valid Accounts: Local Accounts | T1078.003 |
| External IP Login | Initial Access | External Remote Services | T1133 |
| Sudo Escalation | Privilege Escalation | Abuse Elevation: Sudo | T1548.003 |
| Phishing Email | Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Hyperlink Spoofing | Defense Evasion | Masquerading | T1036.005 |
| URL Shortener | Defense Evasion | Obfuscated Files or Information | T1027 |

---

## 🗂️ Project Structure

```
mitre-attack-mapper/
├── mapper.py                    # Main mapping pipeline
├── requirements.txt             # No third-party deps needed
├── input/
│   └── findings.json            # Threat findings input file
├── reports/
│   └── attack_map_report.json   # Auto-generated report
└── README.md
```

---

## ▶️ How to Run

**No third-party packages required — Python 3.6+ only.**

```bash
# Clone the repo
git clone https://github.com/MartyDickerson/mitre-attack-mapper.git
cd mitre-attack-mapper

# Run the mapper
python3 mapper.py
```

---

## 📄 Sample Output

```
====================================================================
       MITRE ATT&CK MAPPING REPORT
====================================================================
  Analyst : Marty Dickerson
  Source  : SOC Log Analyzer + Phishing Analyzer
  Total   : 8 technique(s) mapped

▌ TACTIC: Initial Access (TA0001)

  [CRITICAL] Valid Accounts (T1078) → Local Accounts (T1078.003)
  ► Observed : IP succeeded after 6 failures - possible credential stuffing
  ► Source   : soc-log-analyzer

⛓  ATTACK CHAIN SUMMARY
  Reconnaissance → Initial Access → Privilege Escalation → Defense Evasion → Credential Access
```

---

## 🔧 Adding Your Own Findings

Edit `input/findings.json` to add your own indicators:

```json
{
    "source": "My SOC Tools",
    "analyst": "Your Name",
    "date": "2026-01-15",
    "indicators": [
        {
            "type": "brute_force",
            "ip": "1.2.3.4",
            "detail": "50 failed SSH attempts in 10 minutes",
            "tool": "my-soc-tool"
        }
    ]
}
```

Supported indicator types: `brute_force`, `user_enumeration`, `successful_login_after_failures`, `external_ip_login`, `sudo_usage`, `phishing_email`, `hyperlink_spoofing`, `url_shortener`

---

## 💡 Skills Demonstrated

- **MITRE ATT&CK framework** knowledge and practical application
- **Threat classification** by Tactic, Technique, and Sub-technique
- **Kill chain reconstruction** from raw SOC findings
- **Incident documentation** with detection and mitigation guidance
- **JSON output** compatible with TheHive, MISP, and ATT&CK Navigator

---

## 🚀 Future Improvements

- [ ] ATT&CK Navigator layer export (JSON heatmap)
- [ ] Automatic pull from MITRE ATT&CK STIX data feed
- [ ] TheHive case creation via API
- [ ] MISP event export for threat sharing
- [ ] Auto-ingest output from soc-log-analyzer and phishing-analyzer

---

## 📚 SOC Context

This tool mirrors real SOC and Threat Intelligence workflows:
- **Incident classification** using a standardized framework
- **Threat actor profiling** based on observed TTPs
- **Detection gap analysis** — which techniques do you have coverage for?
- **Reporting to management** with clear, structured findings

---

## 🔗 Full SOC Python Portfolio

| Project | Description |
|---------|-------------|
| [soc-log-analyzer](https://github.com/MartyDickerson/soc-log-analyzer) | Detects brute force & credential attacks from auth logs |
| [phishing-analyzer](https://github.com/MartyDickerson/phishing-analyzer) | Parses email headers and scores phishing risk |
| [mitre-attack-mapper](https://github.com/MartyDickerson/mitre-attack-mapper) | Maps findings to MITRE ATT&CK techniques |

---

*Built as part of a SOC Python automation portfolio.*
