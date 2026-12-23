# SOC Incident Investigation Write-ups

A collection of documented Blue Team / SOC Level 1 investigation labs and simulated case studies. Each write-up follows a structured triage workflow: alert analysis, evidence extraction (defanged IoCs), root-cause determination, and containment/remediation recommendations.

## Investigation Index

| # | Incident Type | Key Concepts & Tools | Status |
| :--- | :--- | :--- | :--- |
| **01** | [Phishing & Domain Spoofing (M365 Credential Harvesting)](./01-phishing-m365-spoofing/writeup.md) | Email Header Analysis, SPF/DKIM/DMARC Alignment, IoC Extraction, Entra ID Containment | Completed |
| **02** | [SIEM Log Hunting (KQL — Account Takeover & Phishing)](./02-siem-kql-hunting/writeup.md) | Kusto Query Language (KQL), Passive DNS, Authentication & Network Logs, MITRE ATT&CK | Completed |
| **03** | [Network & Host Log Triage (Linux, Windows & Wireshark)](./03-network-host-log-triage/writeup.md) | Windows Event IDs (4624/4625/4688), Linux Logs, Wireshark | Completed |

## Methodology

All cases follow a consistent 4-step SOC L1 triage approach:

1. **Detection & Context:** Identify what triggered the alert, affected assets, and timeline.
2. **Analysis & IoC Extraction:** Inspect raw artifacts (headers, logs, traffic) and safely defang indicators.
3. **Verdict:** Classify as True Positive, False Positive, or Benign True Positive with clear justification.
4. **Containment & Hardening:** Define immediate response actions and long-term preventive controls.
