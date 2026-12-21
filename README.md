# soc-incident-writeups
Documented SOC L1 incident investigations: phishing analysis, SIEM (KQL) queries, and log triage
# SOC Incident Investigation Write-ups

A collection of documented Blue Team / SOC Level 1 investigation labs and simulated case studies. Each write-up follows a structured triage workflow: alert analysis, evidence extraction (defanged IoCs), root-cause determination, and containment/remediation recommendations.

## Investigation Index

| # | Incident Type | Key Concepts & Tools | Status |
| :--- | :--- | :--- | :--- |
| **01** | [Phishing & Domain Spoofing (M365 Credential Harvesting)](./01-phishing-m365-spoofing/writeup.md) | Email Header Analysis, SPF/DKIM/DMARC Alignment, IoC Extraction, Entra ID Containment | Completed |
| **02** | SIEM Log Hunting (KQL) | Kusto Query Language (KQL), Authentication & Network Logs, Attack Timeline | In Progress |
| **03** | Network & Host Log Triage | Windows Event IDs (4624/4625/4688), Linux Logs, Wireshark | Planned |

## Methodology
All cases follow a consistent 4-step SOC L1 triage approach:
1. **Detection & Context:** Identify what triggered the alert, affected assets, and timeline.
2. **Analysis & IoC Extraction:** Inspect raw artifacts (headers, logs, traffic) and safely defang indicators.
3. **Verdict:** Classify as True Positive, False Positive, or Benign True Positive with clear justification.
4. **Containment & Hardening:** Define immediate response actions and long-term preventive controls.
