# Incident Writeup #02: Account Takeover & Credential Phishing Investigation (KQL / SIEM)

**Date:** December 2026  
**Environment:** KC7 Cyber — *A Rap Beef: An Intro to Security Investigations* (Azure Data Explorer / KQL)  
**Attack Vectors:** OSINT-Assisted Account Recovery Abuse, Credential Phishing, Mailbox Discovery & Data Collection  
**Status:** Closed (35/35 Objectives Completed)

---

## 1. Executive Summary

An external threat actor operating from `18.66.52[.]227` targeted OWL Records (`owl-records[.]com`) and specifically compromised the email account of artist **Dwake** (`dwaudrey`). The investigation uncovered two parallel intrusion paths converging on the victim's mailbox:

1. **OSINT-Driven Account Recovery:** The attacker harvested personal details publicly exposed in Dwake's lyrics (*Washington* and *Fluffy*) to answer account-recovery questions on the OWL Records portal.
2. **Targeted Phishing Campaign:** Using infrastructure tied to the same IP (`betterlyrics4u[.]com`), the actor sent ghostwriting and free-beat lures to 10 employees. The email delivered to Dwake bypassed filtering (`CLEAN` verdict). Dwake's endpoint (`10.10.0.5`) visited the credential-harvesting page on April 15, 2024 at `12:03 UTC`, followed exactly one hour later (`13:03 UTC`) by a successful login to his mailbox from `18.66.52[.]227`.

Post-compromise activity included internal mailbox searches for sensitive material and an HTTP `200` download request for `DwakesDirtySecrets.zip` on April 30, 2024.

---

## 2. Data Sources & Tools

* **Query Language:** Kusto Query Language (KQL)
* **Log Tables Analyzed:**
  * `InboundNetworkEvents` — External web requests targeting OWL Records infrastructure
  * `PassiveDns` — Historical IP-to-domain resolution records
  * `Email` — Inbound/outbound mail metadata, filter verdicts, and embedded links
  * `Employees` — Corporate directory (usernames, emails, and assigned endpoint IPs)
  * `OutboundNetworkEvents` — Internal endpoint web browsing telemetry
  * `AuthenticationEvents` — Account login attempts and results

---

## 3. Investigation Methodology & KQL Hunting

### Phase 1: Reconnaissance & Account Recovery Abuse
Investigating inbound web logs revealed `18.66.52[.]227` enumerating artist contact pages and submitting personal details leaked in Dwake's lyrics to the password-recovery endpoint.

```kql
// Identify inbound requests containing OSINT keywords from the victim's lyrics
InboundNetworkEvents
| where url has_any("washington", "fluffy")
| project timestamp, src_ip, url
| sort by timestamp asc
```

```kql
// Pivot on the suspect IP to review full web reconnaissance and password-reset activity
InboundNetworkEvents
| where src_ip == "18.66.52.227"
| project timestamp, src_ip, url
| sort by timestamp asc
```

**Finding:** Confirmed reconnaissance against `/artists/email_contacts/` and account-recovery requests targeting Dwake's account (`dwaudrey`) using the answers `Washington` and `Fluffy`.

---

### Phase 2: Infrastructure Pivoting & Phishing Scope
Pivoting from the attacker's IP to `PassiveDns` exposed a malicious domain, which was then hunted across the `Email` table to determine campaign blast radius.

```kql
// Resolve domains historically hosted on the attacker's IP
PassiveDns
| where ip == "18.66.52.227"
```

```kql
// Hunt for phishing emails containing the malicious domain in the link column
Email
| where link has "betterlyrics4u.com"
| project timestamp, sender, reply_to, recipient, subject, verdict, link
| sort by timestamp asc
```

**Finding:** `18.66.52[.]227` resolved to `betterlyrics4u[.]com`. Two sender addresses used this domain to target **10 OWL Records employees** with free beats and ghostwriting lures. Notably, the email sent to Dwake was marked `CLEAN` by the email gateway.

---

### Phase 3: Victim Identification, Click Confirmation & Account Takeover
To determine whether Dwake interacted with the phishing link and whether unauthorized access occurred, his directory record was queried to extract his endpoint IP and username.

```kql
// Retrieve victim's username and assigned workstation IP
Employees
| where name has "Dwake"
| project name, email_addr, username, ip_addr
```

```kql
// Verify if Dwake's workstation (10.10.0.5) visited the credential-harvesting domain
OutboundNetworkEvents
| where src_ip == "10.10.0.5"
| where url has "betterlyrics4u.com"
| project timestamp, src_ip, url
```

```kql
// Check authentication logs for unauthorized access to Dwake's account
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
| sort by timestamp asc
```

**Finding:**
* **2024-04-15 12:03 UTC:** Dwake's workstation (`10.10.0.5`) browsed to `betterlyrics4u[.]com`.
* **2024-04-15 13:03 UTC:** Exactly one hour later, `18.66.52[.]227` successfully authenticated to `dwaudrey`'s mailbox.

---

### Phase 4: Post-Compromise Discovery & Data Collection
Tracking subsequent requests from the attacker's IP revealed mailbox searches for sensitive keywords (*scandals*, *secrets*, *confidential*) and an archive download request.

```kql
// Trace post-compromise webmail searches and file download requests
InboundNetworkEvents
| where src_ip == "18.66.52.227"
| where url has_any("scandal", "secret", "confidential", ".zip")
| project timestamp, src_ip, url
| sort by timestamp asc
```

**Finding:** On **April 30, 2024**, the attacker issued a request for `DwakesDirtySecrets.zip` returning `HTTP 200`. *(Analyst note: An HTTP 200 log confirms the request succeeded at the application layer, though full file contents and transferred byte volume cannot be verified from web logs alone.)*

---

## 4. Attack Path & Timeline (UTC)

![Attack Path Diagram](./evidence/attack-path-diagram.png)

| Date / Time (UTC) | Phase | Activity |
| :--- | :--- | :--- |
| **2024-04-10 to 04-11** | Reconnaissance & Recovery Abuse | `18.66.52[.]227` enumerates OWL Records contacts and submits OSINT recovery answers (`Washington`, `Fluffy`). |
| **2024-04-15 (Prior to 12:03)** | Delivery | Phishing email containing `betterlyrics4u[.]com` link bypasses filter (`CLEAN`) and lands in Dwake's inbox. |
| **2024-04-15 12:03** | Exploitation | Dwake's device (`10.10.0.5`) visits the `betterlyrics4u[.]com` credential-harvesting page. |
| **2024-04-15 13:03** | Initial Access | `18.66.52[.]227` successfully logs into Dwake's mailbox (`dwaudrey`). |
| **2024-04-30** | Collection | Attacker searches mailbox for sensitive terms and requests `DwakesDirtySecrets.zip` (`HTTP 200`). |

---

## 5. Indicators of Compromise (IoCs)

*(All network indicators are defanged for safety.)*

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **IPv4** | `18.66.52[.]227` | Threat actor source IP (reconnaissance, login, and post-compromise activity) |
| **Domain** | `betterlyrics4u[.]com` | Credential-harvesting domain resolved to `18.66.52[.]227` via Passive DNS |
| **File / Artifact** | `DwakesDirtySecrets.zip` | Sensitive archive requested from compromised webmail |
| **Compromised Account** | `dwaudrey` (`10.10.0.5`) | Targeted user account and internal workstation IP |

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- |
| **Reconnaissance** | `T1589` | Gather Victim Identity Information (OSINT from public lyrics) |
| **Initial Access** | `T1566.002` | Phishing: Spearphishing Link |
| **Initial Access / Defense Evasion** | `T1078` | Valid Accounts |
| **Collection** | `T1114` | Email Collection |

---

## 7. Remediation & Detection Recommendations

* **Immediate Containment:**
  * Revoke active sessions and force a password reset for `dwaudrey` and verify whether any of the other 9 targeted employees clicked `betterlyrics4u[.]com`.
  * Block `18.66.52[.]227` and `betterlyrics4u[.]com` at the firewall, DNS resolver, and email gateway.
* **Hardening:**
  * Deprecate static knowledge-based security questions (KBA) for account recovery; enforce phishing-resistant MFA (FIDO2 / Authenticator App).
  * Tune email security rules to inspect newly registered domains and credential-harvesting links that previously passed with a `CLEAN` verdict.
* **SIEM Detection Idea:**
  * Create a correlation rule alerting whenever a corporate endpoint accesses an external untrusted domain followed within 2 hours by a successful authentication to that user's account from an anomalous external IP.

---

## 8. Completion Evidence

![KC7 Badge Completed](./evidence/kc7-badge-completed.png)
