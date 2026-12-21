# Incident Write-up #01: Microsoft 365 Phishing & Domain Spoofing

* **Category:** Email Security / Phishing Triage
* **Environment:** Simulated SOC L1 Case Study
* **Severity:** High (Targets Finance department; potential BEC vector)
* **Verdict:** **True Positive** — Credential Harvesting via Domain Spoofing

---

## 1. Executive Summary
The Finance department (`finanzas@empresa-mx.com`) reported a suspicious email claiming their Microsoft 365 corporate password would expire within two hours. Header analysis confirmed domain spoofing against the organization's domain. Although SPF passed for the attacker's own bounce domain, DMARC failed due to domain misalignment, and the email reached the inbox because the target domain's DMARC policy was set to monitoring mode (`p=none`).

---

## 2. Raw Evidence (Email Headers & Body)

```text
Return-Path: <bounce@cloud-notify-auth.xyz>
Received: from mail.cloud-notify-auth.xyz ([198.51.100.77])
        by mx1.empresa-mx.com with ESMTP id 4x9K2m1L
        Mon, 21 Dec 2026 09:14:22 -0600 (CST)
Authentication-Results: mx1.empresa-mx.com;
        spf=pass smtp.mailfrom=cloud-notify-auth.xyz;
        dkim=none;
        dmarc=fail (p=none) header.from=empresa-mx.com
From: "Soporte TI - Mesa de Ayuda" <soporte-ti@empresa-mx.com>
Reply-To: <ti-ayuda@empresa-mx-soporte.xyz>
To: <finanzas@empresa-mx.com>
Subject: [ACCION REQUERIDA] Tu contrasena de Microsoft 365 vence en 2 horas
