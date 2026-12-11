# 🛡️ ScamShield LK

**A private, plain-language scam checker for non-technical smartphone users in Sri Lanka.**

ScamShield LK is a lightweight, zero-backend web application that runs **100% locally inside the user's browser**. Users can paste any suspicious SMS, WhatsApp forward, email body, or link to receive an instant, jargon-free risk verdict, plain-language reasons explaining *why* it looks suspicious, and concrete next steps—available in **English and Sinhala**.

---

## ✨ Key Features

* **🔒 100% Private & Offline-Capable:** Zero network requests (`0 bytes` uploaded), no cookies, no `localStorage`, and no external API calls. Everything runs on the user's device.
* **🪪 Automatic Local PII Redaction:** Detects and masks payment card numbers (validated via Luhn checksum) and Sri Lankan National Identity Card (NIC) numbers (both 9-digit + V/X and 12-digit formats) *before* scoring, notifying the user immediately.
* **🚦 Clear Three-Tier Verdicts:** Classifies messages into **Very likely a scam** (`55–100`), **Be careful** (`25–54`), or **No clear warning signs** (`0–24`) with high-contrast, accessible traffic-light banners.
* **🧠 15 Social-Engineering Pattern Rules:** Detects urgency, OTP/PIN requests, account suspension threats, prize/lottery lures, advance fees, job/investment scams, legal threats, secrecy prompts, remote-access app requests, parcel delivery holds, refunds, KYC updates, and Sinhala/Tamil scam phrasing.
* **🔗 Structural URL & Brand-Mismatch Checks:** Extracts links to detect look-alike domains, URL shorteners, raw IP hosts, `@` redirection tricks, non-HTTPS links, zero-width Unicode evasion, and mismatches between Sri Lankan banks/telcos/couriers and non-official URLs.
* **🌐 Bilingual Interface (English & Sinhala):** One-tap language toggle with large typography (`18 px`), `48 px` touch targets, dark mode, and screen-reader support.

---

## 🏗️ Project Structure

```text
scamshield-lk/
├── index.html          # Main multi-file web interface with strict CSP
├── styles.css          # Accessible, responsive styling & dark mode
├── app.js              # UI controller, language switch & safe textContent rendering
├── engine.js           # Core detection engine, PII redactor & URL parser (Browser + Node)
├── standalone.html     # Single-file offline build for direct double-click / mobile sharing
├── tests.js            # 28 automated normal, attack, misuse & latency tests
└── README.md           # Project documentation