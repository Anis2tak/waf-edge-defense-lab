<p align="center">
  <img src="assets/banner.svg" alt="waf-edge-defense-lab: clean requests pass through the WAF, malicious ones get a 403" width="100%">
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1100&color=22D3EE&center=true&vCenter=true&width=720&lines=Nginx+%2B+ModSecurity+%2B+OWASP+CRS;Custom+SQLi+%2F+XSS+tuning+rules;False-positive+notes+that+actually+help;Automated+verification+tests" alt="Typing animation describing the lab">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Nginx-009639?style=for-the-badge&logo=nginx&logoColor=white" alt="Nginx">
  <img src="https://img.shields.io/badge/ModSecurity-E34F26?style=for-the-badge&logo=hackthebox&logoColor=white" alt="ModSecurity">
  <img src="https://img.shields.io/badge/OWASP-CRS-000000?style=for-the-badge&logo=owasp&logoColor=white" alt="OWASP CRS">
  <img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/Tests-automated-34D399?style=for-the-badge&logo=gnubash&logoColor=white" alt="Automated tests">
  <img src="https://img.shields.io/badge/Lab-use_only-F43F5E?style=for-the-badge" alt="Lab use only">
</p>

> **Reverse proxy edge defense using Nginx + ModSecurity (OWASP CRS) with custom SQLi/XSS tuning rules, false-positive notes, and automated verification tests.**

---

## 🧭 Overview

A web application should never be the first thing an attacker talks to. This lab puts a hardened **reverse proxy** in front of a deliberately vulnerable backend, so every HTTP request is inspected at the edge *before* it can reach the application.

The inspection is done by **ModSecurity** running inside **Nginx**, driven by the **OWASP Core Rule Set (CRS)**. On top of the stock rules, the lab adds custom tuning for the two most common injection classes (**SQL injection** and **cross-site scripting**), documents the false positives found along the way, and ships a test suite that proves the protection actually works.

The goal is not only to block attacks, but to understand *why* a request is blocked, and how to tune a WAF without breaking legitimate traffic.

## 🏗️ Architecture

```mermaid
flowchart LR
    C(["🌐 Client"]) --> N{{"🛡️ Nginx + ModSecurity<br/>OWASP CRS + custom rules"}}
    N -->|"score below threshold"| B[("✅ Backend app")]
    N -->|"score reaches threshold"| X["⛔ 403 Forbidden"]

    style C fill:#8b5cf6,stroke:#6d28d9,color:#ffffff
    style N fill:#0ea5e9,stroke:#0369a1,color:#ffffff
    style B fill:#10b981,stroke:#047857,color:#ffffff
    style X fill:#ef4444,stroke:#b91c1c,color:#ffffff
```

Every request is scored by the CRS. If the total anomaly score reaches the blocking threshold, Nginx answers `403 Forbidden` and the backend never sees the request.

## 📁 Repository layout

```
waf-edge-defense-lab/
├── 🐳 docker-compose.yml        # Starts the proxy and the backend
├── 🌐 nginx/                    # Nginx configuration (reverse proxy)
├── 🛡️ modsecurity/
│   ├── modsecurity-override.conf
│   └── rules/                   # Custom SQLi / XSS tuning rules and exclusions
├── 🎯 app/                      # Deliberately vulnerable backend used for testing
├── 🧪 tests/                    # Automated verification tests
├── 📝 docs/
│   └── false-positives.md       # Notes on false positives and how they were fixed
├── 🎨 assets/
│   └── banner.svg               # Animated banner shown above
└── README.md
```

## 🚀 Quick start

**Prerequisites:** Docker and Docker Compose.

```bash
git clone https://github.com/Anis2tak/waf-edge-defense-lab.git
cd waf-edge-defense-lab

docker compose up -d --build
```

The proxy then listens on `http://localhost:8080` and forwards clean requests to the backend. Check that it is alive:

```bash
curl -i http://localhost:8080/
```

## 🔍 How the protection works

The OWASP CRS does not block on a single suspicious signal. Each rule that matches adds points to an **anomaly score**, and the request is blocked only when the total passes a threshold. This makes the WAF far more tolerant of odd-looking but legitimate requests than a simple "match and block" approach.

Three dials control how strict the WAF is:

| 🎛️ Dial | What it does | Trade-off |
|---|---|---|
| **Paranoia level** | Decides how many rules are active | Higher catches more attacks, but produces more false positives |
| **Anomaly threshold** | Score at which a request is blocked | Lower is stricter, higher is more forgiving |
| **Rule engine mode** | `DetectionOnly` logs, `On` blocks | Detection-only is the safe way to observe before enforcing |

> [!TIP]
> Start in **detection-only** mode. ModSecurity logs what it *would* have blocked without interfering, which lets you prepare your tuning on real traffic before turning enforcement on.

## 💉 Custom SQLi / XSS tuning rules

The stock CRS is a very good starting point, but each application has its own traffic. The custom rules in `modsecurity/rules/` do two things:

1. **Tighten detection** where the lab's backend is exposed, for example on search and login parameters, which are typical targets for SQL injection and reflected XSS.
2. **Relax detection precisely** where it causes false positives, by excluding one specific rule from one specific parameter rather than disabling the rule globally.

The principle is always the same: keep the rule active everywhere, and carve out the smallest possible exception.

## 🩹 False positives

A WAF that blocks real users is a broken WAF. Every time a legitimate request was blocked during the lab, it is recorded in [`docs/false-positives.md`](docs/false-positives.md).

<details>
<summary><b>📋 What each false-positive note contains</b></summary>

<br>

- the request that was wrongly blocked,
- the rule ID that triggered,
- the reasoning behind the fix,
- the exclusion that was added.

To find the rule responsible for a block, read the ModSecurity audit log and look at the rule IDs and the final anomaly score.

</details>

## 🧪 Automated verification tests

The `tests/` folder contains a script that sends two families of requests to the proxy:

| Family | Examples | Expected |
|---|---|---|
| 🔴 **Malicious** | Standard SQLi and XSS test strings | `403 Forbidden` |
| 🟢 **Legitimate** | Normal searches, forms, harmless text with quotes or angle brackets | `200 OK` |

```bash
./tests/run_tests.sh
```

The output should look like this, with green lines for passed checks and red lines for failures:

```diff
+ PASS  SQLi   classic tautology in a search parameter   -> 403
+ PASS  XSS    script tag in a comment field             -> 403
+ PASS  Legit  search for a name containing an apostrophe -> 200
- FAIL  Legit  harmless text blocked by mistake           -> 403
```

The script exits with a non-zero status if any expectation is not met, so it can be plugged into a CI pipeline. Checking both sides matters: a WAF that blocks everything would pass the attack tests, and only the legitimate-traffic tests reveal that it is unusable.

## ⚠️ Responsible use

> [!WARNING]
> This lab is meant for learning and defensive testing, **on your own machines only**. The backend is intentionally vulnerable and must never be exposed to the internet. Do not run the test payloads against systems you do not own or have explicit permission to test.

## 📜 License

To be defined.

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=110&section=footer" width="100%" alt="">
