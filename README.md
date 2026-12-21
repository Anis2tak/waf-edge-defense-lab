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

The inspection is done by **ModSecurity** running inside **Nginx**, driven by the **OWASP Core Rule Set (CRS)**. On top of the stock rules, the lab adds eight custom rules tuned for the two most common injection classes (**SQL injection** and **cross-site scripting**), documents the false positives found along the way, and ships a test suite that proves the protection works.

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

Every request is scored by the CRS. If the total anomaly score reaches the blocking threshold, Nginx answers `403 Forbidden` and the backend never sees the request. The backend publishes no port at all, so it can only be reached through the WAF.

## 📁 Repository layout

```
waf-edge-defense-lab/
├── 🐳 docker-compose.yml        # Starts the WAF proxy and the backend
├── ⚙️ .env.example              # Port and WAF settings (copy to .env to change them)
├── 🌐 nginx/                    # Reserved for extra Nginx tweaks (the image builds its own config)
├── 🛡️ modsecurity/
│   └── rules/
│       ├── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf   # False-positive exclusions
│       └── REQUEST-948-CUSTOM-SQLI-XSS.conf              # The 8 custom rules
├── 🎯 app/                      # Deliberately vulnerable Flask backend used for testing
├── 🧪 tests/                    # run_tests.sh (Bash) and run_tests.ps1 (PowerShell)
├── 📝 docs/
│   ├── rules-reference.md       # What each custom rule catches, and its risks
│   └── false-positives.md       # Logbook of false positives and how they were fixed
├── 🎨 assets/
│   └── banner.svg               # Animated banner shown above
├── .gitattributes               # Keeps scripts and rules in LF line endings
├── .gitignore
└── README.md
```

## 🚀 Quick start

**Prerequisites:** Docker Desktop (or Docker Engine + Compose), **running**, and Git.

```bash
git clone https://github.com/Anis2tak/waf-edge-defense-lab.git
cd waf-edge-defense-lab

docker compose up -d --build
```

The WAF listens on **`http://localhost:8081`** and forwards clean requests to the backend. Check that it is alive:

```bash
curl -i http://localhost:8081/
```

> [!NOTE]
> In Windows PowerShell, `curl` is an alias for a different command. Type `curl.exe -i http://localhost:8081/` instead.

Stop the lab with `docker compose down`.

### ⚙️ Settings

The defaults work out of the box. To change one, copy `.env.example` to `.env`, edit it, and apply it with `docker compose up -d`.

| Setting | Default | What it does |
|---|---|---|
| `WAF_PORT` | `8081` | Port on **your machine** where the WAF listens. Port 8080 is often taken by other software (Oracle, Tomcat, Jenkins...), which is why it is not the default |
| `WAF_PARANOIA` | `1` | Paranoia level, 1 to 4 |
| `WAF_ANOMALY_INBOUND` | `5` | Score at which a request is blocked |
| `WAF_ANOMALY_OUTBOUND` | `4` | Score at which a response is blocked |
| `WAF_RULE_ENGINE` | `On` | `On` blocks attacks, `DetectionOnly` only logs them |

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

### 🎬 See the difference yourself

1. Set `WAF_RULE_ENGINE=DetectionOnly` in your `.env` and run `docker compose up -d`.
2. Open `http://localhost:8081/search?q=<script>alert(1)</script>` in a browser. The WAF only logs the attack, so the backend reflects the script and an alert box appears.
3. Set `WAF_RULE_ENGINE=On` again and run `docker compose up -d`. The same URL now returns `403 Forbidden`.

## 💉 Custom SQLi / XSS rules

The stock CRS is a very good starting point, but each application has its own traffic. The rules in `modsecurity/rules/REQUEST-948-CUSTOM-SQLI-XSS.conf` add one layer on top of it. They inspect every parameter and cookie (except the `password` field, which legitimately contains symbols) and add to the same anomaly score as the CRS rules.

| ID | Class | Catches |
|---|---|---|
| `10001` | SQLi | `UNION SELECT` followed by a column list, even hidden by `/**/` comments |
| `10002` | SQLi | Schema discovery (`information_schema`, `sqlite_master`, `pg_catalog`...) |
| `10003` | SQLi | Time-based blind injection (`sleep(5)`, `benchmark(...)`, `WAITFOR DELAY`) |
| `10004` | SQLi | Always-true conditions (`' OR '1'='1`, `1 OR 1=1`) |
| `10005` | SQLi | Stacked queries (`; DROP TABLE users`) |
| `10010` | XSS | Tags that can run code (`<script>`, `<svg`, `<iframe`...) |
| `10011` | XSS | Inline event handlers (`onerror=`, `onload=`, `onmouseover=`...) |
| `10012` | XSS | Dangerous URI schemes (`javascript:alert(1)`, `data:text/html`) |

Every rule is explained in [`docs/rules-reference.md`](docs/rules-reference.md), with the false-positive risk it carries and the tests that cover it. The principle is always the same: keep a rule active everywhere, and carve out the smallest possible exception when it goes wrong.

## 🩹 False positives

A WAF that blocks real users is a broken WAF. Every legitimate request that was wrongly blocked is recorded in [`docs/false-positives.md`](docs/false-positives.md).

<details>
<summary><b>📋 What each false-positive note contains</b></summary>

<br>

- the request that was wrongly blocked,
- the rule ID that triggered,
- the reasoning behind the fix,
- the exclusion or the rule change that was made.

To find the rule responsible for a block, read the WAF logs and look at the rule IDs just before the final `949110` line:

```bash
docker compose logs waf | grep "ModSecurity"
```

On PowerShell: `docker compose logs waf | Select-String "ModSecurity"`.

</details>

## 🧪 Automated verification tests

The `tests/` folder contains a script that sends four families of requests to the WAF:

| Family | Count | Examples | Expected |
|---|---|---|---|
| 🔴 **SQL injection** | 10 | Tautologies, `UNION SELECT`, comment tricks, `sleep()`, stacked queries, injection through a cookie | `403 Forbidden` |
| 🔴 **Cross-site scripting** | 8 | Script tags, `onerror`, mixed case, double URL-encoding, `javascript:` URIs | `403 Forbidden` |
| 🔴 **Other classes** | 3 | Path traversal, shell substitution, a scanner user agent (stock CRS only) | `403 Forbidden` |
| 🟢 **Legitimate traffic** | 11 | Searches with `&`, `%` and `@`, logins, comments, a real browser user agent, normal cookies | `200 OK` |

It also runs **7 probes**: borderline inputs such as `O'Brien` or the sentence "credit union select savings accounts". Probes are informational only and never fail the run. They show where false positives may hide.

```bash
# Linux, macOS, or Git Bash on Windows
./tests/run_tests.sh
```

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

If you changed `WAF_PORT`, tell the script: `WAF_PORT=9080 ./tests/run_tests.sh` in Bash, or `$env:WAF_PORT = "9080"` first in PowerShell.

The output should look like this, with green lines for passed checks, red for failures and yellow for probes:

```diff
+ PASS  SQLi tautology with quotes (q)             -> 403
+ PASS  XSS script tag (q)                         -> 403
+ PASS  Normal search: running shoes               -> 200
- FAIL  Normal comment                             -> 403 (expected 200)
? INFO  English text that looks like SQL (union)   -> 200 (allowed)
```

The script exits with a non-zero status if any expectation is not met, so it can be plugged into a CI pipeline. Checking both sides matters: a WAF that blocks everything would pass the attack tests, and only the legitimate-traffic tests reveal that it is unusable.

After editing a rules file, reload it with `docker compose restart waf` and run the tests again.

## 🛠️ Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `error during connect ... dockerDesktopLinuxEngine` | Docker Desktop is not running | Start Docker Desktop and wait for "Engine running" |
| `Only one usage of each socket address ... is normally permitted` | The port is already used by another program | Set another `WAF_PORT` in `.env` (for example `9080`) and run `docker compose up -d` |
| `Cannot reach http://localhost:...` from the tests | The WAF is down, or the script looks at the wrong port | Check `docker compose ps`, and remove a leftover `BASE_URL` with `Remove-Item Env:BASE_URL` |
| `docker compose ps` shows only `lab-backend` | The WAF container stopped | Read `docker compose logs waf` |
| PowerShell says running scripts is disabled | Default execution policy | Use `powershell -ExecutionPolicy Bypass -File ...` as shown above |
| `curl -i` prints strange output in PowerShell | `curl` is an alias there | Type `curl.exe` instead |

## ⚠️ Responsible use

> [!WARNING]
> This lab is meant for learning and defensive testing, **on your own machines only**. The backend is intentionally vulnerable and must never be exposed to the internet. Do not run the test payloads against systems you do not own or have explicit permission to test.

## 👤 Author

**Mohamed Anis Taktak**  
Master Cybersecurity · Kubernetes Security · DevSecOps  
GitHub: [Anis2tak](https://github.com/Anis2tak)




<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=110&section=footer" width="100%" alt="">
