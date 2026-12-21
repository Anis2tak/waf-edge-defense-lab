# Custom rules reference

This page explains every rule written for this lab, which lives in `modsecurity/rules/REQUEST-948-CUSTOM-SQLI-XSS.conf`. For each one you will find what it catches, where it can go wrong, and which tests exercise it.

## How the rules fit into the CRS

The OWASP Core Rule Set does not block on a single signal. Each rule that matches adds points to an **anomaly score**, and rule `949110` blocks the request once the total reaches the threshold (5 by default). Our rules follow the same logic. Each one adds the "critical" score (5 points) when it matches, so a single hit is enough to block.

They are loaded **after** the stock SQLi and XSS rules (files 941 and 942) and **before** the blocking decision (file 949), which is why the file is called `REQUEST-948-...`.

Two choices apply to all of them:

- **What is inspected:** every request parameter and every cookie, except the `password` parameter. Passwords legitimately contain quotes, semicolons and symbols. The stock CRS still inspects that field, and the test "SQLi in the password field (CRS only)" proves it.
- **Transformations:** before matching, the value is URL-decoded, SQL comments are replaced by a space (SQL rules), or HTML entities are decoded (XSS rules). This defeats the common tricks of encoding an attack or hiding it inside `/**/`.

## SQL injection rules

| ID | What it catches | Example | Main false-positive risk | Tests |
|---|---|---|---|---|
| **10001** | `UNION SELECT` followed by a column list (`name,name`, `NULL`, a number, `*`, `(` or a `FROM`) | `1 UNION SELECT username,password FROM users--` | Needs a column-list shape after `SELECT`, so ordinary English is left alone | "SQLi UNION SELECT", "SQLi UNION hidden by comments", probe "English text that looks like SQL (union)" |
| **10002** | Names of system tables used to map a database | `information_schema`, `sqlite_master`, `pg_catalog`, `mysql.user` | Someone who really searches for one of these names | "SQLi schema discovery" |
| **10003** | Time-based blind injection | `sleep(5)`, `pg_sleep(5)`, `benchmark(1000000,...)`, `WAITFOR DELAY '0:0:5'` | A number must follow the parenthesis, so "sleep (in hours)" passes | "SQLi time-based sleep()" |
| **10004** | Conditions that are always true | `' OR '1'='1`, `1 OR 1=1` | Text such as `x or 2=2` in a maths discussion | "SQLi tautology with quotes", "SQLi numeric tautology", "SQLi login bypass" |
| **10005** | A second statement stacked after a semicolon | `; DROP TABLE users`, `; DELETE FROM x`, `; EXEC xp_cmdshell` | Only recognisable statements are matched, so `; select your favourite` passes | "SQLi stacked query DROP TABLE" |

## Cross-site scripting rules

| ID | What it catches | Example | Main false-positive risk | Tests |
|---|---|---|---|---|
| **10010** | Tags that can run or load code, opening or closing, in any letter case | `<script>`, `<svg`, `<iframe`, `<object`, `<embed`, `<math` | A user who legitimately writes HTML tags in a comment | "XSS script tag", "XSS script tag in mixed case", "XSS svg onload", "XSS double URL-encoded script tag" |
| **10011** | Inline event handlers, from a fixed list of real handler names | `onerror=`, `onload=`, `onclick=`, `onmouseover=` | A generic "on + letters" pattern would block `online=yes`, which is why a list is used | "XSS img onerror", "XSS attribute injection onmouseover", probe "Word that looks like an event handler" |
| **10012** | Dangerous URI schemes | `javascript:alert(1)`, `vbscript:...`, `data:text/html,...` | A function call must follow the colon, so the book title "JavaScript: The Good Parts" passes | "XSS javascript: URI", "XSS iframe with javascript: source", probe "Book title with a javascript: look" |

## What the stock CRS covers on its own

Some tests do not depend on our rules at all. They check that the stock rule set is doing its job:

- "SQLi in the password field (CRS only)": our rules skip that field on purpose.
- "Path traversal to /etc/passwd", "Shell command substitution" and "Scanner user agent (sqlmap)": other attack classes handled by the CRS files for local file inclusion, remote command execution and scanner detection.

If one of these fails, it is not a bug in our rules. It tells you something about the CRS version or the paranoia level in use, which is useful information in its own right.

## Rule IDs

| Range | Use |
|---|---|
| 10001-10005 | Custom SQL injection rules |
| 10010-10012 | Custom XSS rules |
| 10100-10199 | Exclusions (false-positive fixes) in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` |
| 900000-999999 | Owned by the OWASP CRS, never reuse |

## Adding a rule

1. Write the rule in `REQUEST-948-CUSTOM-SQLI-XSS.conf` with the next free ID.
2. Add at least one test that must be blocked, and one legitimate request or probe that must not be.
3. Reload the rules with `docker compose restart waf` (the rules file is mounted, so no rebuild is needed) and run the tests.
4. Add a line to the tables above.
