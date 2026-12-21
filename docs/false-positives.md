# False positives

A WAF that blocks real users is a broken WAF. This page is the lab's logbook: every time a legitimate request is blocked, it gets written down here with the cause and the fix, so the tuning is never done "by feeling".

## How to investigate a block

When a request comes back as `403 Forbidden`, the answer to "which rule did that?" is in the WAF logs. Each match is logged with the rule number (`id`), a message (`msg`) and the data that matched (`data`). The very last line of a blocked request is rule **949110**, which only says the total score was too high. The useful lines are the ones just before it.

On Windows PowerShell:

```powershell
docker compose logs waf | Select-String "ModSecurity"
```

On Linux, macOS or Git Bash:

```bash
docker compose logs waf | grep "ModSecurity"
```

Rules numbered **10001 to 10012** come from this lab (`modsecurity/rules/REQUEST-948-CUSTOM-SQLI-XSS.conf`, described in [rules-reference.md](rules-reference.md)). Everything else comes from the OWASP Core Rule Set.

## The fixing method

Always go from the smallest to the largest change, and stop as soon as the false positive disappears:

1. **Fix the rule itself** if it is one of ours and simply too broad.
2. **Exclude one rule from one parameter, on one URL**, with `ctl:ruleRemoveTargetById` (template in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`).
3. **Remove one rule for one URL**, only if the rule makes no sense there.
4. Never switch a rule off globally, and never lower the paranoia level just to silence one request.

After every fix, reload the rules with `docker compose restart waf` and run the test suite again. The attack tests prove you did not open a hole, and the legitimate tests prove the false positive is really gone.

## Where false positives hide: the probes

The last group of the test suite, the **probes**, sends borderline input and only reports what happened. It never fails the run. Read it like a thermometer: every line that prints `blocked` is a candidate false positive worth a look in the logs.

| Probe | Why it is interesting |
|---|---|
| Apostrophe in a name (`O'Brien`) | A single quote is the classic SQL injection character, but it is also part of many real names |
| Apostrophe in a question (`what's...`) | The same character in everyday prose |
| English text that looks like SQL (`credit union select...`) | The words `union` and `select` appear in ordinary sentences |
| English text that looks like SQL (`select all rows from a table`) | A sentence that contains `select` and `from` |
| Book title with a javascript: look | `JavaScript: The Good Parts` has the shape of a `javascript:` URI |
| Word that looks like an event handler (`online=yes`) | Starts with `on` and contains `=` |
| Symbols in a friendly comment | `<`, `&` and `:)` in normal text |

## Entry template

```
### FP-00X: short title
- Request: method, URL, parameter, value that was wrongly blocked
- Rule: id and message from the logs
- Cause: why the rule matched a harmless input
- Fix: what was changed, and in which file
- Verified: which test now passes
```

## FP-001: "credit union select" blocked by our own rule (fixed)

- **Request:** `GET /search?q=credit union select savings accounts`
- **Rule:** `10001` (lab rule: SQL injection, UNION SELECT). In its first version the rule matched the word `union` followed, within 40 characters, by the word `select`.
- **Cause:** that is exactly what a `UNION SELECT` injection looks like, but it is also a perfectly normal English sentence. The rule had no way to tell the two apart. The problem was found by reviewing the rule's design, before it ever blocked a real user.
- **Fix:** rule 10001 now demands what a real injection needs. After `UNION SELECT` there must be a column list: a name followed by a comma or by `FROM`, a number, `NULL`, `*`, `@@` or an opening parenthesis. The sentence above has none of these, while `UNION SELECT username,password FROM users` and `UNION ALL SELECT NULL,NULL` still match.
- **Trade-off accepted:** the narrower rule is a little less eager. An attack that does not look like a column list is left to the stock CRS rules (942xxx), which are built to catch those.
- **Verified:** the probe "English text that looks like SQL (union)" is expected to print `allowed`, and the tests "SQLi UNION SELECT" and "SQLi UNION hidden by comments" must still return `403`. If the probe still prints `blocked` on your machine, the match comes from a stock CRS rule: look at the rule ID in the logs and handle it as a new entry below.

## Your entries

Add the false positives you find here, starting with FP-002.
