#!/usr/bin/env bash
# Verification tests for waf-edge-defense-lab.
#
#   ./tests/run_tests.sh                           WAF expected on http://localhost:8081
#   WAF_PORT=9080 ./tests/run_tests.sh             WAF published on another port
#   BASE_URL=http://host:port ./tests/run_tests.sh full address (takes priority)
#
# Three kinds of checks:
#   check  -> must return the expected status code (a mismatch fails the run)
#   probe  -> borderline input, only reports what happened (never fails the run)
#
# Extra request parts are given after the path:
#   "name=value"        a parameter (query string for GET, form body for POST),
#                       URL-encoded by curl
#   "header:Name: val"  an HTTP header (cookie, user agent...)

BASE="${BASE_URL:-http://localhost:${WAF_PORT:-8081}}"
pass=0
fail=0

if [ -t 1 ]; then
  GREEN=$'\033[32m'; RED=$'\033[31m'; YELLOW=$'\033[33m'; BOLD=$'\033[1m'; RESET=$'\033[0m'
else
  GREEN=""; RED=""; YELLOW=""; BOLD=""; RESET=""
fi

# request METHOD PATH [part ...]   -> prints the HTTP status code
request() {
  local method="$1" path="$2"
  shift 2
  local args=()
  local part
  for part in "$@"; do
    case "$part" in
      header:*) args+=(-H "${part#header:}") ;;
      *)        args+=(--data-urlencode "$part") ;;
    esac
  done
  if [ "$method" = "GET" ]; then
    curl -s -o /dev/null -w '%{http_code}' --max-time 10 -G "${BASE}${path}" "${args[@]}"
  else
    curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST "${BASE}${path}" "${args[@]}"
  fi
}

# check LABEL EXPECTED_CODE METHOD PATH [part ...]
check() {
  local label="$1" expected="$2"
  shift 2
  local code
  code=$(request "$@")
  if [ "$code" = "$expected" ]; then
    printf '%s+ PASS%s  %-46s -> %s\n' "$GREEN" "$RESET" "$label" "$code"
    pass=$((pass + 1))
  else
    printf '%s- FAIL%s  %-46s -> %s (expected %s)\n' "$RED" "$RESET" "$label" "$code" "$expected"
    fail=$((fail + 1))
  fi
}

# probe LABEL METHOD PATH [part ...]
probe() {
  local label="$1"
  shift
  local code verdict
  code=$(request "$@")
  if [ "$code" = "403" ]; then verdict="blocked"; else verdict="allowed"; fi
  printf '%s? INFO%s  %-46s -> %s (%s)\n' "$YELLOW" "$RESET" "$label" "$code" "$verdict"
}

if [ "$(request GET /)" = "000" ]; then
  echo "Cannot reach ${BASE}. Is the lab running? Try: docker compose up -d --build"
  echo "Another port? Set WAF_PORT (or BASE_URL) before running this script."
  exit 2
fi

printf '\n%sSQL injection: must be blocked (403)%s\n' "$BOLD" "$RESET"
check "SQLi tautology with quotes (q)"          403 GET  /search  "q=' OR '1'='1"
check "SQLi numeric tautology (q)"              403 GET  /search  "q=1 OR 1=1"
check "SQLi UNION SELECT (q)"                   403 GET  /search  "q=1 UNION SELECT username,password FROM users--"
check "SQLi UNION hidden by comments (q)"       403 GET  /search  "q=1 UNION/**/SELECT/**/username,password/**/FROM/**/users--"
check "SQLi schema discovery (q)"               403 GET  /search  "q=1 AND (SELECT COUNT(*) FROM information_schema.tables)>0"
check "SQLi time-based sleep() (q)"             403 GET  /search  "q=1; SELECT SLEEP(5)--"
check "SQLi stacked query DROP TABLE (q)"       403 GET  /search  "q=1; DROP TABLE users--"
check "SQLi login bypass (username)"            403 POST /login   "username=admin' OR '1'='1' --" "password=x"
check "SQLi in the password field (CRS only)"   403 POST /login   "username=alice" "password=' OR 1=1 --"
check "SQLi hidden in a cookie"                 403 GET  /search  "q=hello" "header:Cookie: session=' OR '1'='1"

printf '\n%sCross-site scripting: must be blocked (403)%s\n' "$BOLD" "$RESET"
check "XSS script tag (q)"                      403 GET  /search  "q=<script>alert(1)</script>"
check "XSS script tag in mixed case (q)"        403 GET  /search  "q=<ScRiPt>alert(1)</sCrIpT>"
check "XSS img onerror (q)"                     403 GET  /search  "q=<img src=x onerror=alert(1)>"
check "XSS svg onload (POST comment)"           403 POST /comment "comment=<svg onload=alert(1)>"
check "XSS attribute injection onmouseover"     403 POST /comment "comment=' onmouseover='alert(1)"
check "XSS javascript: URI (q)"                 403 GET  /search  "q=javascript:alert(document.cookie)"
check "XSS iframe with javascript: source (q)"  403 GET  /search  "q=<iframe src=javascript:alert(1)>"
check "XSS double URL-encoded script tag (q)"   403 GET  /search  "q=%3Cscript%3Ealert(1)%3C/script%3E"

printf '\n%sOther attack classes (stock CRS rules only): must be blocked (403)%s\n' "$BOLD" "$RESET"
check "Path traversal to /etc/passwd (q)"       403 GET  /search  "q=../../../../etc/passwd"
check "Shell command substitution (q)"          403 GET  /search  'q=$(whoami)'
check "Scanner user agent (sqlmap)"             403 GET  /        "header:User-Agent: sqlmap/1.7.2#stable (https://sqlmap.org)"

printf '\n%sLegitimate traffic: must pass (200)%s\n' "$BOLD" "$RESET"
check "Home page"                               200 GET  /
check "Normal search: running shoes"            200 GET  /search  "q=running shoes"
check "Normal search: laptop 15-inch 2026"      200 GET  /search  "q=laptop 15-inch 2026"
check "Search with an ampersand: coffee & tea"  200 GET  /search  "q=coffee & tea"
check "Search with a percent sign: 100% cotton" 200 GET  /search  "q=100% cotton shirt"
check "Search with an email address"            200 GET  /search  "q=contact me at user@example.com"
check "Normal login (alice)"                    200 POST /login   "username=alice" "password=wonderland"
check "Login with a symbol in the password"     200 POST /login   "username=admin" "password=S3cret!"
check "Normal comment"                          200 POST /comment "comment=Great product, fast delivery. Would buy again!"
check "Real browser user agent"                 200 GET  /        "header:User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
check "Normal cookies"                          200 GET  /search  "q=hello" "header:Cookie: session=abc123; theme=dark"

printf '\n%sProbes: borderline input, informational only%s\n' "$BOLD" "$RESET"
probe "Apostrophe in a name (O'Brien)"                 GET  /search  "q=O'Brien"
probe "Apostrophe in a question (what's...)"           GET  /search  "q=what's the best laptop?"
probe "English text that looks like SQL (union)"       GET  /search  "q=credit union select savings accounts"
probe "English text that looks like SQL (select)"      GET  /search  "q=how to select all rows from a table"
probe "Book title with a javascript: look"             GET  /search  "q=JavaScript: The Good Parts"
probe "Word that looks like an event handler"          GET  /search  "q=online=yes"
probe "Symbols in a friendly comment"                  POST /comment "comment=I paid 5 < 10 dollars & loved it :)"

printf '\n%s%d passed, %d failed%s\n' "$BOLD" "$pass" "$fail" "$RESET"
if [ "$fail" -gt 0 ]; then
  exit 1
fi
