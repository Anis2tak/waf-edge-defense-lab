# Verification tests for waf-edge-defense-lab (Windows PowerShell or PowerShell 7).
#
#   powershell -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
#
# The WAF is expected on http://localhost:8081. If you published it on another port:
#   $env:WAF_PORT = "9080"                       (port only)
#   $env:BASE_URL = "http://localhost:9080"      (full address, takes priority)
# Remove a leftover setting with:  Remove-Item Env:BASE_URL
#
# Needs curl.exe, which ships with Windows 10 and 11.
#
# Three kinds of checks:
#   Test-Check -> must return the expected status code (a mismatch fails the run)
#   Test-Probe -> borderline input, only reports what happened (never fails the run)
#
# Extra request parts are given after the path:
#   "name=value"        a parameter (query string for GET, form body for POST),
#                       URL-encoded by curl
#   "header:Name: val"  an HTTP header (cookie, user agent...)
#
# Payloads that contain a dollar sign are written between single quotes so that
# PowerShell does not try to run them.

$Port = if ($env:WAF_PORT) { $env:WAF_PORT } else { "8081" }
$Base = if ($env:BASE_URL) { $env:BASE_URL } else { "http://localhost:$Port" }
$script:Pass = 0
$script:Fail = 0

function Invoke-Request {
    param([string]$Method, [string]$Path, [string[]]$Parts = @())
    $curlArgs = @("-s", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10")
    if ($Method -eq "GET") { $curlArgs += "-G" } else { $curlArgs += @("-X", "POST") }
    $curlArgs += "$Base$Path"
    foreach ($p in $Parts) {
        if ($p.StartsWith("header:")) { $curlArgs += @("-H", $p.Substring(7)) }
        else { $curlArgs += @("--data-urlencode", $p) }
    }
    return (& curl.exe @curlArgs)
}

function Test-Check {
    param([string]$Label, [string]$Expected, [string]$Method, [string]$Path, [string[]]$Parts = @())
    $code = Invoke-Request $Method $Path $Parts
    if ($code -eq $Expected) {
        Write-Host ("+ PASS  {0,-46} -> {1}" -f $Label, $code) -ForegroundColor Green
        $script:Pass++
    } else {
        Write-Host ("- FAIL  {0,-46} -> {1} (expected {2})" -f $Label, $code, $Expected) -ForegroundColor Red
        $script:Fail++
    }
}

function Test-Probe {
    param([string]$Label, [string]$Method, [string]$Path, [string[]]$Parts = @())
    $code = Invoke-Request $Method $Path $Parts
    $verdict = if ($code -eq "403") { "blocked" } else { "allowed" }
    Write-Host ("? INFO  {0,-46} -> {1} ({2})" -f $Label, $code, $verdict) -ForegroundColor Yellow
}

if ((Invoke-Request "GET" "/") -eq "000") {
    Write-Host "Cannot reach $Base. Is the lab running? Try: docker compose up -d --build"
    Write-Host "Another port? Set `$env:WAF_PORT (or `$env:BASE_URL) before running this script."
    exit 2
}

Write-Host ""
Write-Host "SQL injection: must be blocked (403)" -ForegroundColor Cyan
Test-Check "SQLi tautology with quotes (q)"          "403" "GET"  "/search"  @("q=' OR '1'='1")
Test-Check "SQLi numeric tautology (q)"              "403" "GET"  "/search"  @("q=1 OR 1=1")
Test-Check "SQLi UNION SELECT (q)"                   "403" "GET"  "/search"  @("q=1 UNION SELECT username,password FROM users--")
Test-Check "SQLi UNION hidden by comments (q)"       "403" "GET"  "/search"  @("q=1 UNION/**/SELECT/**/username,password/**/FROM/**/users--")
Test-Check "SQLi schema discovery (q)"               "403" "GET"  "/search"  @("q=1 AND (SELECT COUNT(*) FROM information_schema.tables)>0")
Test-Check "SQLi time-based sleep() (q)"             "403" "GET"  "/search"  @("q=1; SELECT SLEEP(5)--")
Test-Check "SQLi stacked query DROP TABLE (q)"       "403" "GET"  "/search"  @("q=1; DROP TABLE users--")
Test-Check "SQLi login bypass (username)"            "403" "POST" "/login"   @("username=admin' OR '1'='1' --", "password=x")
Test-Check "SQLi in the password field (CRS only)"   "403" "POST" "/login"   @("username=alice", "password=' OR 1=1 --")
Test-Check "SQLi hidden in a cookie"                 "403" "GET"  "/search"  @("q=hello", "header:Cookie: session=' OR '1'='1")

Write-Host ""
Write-Host "Cross-site scripting: must be blocked (403)" -ForegroundColor Cyan
Test-Check "XSS script tag (q)"                      "403" "GET"  "/search"  @("q=<script>alert(1)</script>")
Test-Check "XSS script tag in mixed case (q)"        "403" "GET"  "/search"  @("q=<ScRiPt>alert(1)</sCrIpT>")
Test-Check "XSS img onerror (q)"                     "403" "GET"  "/search"  @("q=<img src=x onerror=alert(1)>")
Test-Check "XSS svg onload (POST comment)"           "403" "POST" "/comment" @("comment=<svg onload=alert(1)>")
Test-Check "XSS attribute injection onmouseover"     "403" "POST" "/comment" @("comment=' onmouseover='alert(1)")
Test-Check "XSS javascript: URI (q)"                 "403" "GET"  "/search"  @("q=javascript:alert(document.cookie)")
Test-Check "XSS iframe with javascript: source (q)"  "403" "GET"  "/search"  @("q=<iframe src=javascript:alert(1)>")
Test-Check "XSS double URL-encoded script tag (q)"   "403" "GET"  "/search"  @("q=%3Cscript%3Ealert(1)%3C/script%3E")

Write-Host ""
Write-Host "Other attack classes (stock CRS rules only): must be blocked (403)" -ForegroundColor Cyan
Test-Check "Path traversal to /etc/passwd (q)"       "403" "GET"  "/search"  @("q=../../../../etc/passwd")
Test-Check "Shell command substitution (q)"          "403" "GET"  "/search"  @('q=$(whoami)')
Test-Check "Scanner user agent (sqlmap)"             "403" "GET"  "/"        @("header:User-Agent: sqlmap/1.7.2#stable (https://sqlmap.org)")

Write-Host ""
Write-Host "Legitimate traffic: must pass (200)" -ForegroundColor Cyan
Test-Check "Home page"                               "200" "GET"  "/"
Test-Check "Normal search: running shoes"            "200" "GET"  "/search"  @("q=running shoes")
Test-Check "Normal search: laptop 15-inch 2026"      "200" "GET"  "/search"  @("q=laptop 15-inch 2026")
Test-Check "Search with an ampersand: coffee & tea"  "200" "GET"  "/search"  @("q=coffee & tea")
Test-Check "Search with a percent sign: 100% cotton" "200" "GET"  "/search"  @("q=100% cotton shirt")
Test-Check "Search with an email address"            "200" "GET"  "/search"  @("q=contact me at user@example.com")
Test-Check "Normal login (alice)"                    "200" "POST" "/login"   @("username=alice", "password=wonderland")
Test-Check "Login with a symbol in the password"     "200" "POST" "/login"   @("username=admin", "password=S3cret!")
Test-Check "Normal comment"                          "200" "POST" "/comment" @("comment=Great product, fast delivery. Would buy again!")
Test-Check "Real browser user agent"                 "200" "GET"  "/"        @("header:User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
Test-Check "Normal cookies"                          "200" "GET"  "/search"  @("q=hello", "header:Cookie: session=abc123; theme=dark")

Write-Host ""
Write-Host "Probes: borderline input, informational only" -ForegroundColor Cyan
Test-Probe "Apostrophe in a name (O'Brien)"              "GET"  "/search"  @("q=O'Brien")
Test-Probe "Apostrophe in a question (what's...)"        "GET"  "/search"  @("q=what's the best laptop?")
Test-Probe "English text that looks like SQL (union)"    "GET"  "/search"  @("q=credit union select savings accounts")
Test-Probe "English text that looks like SQL (select)"   "GET"  "/search"  @("q=how to select all rows from a table")
Test-Probe "Book title with a javascript: look"          "GET"  "/search"  @("q=JavaScript: The Good Parts")
Test-Probe "Word that looks like an event handler"       "GET"  "/search"  @("q=online=yes")
Test-Probe "Symbols in a friendly comment"               "POST" "/comment" @("comment=I paid 5 < 10 dollars & loved it :)")

Write-Host ""
Write-Host ("{0} passed, {1} failed" -f $script:Pass, $script:Fail) -ForegroundColor Cyan
if ($script:Fail -gt 0) { exit 1 }
