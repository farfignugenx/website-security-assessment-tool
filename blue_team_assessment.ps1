<#
.SYNOPSIS
    Blue Team Assessment Tool v9.0
    Generates a self-contained HTML report.

.DESCRIPTION
    Required:  choco install nmap -y
    WebAppTest: Nikto can run via WSL (recommended) or Windows Perl (Strawberry Perl).

.EXAMPLE
    .\blue_team_assessment.ps1 -TargetUrl https://example.com
    .\blue_team_assessment.ps1 -TargetUrl https://example.com -WebAppTest
    .\blue_team_assessment.ps1 -TargetUrl https://example.com -SkipNmap
    .\blue_team_assessment.ps1 -TargetUrl https://example.com -PassiveMode
    .\blue_team_assessment.ps1 -TargetUrl https://example.com -CrossingLineMode
    .\blue_team_assessment.ps1 -TargetUrl https://example.com -CookieHeader "Cookie: session=...; csrftoken=..."
#>
param(
    [Parameter(Mandatory=$true)][string]$TargetUrl,
    [string]$ReportFile      = "Assessment_Report.html",
    [ValidateSet("Standard","Deep")][string]$Preset = "Standard",
    [ValidateSet("Passive","AuthorizedActive")][string]$AssessmentMode = "AuthorizedActive",
    # Convenience switches (map to -AssessmentMode); cannot be combined.
    [switch]$PassiveMode,
    [switch]$CrossingLineMode,
    [switch]$SkipNmap,
    # Optional: explicit nmap.exe path or command name. Example: "C:\\Program Files (x86)\\Nmap\\nmap.exe"
    [string]$NmapExe = "",
    [switch]$SkipFileProbe,
    [switch]$WebAppTest,
    [switch]$PreferWslNikto,
    [string]$WslDistro = "",
    # Optional: define the apex/registrable scope explicitly to avoid over-broad host sweeps on platform domains.
    # Example: target=https://app.example.co.uk -> -ApexDomain example.co.uk
    [string]$ApexDomain = "",
    [string]$CookieHeader,
    [string[]]$AuthCrawlSeeds = @(),
    [string]$ProxyUrl = "",
    [ValidateRange(0,5)][int]$HttpMaxRetries = 2,
    [ValidateRange(0,5000)][int]$MinRequestIntervalMs = 0,
    [switch]$SaveArtifacts,
    [string]$ArtifactsDir = "",
    [int]$AuthCrawlMaxPages  = 30,
    [int]$AuthCrawlMaxDepth  = 2,
    [switch]$DisableCrawlDerivedProbe,
    [ValidateSet("Anon","Auth","Both")][string]$CrawlDerivedProbeScope = "Anon",
    [ValidateRange(1,400)][int]$CrawlMaxPages = 60,
    [ValidateRange(0,10)][int]$CrawlMaxDepth = 2,
    [ValidateRange(10,5000)][int]$CrawlDerivedMaxProbes = 600,
    [ValidateSet("Basic","Standard","Deep")][string]$PathDiscoveryMode = "Standard",
    # Back-compat convenience switches (map to -PathDiscoveryMode). Example: -PathDiscoveryModeStandard
    [switch]$PathDiscoveryModeBasic,
    [switch]$PathDiscoveryModeStandard,
    [switch]$PathDiscoveryModeDeep,
    [ValidateRange(0,5000)][int]$MaxDerivedPaths = 600,
    [switch]$ScanDiscoveredHosts,
    [ValidateRange(1,200)][int]$MaxDiscoveredHosts = 10,
    [ValidateRange(1,50)][int]$HostSweepConcurrency = 6,
    [ValidateSet("Full","Top1000","Top100")][string]$NmapTcpProfile = "Full",
    [ValidateRange(0,5)][int]$NmapTimingTemplate = 4,
    [ValidateRange(0,9)][int]$NmapVersionIntensity = 7,
    [ValidateRange(0,10)][int]$NmapMaxRetries = 2,
    [ValidateRange(1,240)][int]$NmapHostTimeoutMin = 30,
    [ValidateRange(5,300)][int]$NmapProgressEverySec = 30,
    [ValidateRange(10,600)][int]$NmapScriptTimeoutSec = 90,
    # Optional: explicit resolvers for Nmap to mitigate corporate DNS/proxy variance. Example: "1.1.1.1,8.8.8.8"
    [string]$NmapDnsServers = "",
    [switch]$EnableUdpScan,
    [int]$UdpTopPorts        = 100,
    [switch]$EnableIPv6Scan,
    [int]$FileProbeThreads   = 20,
    [int]$TimeoutSec         = 10,
    # Optional: customer-specific terminology/branding overrides (JSON file).
    [string]$CustomerProfileFile = "",
    # Optional: policy exceptions/suppressions (JSON file).
    [string]$PolicyFile = "",
    # Optional: finding catalog overrides (JSON file, partial is allowed).
    [string]$FindingCatalogFile = "",
    # Runtime watchdogs (minutes) for long-running scanners.
    [ValidateRange(1,240)][int]$NmapDiscoveryMaxMinutes = 60,
    [ValidateRange(1,240)][int]$NmapDetailMaxMinutes = 90,
    [ValidateRange(1,240)][int]$NmapUdpMaxMinutes = 60,
    [ValidateRange(1,240)][int]$NmapIPv6MaxMinutes = 45,
    [ValidateRange(1,240)][int]$NiktoMaxMinutes = 90,
    # Outputs
    [bool]$GenerateExecutiveBrief = $true
)

Set-StrictMode -Off
$htmlSections = [System.Collections.Generic.List[PSCustomObject]]::new()
$findings     = [System.Collections.Generic.List[PSCustomObject]]::new()
$scanTime     = Get-Date
$script:RunId = ([Guid]::NewGuid().ToString("N"))
$nmapOutput   = ""
$udpNmapOutput = ""
$ipv6NmapOutput = ""
$scanIssueMap = @{}
$coverageMap = [ordered]@{}
$CurrentPhase = "Initialization"
$nmapRunLog = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:Artifacts = [ordered]@{}
$script:HttpProxyUrl = ""
$script:HttpUserAgent = "BlueTeamAssessment/9.0"
$script:HttpMaxRetries = 0
$script:MinRequestIntervalMs = 0
$script:LastHttpRequestAt = Get-Date "1970-01-01"
$script:SaveArtifactsEnabled = $false
$script:ArtifactsRoot = ""
$script:ScopeApexDomain = ""
$script:InputTargetUrl = ""
$script:CanonicalUrl = ""
$script:CanonicalOrigin = ""
$script:CanonicalHost = ""
$script:CanonicalScheme = ""
$script:RedirectChain = @()
$script:RobotsDisallowPaths = @()
$script:SitemapUrls = @()
$script:AnonCrawlUrls = @()
$script:AuthCrawlUrls = @()
$script:AuthOnlyUrls = @()
$script:DiscoveredApiEndpoints = @()
$script:WslPreflight = $null
$script:NmapDetailOk = $false
$script:NmapTargetingFailed = $false
$script:HostSweepResults = $null
$script:PathDiscoveryResults = $null
$script:NmapExe = ""
$reportFileExplicit = [bool]($PSBoundParameters.ContainsKey("ReportFile"))
$script:CustomerProfile = $null
$script:PolicyConfig = $null
$script:FindingCatalogOverride = $null
$script:FindingDiff = $null
$script:AssessmentMode = [string]$AssessmentMode
$script:IsPassiveMode = $false
$script:ActiveModeAdjustments = [System.Collections.Generic.List[string]]::new()
$script:RunMethodAndApiProbes = $true
$script:RunPathDiscoveryExpansion = $true

# Back-compat: accept mode-specific switches without requiring the user to pass a value.
if (-not $PSBoundParameters.ContainsKey("PathDiscoveryMode")) {
    if ($PathDiscoveryModeDeep) { $PathDiscoveryMode = "Deep" }
    elseif ($PathDiscoveryModeStandard) { $PathDiscoveryMode = "Standard" }
    elseif ($PathDiscoveryModeBasic) { $PathDiscoveryMode = "Basic" }
}

# Resolve assessment mode switches.
if ($PassiveMode -and $CrossingLineMode) {
    Write-Host "[FAIL] -PassiveMode and -CrossingLineMode cannot be used together." -ForegroundColor Red
    exit 1
}
if ($PassiveMode) { $script:AssessmentMode = "Passive" }
elseif ($CrossingLineMode) { $script:AssessmentMode = "AuthorizedActive" }
else { $script:AssessmentMode = [string]$AssessmentMode }
$script:IsPassiveMode = ($script:AssessmentMode -eq "Passive")

# Default output location (when -ReportFile is not provided): next to script.
# If -SaveArtifacts is enabled, we later move the default report into that run's artifacts folder.
try {
    if (-not $reportFileExplicit) {
        if (-not [System.IO.Path]::IsPathRooted($ReportFile)) {
            $ReportFile = Join-Path $PSScriptRoot $ReportFile
        }
    }
} catch { }

# Prefer modern TLS for outbound calls (crt.sh, etc.). Best-effort only.
try {
    if ([System.Net.ServicePointManager]::SecurityProtocol.ToString() -notmatch "Tls12") {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    }
} catch { }

# ── Logging ──────────────────────────────────────────────────
function Log-Info    { param([string]$m); Write-Host "[INFO] $m" -ForegroundColor Cyan }
function Log-Pass    { param([string]$m); Write-Host "[PASS] $m" -ForegroundColor Green }
function Log-Fail    { param([string]$m); Write-Host "[FAIL] $m" -ForegroundColor Red }
function Log-Warn    { param([string]$m); Write-Host "[WARN] $m" -ForegroundColor Yellow }
function Log-Success { param([string]$m); Write-Host "[DONE] $m" -ForegroundColor Green }

# ── Data collectors ───────────────────────────────────────────
function Get-FindingCatalog {
    if ($script:FindingCatalog) { return $script:FindingCatalog }

    # Stable finding types (IDs) -> default messaging + actions. Keep language customer-friendly and consistent.
    # Templates support {{Domain}}, {{TargetUrl}}, {{Header}}, {{Port}}, {{Cookie}}, {{Path}}, {{Paths}}.
    $script:FindingCatalog = @{
        "dns.spf.missing" = [ordered]@{
            Title = "Missing SPF Record"
            PlainEnglish = "Email spoofing risk: SPF is not set up, so attackers may send emails that look like they come from {{Domain}}."
            Impact = "Attackers can spoof emails from your domain; increases phishing, invoice fraud, and brand impersonation risk."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "nslookup -type=txt {{Domain}}"
        }
        "dns.spf.softfail" = [ordered]@{
            Title = "SPF SoftFail (~all)"
            PlainEnglish = "Email spoofing protection is weak: SPF uses a soft-fail setting (~all) instead of a hard-fail."
            Impact = "Soft-fail is often treated as a weak signal by receivers; spoofed mail may still be delivered."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "nslookup -type=txt {{Domain}}"
        }
        "dns.dmarc.missing" = [ordered]@{
            Title = "Missing DMARC Record"
            PlainEnglish = "Email spoofing risk: DMARC is not set up, so fraudulent mail is harder to block."
            Impact = "Email policy enforcement is missing, allowing spoofing and reducing your ability to block fraudulent mail."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "nslookup -type=txt _dmarc.{{Domain}}"
        }
        "dns.dmarc.none" = [ordered]@{
            Title = "DMARC p=none (No Enforcement)"
            PlainEnglish = "Email spoofing protection is not enforced: DMARC is set to monitoring only (p=none)."
            Impact = "Monitoring-only DMARC does not instruct receivers to quarantine/reject spoofed mail; phishing risk remains higher."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "nslookup -type=txt _dmarc.{{Domain}}"
        }
        "dns.zone_transfer.allowed" = [ordered]@{
            Title = "DNS Zone Transfer Allowed ({{Nameserver}})"
            PlainEnglish = "A DNS server appears to allow full DNS zone transfers, which can reveal internal hostnames and services."
            Impact = "Zone transfers can expose the full DNS inventory (subdomains/hosts), accelerating attacker reconnaissance."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "nslookup -type=ns {{Domain}} (then attempt AXFR from each NS)"
        }
        "dns.dkim.not_confirmed" = [ordered]@{
            Title = "DKIM Not Confirmed (Common Selectors Not Found)"
            PlainEnglish = "Email protection may be incomplete: DKIM could not be confirmed (needs your mail provider selector)."
            Impact = "DKIM could not be confirmed. Without DKIM alignment, DMARC enforcement is weaker and spoofing defenses are less effective."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "Low"
            Retest = "nslookup -type=txt selector1._domainkey.{{Domain}} (adjust selector)"
        }
        "dns.caa.missing" = [ordered]@{
            Title = "Missing CAA DNS Record"
            PlainEnglish = "Certificate issuance is not restricted (CAA is missing), which can increase risk if a CA mis-issues a certificate."
            Impact = "Any certificate authority could issue a certificate for this domain; CAA helps reduce mis-issuance risk."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "Medium"
        }
        "dns.mtasts.not_configured" = [ordered]@{
            Title = "MTA-STS Not Configured"
            PlainEnglish = "Email transport security is not enforced for inbound mail (MTA-STS is not configured)."
            Impact = "SMTP downgrade attacks are harder to prevent without MTA-STS; this is a defense-in-depth control for inbound email."
            Owner = "DNS/Email Admin"
            Effort = "M (1-2 days)"
            Confidence = "High"
        }
        "dns.mtasts.testing" = [ordered]@{
            Title = "MTA-STS Not Enforced (mode:testing)"
            PlainEnglish = "Email transport security is in testing mode and not enforcing protection yet."
            Impact = "Testing mode does not block downgrade scenarios. Enforcement provides stronger defense-in-depth."
            Owner = "DNS/Email Admin"
            Effort = "M (1-2 days)"
            Confidence = "High"
        }
        "dns.mtasts.policy_missing" = [ordered]@{
            Title = "MTA-STS Policy File Missing"
            PlainEnglish = "MTA-STS is advertised but the required policy file was not reachable."
            Impact = "Without the policy file, receivers cannot enforce your intended TLS policy for inbound email."
            Owner = "DNS/Email Admin"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "edge.waf.not_detected" = [ordered]@{
            Title = "No WAF Detected"
            PlainEnglish = "No web firewall/CDN protection was detected in front of the site, increasing exposure to automated attacks."
            Impact = "Limited edge protection against common web attacks and abuse; a WAF/CDN can reduce exposure and improve resilience."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "surface.large_subdomains" = [ordered]@{
            Title = "Large Attack Surface ({{Count}} subdomains)"
            PlainEnglish = "Many related hostnames were discovered, increasing the chance of forgotten or misconfigured services."
            Impact = "More exposed hosts increases the likelihood of weak configurations, stale systems, and shadow IT."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "surface.http_exposed_no_https_redirect" = [ordered]@{
            Title = "HTTP Exposed on Discovered Host(s) Without HTTPS Redirect"
            PlainEnglish = "Some discovered hosts allow unencrypted HTTP without redirecting users to HTTPS."
            Impact = "Users can be downgraded to HTTP, increasing credential/session theft risk on hostile networks."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "Medium"
        }
        "subdomain.takeover.risk" = [ordered]@{
            Title = "Subdomain Takeover Risk: {{Subdomain}}"
            PlainEnglish = "A subdomain appears to point to an unclaimed third-party service, which may allow an attacker to take it over."
            Impact = "Subdomain takeover can enable full content hosting under your domain, credential phishing, and trust abuse."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "policy.securitytxt.missing" = [ordered]@{
            Title = "No security.txt Published"
            PlainEnglish = "There is no public security contact file (security.txt) for reporting vulnerabilities."
            Impact = "No public security contact is published for responsible disclosure, which slows down safe reporting and response."
            Owner = "Security / IT"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "curl -i https://{{Domain}}/.well-known/security.txt"
        }
        "web.header.missing.hsts" = [ordered]@{
            Title = "Missing Header: Strict-Transport-Security"
            PlainEnglish = "Browsers are not told to always use encryption for this site (HSTS is missing)."
            Impact = "Browsers are not instructed to always use HTTPS, increasing downgrade and cookie theft risk on hostile networks."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "curl -I {{TargetUrl}} | findstr /I /C:Strict-Transport-Security"
        }
        "web.header.missing.csp" = [ordered]@{
            Title = "Missing Header: Content-Security-Policy"
            PlainEnglish = "Browsers are not given rules about where scripts/content may load from (CSP is missing)."
            Impact = "Browser content restrictions are missing, increasing risk from XSS and third-party script compromise."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "curl -I {{TargetUrl}} | findstr /I /C:Content-Security-Policy"
        }
        "web.header.inconsistent" = [ordered]@{
            Title = "Inconsistent Security Headers (GET vs HEAD)"
            PlainEnglish = "The site returns different security headers depending on request method."
            Impact = "Inconsistent header application can weaken protections and complicate caching, monitoring, and validation."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.header.missing.generic" = [ordered]@{
            Title = "Missing Header: {{Header}}"
            PlainEnglish = "A recommended browser protection setting is missing ({{Header}} header not set)."
            Impact = "Browser-side protections are reduced, increasing the likelihood or impact of common web attacks."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "Medium"
            Retest = "curl -I {{TargetUrl}} | findstr /I /C:{{Header}}"
        }
        "web.info_disclosure.header.server" = [ordered]@{
            Title = "Info Disclosure: Server"
            PlainEnglish = "The site reveals what software it is running (the Server header), which can make targeted attacks easier."
            Impact = "Version/stack disclosure improves attacker reconnaissance and can speed up exploitation of known issues."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "curl -I {{TargetUrl}} | findstr /I /C:Server"
        }
        "web.info_disclosure.header.powered_by" = [ordered]@{
            Title = "Info Disclosure: X-Powered-By"
            PlainEnglish = "The site reveals framework/platform details (X-Powered-By), which can make targeted attacks easier."
            Impact = "Stack disclosure improves reconnaissance and can speed up exploitation of known issues."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
            Retest = "curl -I {{TargetUrl}} | findstr /I /C:X-Powered-By"
        }
        "net.ssh.exposed" = [ordered]@{
            Title = "SSH Exposed"
            PlainEnglish = "Remote admin access (SSH) is reachable from the public internet, increasing the chance of password attacks."
            Impact = "Remote login service is exposed to the internet; increases brute-force and credential-stuffing risk."
            Owner = "Infra/Network Team"
            Effort = "M (1-2 days)"
            Confidence = "High"
            Retest = "nmap -Pn -p 22 {{Domain}}"
        }
        "net.ipv6.exposed" = [ordered]@{
            Title = "IPv6 Services Exposed"
            PlainEnglish = "Services were reachable over IPv6, which may bypass IPv4-only firewall assumptions."
            Impact = "If IPv6 is not equally protected/monitored, attackers can use it as an alternate path to reach services."
            Owner = "Infra/Network Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "net.ssh.weak_mac" = [ordered]@{
            Title = "Weak SSH MAC"
            PlainEnglish = "SSH allows older cryptographic settings that should be disabled."
            Impact = "Weak SSH crypto can reduce security margin and may be disallowed by policy/compliance requirements."
            Owner = "Infra/Network Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "net.ssh.weak_kex" = [ordered]@{
            Title = "Weak SSH Key Exchange"
            PlainEnglish = "SSH allows older key exchange algorithms that should be disabled."
            Impact = "Weak KEX can reduce security margin; modern clients prefer curve25519 / sntrup hybrids."
            Owner = "Infra/Network Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "net.ssh.weak_cipher" = [ordered]@{
            Title = "Weak SSH Ciphers"
            PlainEnglish = "SSH allows weaker encryption options than necessary."
            Impact = "Weaker ciphers reduce security margin and may violate hardening baselines."
            Owner = "Infra/Network Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.cookie.insecure" = [ordered]@{
            Title = "Insecure Cookie"
            PlainEnglish = "A website cookie is missing recommended security settings."
            Impact = "Missing cookie flags can increase risk of account compromise, session theft, or cross-site attacks."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "Medium"
        }
        "web.cookie.samesite_none_without_secure" = [ordered]@{
            Title = "Cookie SameSite=None Without Secure"
            PlainEnglish = "A cookie was configured for cross-site use but was not marked Secure."
            Impact = "Cookies may be sent over unencrypted connections and are rejected by modern browsers in some cases."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "tls.https.not_available" = [ordered]@{
            Title = "HTTPS Not Available"
            PlainEnglish = "The site is not accessible over HTTPS."
            Impact = "Credentials and traffic can be intercepted or modified. Modern browsers will treat this as unsafe."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "High"
        }
        "tls.cert.expired" = [ordered]@{
            Title = "TLS Certificate Expired"
            PlainEnglish = "The website's security certificate is expired."
            Impact = "Browsers will block access or show severe warnings; traffic protection cannot be trusted."
            Owner = "Infra/Platform Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "tls.cert.expiring_soon" = [ordered]@{
            Title = "TLS Certificate Expiring Soon"
            PlainEnglish = "The website's security certificate is close to expiring."
            Impact = "If it expires, browsers will block access and users will lose trust."
            Owner = "Infra/Platform Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "tls.cert.self_signed" = [ordered]@{
            Title = "Self-Signed TLS Certificate"
            PlainEnglish = "The website uses a self-signed certificate, which browsers do not trust by default."
            Impact = "Users will see warnings and may be vulnerable to impersonation attacks."
            Owner = "Infra/Platform Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.robots.sensitive_paths" = [ordered]@{
            Title = "Sensitive Paths in robots.txt"
            PlainEnglish = "The site’s robots.txt reveals hidden paths that might be sensitive."
            Impact = "Attackers routinely use robots.txt as a map for reconnaissance."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.robots.disallow_accessible" = [ordered]@{
            Title = "robots.txt Disallow Paths Were Accessible"
            PlainEnglish = "Some paths listed as 'Disallow' in robots.txt were accessible in a browser."
            Impact = "robots.txt is not an access control mechanism. Accessible disallowed paths can expose sensitive functions or data."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.sitemap.dev_staging_urls" = [ordered]@{
            Title = "Dev/Staging URLs in Sitemap"
            PlainEnglish = "The public sitemap listed development or staging URLs."
            Impact = "Staging environments are often less hardened; exposure increases compromise risk."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.git.exposed" = [ordered]@{
            Title = "Full Git Repo Exposed"
            PlainEnglish = "The site's source control metadata appears publicly accessible."
            Impact = "Source code and secrets may be downloadable, enabling rapid compromise."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.js.secret" = [ordered]@{
            Title = "Secret in JavaScript"
            PlainEnglish = "A credential or secret appears to be exposed in client-side JavaScript."
            Impact = "Exposed secrets are often usable immediately for account takeover or API abuse."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "cloud.bucket.public" = [ordered]@{
            Title = "Public Cloud Bucket"
            PlainEnglish = "A cloud storage bucket appears publicly accessible."
            Impact = "Public buckets can leak data and are commonly abused for malware hosting and exfiltration."
            Owner = "Infra/Platform Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "cloud.bucket.exists" = [ordered]@{
            Title = "Cloud Bucket Exists"
            PlainEnglish = "A cloud bucket name responded, indicating it may exist."
            Impact = "Even non-public buckets can provide recon signal; validate ACLs and public access blocks."
            Owner = "Infra/Platform Team"
            Effort = "S (hours)"
            Confidence = "Medium"
        }
        "web.auth.gaps" = [ordered]@{
            Title = "Potential Auth Enforcement Gaps"
            PlainEnglish = "Some pages may be accessible without login when they should be protected."
            Impact = "Broken access control can lead to data exposure or privilege violations."
            Owner = "Web/App Team"
            Effort = "M (1-2 days)"
            Confidence = "Low"
        }
        "web.cors.wildcard_with_credentials" = [ordered]@{
            Title = "CORS: Wildcard Origin With Credentials"
            PlainEnglish = "Cross-site data access risk: the site appears to allow any website to make credentialed requests."
            Impact = "An attacker can potentially read sensitive responses cross-site when a victim is logged in."
            Owner = "Web/App Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "web.cors.origin_reflection" = [ordered]@{
            Title = "CORS: Origin Reflection"
            PlainEnglish = "Cross-site data access risk: the site appears to reflect the requesting website in CORS headers."
            Impact = "Overly-permissive CORS can expose authenticated data to other origins."
            Owner = "Web/App Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "web.http_method.dangerous" = [ordered]@{
            Title = "Dangerous HTTP Method Enabled: {{Method}}"
            PlainEnglish = "The web server accepted a risky HTTP method ({{Method}}), which can enable unwanted file changes if misconfigured."
            Impact = "Dangerous HTTP methods increase attack surface and can enable abuse if routed to write-capable handlers."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "Medium"
        }
        "web.api.docs.exposed" = [ordered]@{
            Title = "API Documentation Exposed"
            PlainEnglish = "Public API documentation was found. This can make it easier for attackers to enumerate endpoints."
            Impact = "Exposed API specs reveal endpoints, parameters, and auth schemes; increases reconnaissance and attack efficiency."
            Owner = "Web/App Team"
            Effort = "S (hours)"
            Confidence = "High"
        }
        "web.sensitive_path.exposed" = [ordered]@{
            Title = "Sensitive File/Path Exposed: {{Path}}"
            PlainEnglish = "A sensitive file or configuration endpoint appears publicly accessible."
            Impact = "Sensitive configuration or data exposure can enable credential theft, lateral movement, or full compromise."
            Owner = "Web/App Team"
            Effort = "M (1-2 days)"
            Confidence = "High"
        }
        "web.nikto.finding" = [ordered]@{
            Title = "Nikto Finding"
            PlainEnglish = "An automated web test flagged a potential issue. Treat this as a lead to validate, not a final conclusion."
            Impact = "Automated findings can indicate misconfiguration or exposure; validation is required to confirm impact."
            Owner = "Web/App Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
        "intel.cisa_kev.confirmed" = [ordered]@{
            Title = "CISA KEV Confirmed"
            PlainEnglish = "A vulnerability listed as actively exploited by CISA matched scanner evidence."
            Impact = "Known exploited vulnerabilities are high-risk and should be treated as urgent."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "High"
        }
        "intel.cve.reported" = [ordered]@{
            Title = "CVE Reported"
            PlainEnglish = "A public vulnerability identifier (CVE) was reported for an exposed service."
            Impact = "If applicable to your deployed version/config, this can represent real exploitation risk."
            Owner = "Infra/Platform Team"
            Effort = "M (1-2 days)"
            Confidence = "Medium"
        }
    }
    # Optional external overrides (partial). File format can mirror finding_catalog.json
    # keyed by Type IDs, with fields like Title/PlainEnglish/Impact/Owner/Effort/Confidence/Retest.
    try {
        if ($script:FindingCatalogOverride) {
            $ov = $script:FindingCatalogOverride
            if (-not ($ov -is [hashtable])) { $ov = ConvertTo-HashtableDeep -InputObject $ov }
            if ($ov -and $ov.ContainsKey("catalog")) { $ov = $ov["catalog"] }
            if ($ov -and -not ($ov -is [hashtable])) { $ov = ConvertTo-HashtableDeep -InputObject $ov }
            if ($ov -is [hashtable]) {
                foreach ($k in $ov.Keys) {
                    $typeId = [string]$k
                    $entry = $ov[$k]
                    if (-not ($entry -is [hashtable])) { $entry = ConvertTo-HashtableDeep -InputObject $entry }
                    if (-not $entry) { continue }
                    if ($script:FindingCatalog.ContainsKey($typeId)) {
                        $script:FindingCatalog[$typeId] = Merge-HashtableShallow -Base $script:FindingCatalog[$typeId] -Override $entry
                    } else {
                        $script:FindingCatalog[$typeId] = $entry
                    }
                }
            }
        }
    } catch { }

    return $script:FindingCatalog
}

function Expand-FindingTemplate {
    param([string]$Template,[hashtable]$Context)
    if (-not $Template) { return "" }
    $c = $(if ($Context) { $Context } else { @{} })
    $out = [string]$Template
    foreach ($k in @($c.Keys)) {
        $ph = "{{" + [string]$k + "}}"
        $val = ""
        try { $val = [string]$c[$k] } catch { $val = "" }
        $out = $out.Replace($ph, $val)
    }
    return $out
}

function Infer-FindingType {
    param([string]$Title,[string]$Rec,[string]$Detail)
    $t = [string]$Title
    $ctx = @{}
    if ($t -match '^Missing SPF Record$') { return [PSCustomObject]@{ Type="dns.spf.missing"; Context=$ctx } }
    if ($t -match '^SPF SoftFail') { return [PSCustomObject]@{ Type="dns.spf.softfail"; Context=$ctx } }
    if ($t -match '^Missing DMARC Record$') { return [PSCustomObject]@{ Type="dns.dmarc.missing"; Context=$ctx } }
    if ($t -match '^DMARC p=none') { return [PSCustomObject]@{ Type="dns.dmarc.none"; Context=$ctx } }
    if ($t -match '^DKIM Not Confirmed') { return [PSCustomObject]@{ Type="dns.dkim.not_confirmed"; Context=$ctx } }
    if ($t -match '^Missing CAA DNS Record$') { return [PSCustomObject]@{ Type="dns.caa.missing"; Context=$ctx } }
    if ($t -match '^MTA-STS mode:testing') { return [PSCustomObject]@{ Type="dns.mtasts.testing"; Context=$ctx } }
    if ($t -match '^MTA-STS Not Enforced \\(mode:testing\\)') { return [PSCustomObject]@{ Type="dns.mtasts.testing"; Context=$ctx } }
    if ($t -match '^MTA-STS Policy File Missing$') { return [PSCustomObject]@{ Type="dns.mtasts.policy_missing"; Context=$ctx } }
    if ($t -match '^MTA-STS') { return [PSCustomObject]@{ Type="dns.mtasts.not_configured"; Context=$ctx } }
    if ($t -match '^No WAF Detected$') { return [PSCustomObject]@{ Type="edge.waf.not_detected"; Context=$ctx } }
    if ($t -match '^No security\.txt Published$') { return [PSCustomObject]@{ Type="policy.securitytxt.missing"; Context=$ctx } }
    if ($t -match '^SSH Exposed$') { return [PSCustomObject]@{ Type="net.ssh.exposed"; Context=$ctx } }
    if ($t -match '^IPv6 Services Exposed') { return [PSCustomObject]@{ Type="net.ipv6.exposed"; Context=$ctx } }
    if ($t -match '^Weak SSH MAC') { return [PSCustomObject]@{ Type="net.ssh.weak_mac"; Context=$ctx } }
    if ($t -match '^Weak SSH Key Exchange') { return [PSCustomObject]@{ Type="net.ssh.weak_kex"; Context=$ctx } }
    if ($t -match '^Weak SSH Ciphers') { return [PSCustomObject]@{ Type="net.ssh.weak_cipher"; Context=$ctx } }
    if ($t -match '^Missing Header:\s*(.+)$') {
        $hdr = $Matches[1].Trim()
        $ctx["Header"] = $hdr
        if ($hdr -ieq "Strict-Transport-Security") { return [PSCustomObject]@{ Type="web.header.missing.hsts"; Context=$ctx } }
        if ($hdr -ieq "Content-Security-Policy") { return [PSCustomObject]@{ Type="web.header.missing.csp"; Context=$ctx } }
        return [PSCustomObject]@{ Type="web.header.missing.generic"; Context=$ctx }
    }
    if ($t -match '^Inconsistent Security Headers') { return [PSCustomObject]@{ Type="web.header.inconsistent"; Context=$ctx } }
    if ($t -match '^Info Disclosure:\s*(.+)$') {
        $hdr2 = $Matches[1].Trim()
        $ctx["Header"] = $hdr2
        if ($hdr2 -ieq "Server") { return [PSCustomObject]@{ Type="web.info_disclosure.header.server"; Context=$ctx } }
        if ($hdr2 -ieq "X-Powered-By") { return [PSCustomObject]@{ Type="web.info_disclosure.header.powered_by"; Context=$ctx } }
    }
    if ($t -match '^Dangerous HTTP Method Enabled:\s*(.+)$') { $ctx["Method"] = $Matches[1].Trim(); return [PSCustomObject]@{ Type="web.http_method.dangerous"; Context=$ctx } }
    if ($t -match '^API Documentation Exposed') { return [PSCustomObject]@{ Type="web.api.docs.exposed"; Context=$ctx } }
    if ($t -match '^CORS:\s*Wildcard Origin With Credentials') { return [PSCustomObject]@{ Type="web.cors.wildcard_with_credentials"; Context=$ctx } }
    if ($t -match '^CORS:\s*Origin Reflection') { return [PSCustomObject]@{ Type="web.cors.origin_reflection"; Context=$ctx } }
    if ($t -match '^Nikto:') { return [PSCustomObject]@{ Type="web.nikto.finding"; Context=$ctx } }
    if ($t -match '^Exposed:') {
        try {
            if ($t -match '^Exposed:\s*([^\s]+)') { $ctx["Path"] = $Matches[1] }
        } catch { }
        return [PSCustomObject]@{ Type="web.sensitive_path.exposed"; Context=$ctx }
    }
    if ($t -match '^Sensitive Paths in robots\.txt') { return [PSCustomObject]@{ Type="web.robots.sensitive_paths"; Context=$ctx } }
    if ($t -match '^Dev/Staging URLs in Sitemap') { return [PSCustomObject]@{ Type="web.sitemap.dev_staging_urls"; Context=$ctx } }
    if ($t -match '^robots\.txt Disallow Paths Were Accessible') { return [PSCustomObject]@{ Type="web.robots.disallow_accessible"; Context=$ctx } }
    if ($t -match '^Full Git Repo Exposed') { return [PSCustomObject]@{ Type="web.git.exposed"; Context=$ctx } }
    if ($t -match '^Secret in JavaScript') { return [PSCustomObject]@{ Type="web.js.secret"; Context=$ctx } }
    if ($t -match '^Public Cloud Bucket:') { return [PSCustomObject]@{ Type="cloud.bucket.public"; Context=$ctx } }
    if ($t -match '^Cloud Bucket Exists:') { return [PSCustomObject]@{ Type="cloud.bucket.exists"; Context=$ctx } }
    if ($t -match '^Potential Auth Enforcement Gaps') { return [PSCustomObject]@{ Type="web.auth.gaps"; Context=$ctx } }
    if ($t -match '^HTTP Exposed on Discovered Host') { return [PSCustomObject]@{ Type="surface.http_exposed_no_https_redirect"; Context=$ctx } }
    if ($t -match '^Large Attack Surface \\((\\d+) subdomains\\)') { $ctx['Count']=$Matches[1]; return [PSCustomObject]@{ Type="surface.large_subdomains"; Context=$ctx } }
    if ($t -match '^Subdomain Takeover Risk:\\s*(.+)$') { $ctx['Subdomain']=$Matches[1].Trim(); return [PSCustomObject]@{ Type="subdomain.takeover.risk"; Context=$ctx } }
    if ($t -match '^DNS Zone Transfer Allowed \\((.+)\\)') { $ctx['Nameserver']=$Matches[1].Trim(); return [PSCustomObject]@{ Type="dns.zone_transfer.allowed"; Context=$ctx } }
    if ($t -match '^HTTPS Not Available') { return [PSCustomObject]@{ Type="tls.https.not_available"; Context=$ctx } }
    if ($t -match '^TLS Certificate Expired') { return [PSCustomObject]@{ Type="tls.cert.expired"; Context=$ctx } }
    if ($t -match '^TLS Certificate Expiring') { return [PSCustomObject]@{ Type="tls.cert.expiring_soon"; Context=$ctx } }
    if ($t -match '^Self-Signed TLS Certificate') { return [PSCustomObject]@{ Type="tls.cert.self_signed"; Context=$ctx } }
    if ($t -match '^Insecure Cookie:') { return [PSCustomObject]@{ Type="web.cookie.insecure"; Context=$ctx } }
    if ($t -match '^Cookie SameSite=None Without Secure') { return [PSCustomObject]@{ Type="web.cookie.samesite_none_without_secure"; Context=$ctx } }
    if ($t -match '^CISA KEV Confirmed:') { return [PSCustomObject]@{ Type="intel.cisa_kev.confirmed"; Context=$ctx } }
    if ($t -match '^CVE:\\s*(CVE-\\d{4}-\\d{4,7})') { $ctx['CVE']=$Matches[1]; return [PSCustomObject]@{ Type="intel.cve.reported"; Context=$ctx } }
    return [PSCustomObject]@{ Type=""; Context=$ctx }
}

function Add-Finding {
    param(
        [string]$Risk,
        [string]$Title,
        [string]$Rec,
        [string]$Detail = "",
        [string[]]$EvidenceArtifacts = @(),
        [string]$FindingType = "",
        [hashtable]$FindingContext = $null,
        [string]$PlainEnglish = "",
        [string]$Impact = "",
        [string]$Owner = "",
        [string]$Effort = "",
        [string]$Retest = "",
        [string]$Confidence = ""
    )
    $ph = if ($script:CurrentPhase) { $script:CurrentPhase } else { "" }

    $ctx = @{}
    try { $ctx["Domain"] = [string]$script:ScopeApexDomain } catch { }
    try { if (-not $ctx["Domain"]) { $ctx["Domain"] = [string]$domain } } catch { }
    try { $ctx["TargetUrl"] = [string]$TargetUrl } catch { }
    if ($FindingContext) { foreach ($k in $FindingContext.Keys) { $ctx[[string]$k] = $FindingContext[$k] } }

    if (-not $FindingType) {
        try {
            $inf = Infer-FindingType -Title $Title -Rec $Rec -Detail $Detail
            if ($inf -and $inf.Type) { $FindingType = [string]$inf.Type }
            if ($inf -and $inf.Context) { foreach ($k in $inf.Context.Keys) { if (-not $ctx.ContainsKey([string]$k)) { $ctx[[string]$k] = $inf.Context[$k] } } }
        } catch { }
    }

    $cat = $null
    if ($FindingType) {
        try {
            $catalog = Get-FindingCatalog
            if ($catalog.ContainsKey($FindingType)) { $cat = $catalog[$FindingType] }
        } catch { $cat = $null }
    }

    if ($cat) {
        if (-not $Title) { $Title = Expand-FindingTemplate -Template ([string]$cat.Title) -Context $ctx }
        if (-not $PlainEnglish -and $cat.PlainEnglish) { $PlainEnglish = Expand-FindingTemplate -Template ([string]$cat.PlainEnglish) -Context $ctx }
        if (-not $Impact -and $cat.Impact) { $Impact = Expand-FindingTemplate -Template ([string]$cat.Impact) -Context $ctx }
        if (-not $Owner -and $cat.Owner) { $Owner = Expand-FindingTemplate -Template ([string]$cat.Owner) -Context $ctx }
        if (-not $Effort -and $cat.Effort) { $Effort = Expand-FindingTemplate -Template ([string]$cat.Effort) -Context $ctx }
        if (-not $Confidence -and $cat.Confidence) { $Confidence = Expand-FindingTemplate -Template ([string]$cat.Confidence) -Context $ctx }
        if (-not $Retest -and $cat.Retest) { $Retest = Expand-FindingTemplate -Template ([string]$cat.Retest) -Context $ctx }
    }

    $script:findings.Add([PSCustomObject]@{
        Risk = $Risk
        Title = $Title
        Rec = $Rec
        Detail = $Detail
        Phase = $ph
        Evidence = @($EvidenceArtifacts | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Type = $FindingType
        PlainEnglish = $PlainEnglish
        Impact = $Impact
        Owner = $Owner
        Effort = $Effort
        Retest = $Retest
        Confidence = $Confidence
    })
}

function Normalize-Findings {
    param(
        [Parameter(Mandatory=$true)]$Findings,
        [string]$Domain,
        [string]$TargetUrl
    )
    $catalog = $null
    try { $catalog = Get-FindingCatalog } catch { $catalog = $null }

    foreach ($f in @($Findings)) {
        if (-not $f) { continue }

        # Ensure Evidence is a string[] for stable downstream rendering.
        try {
            if ($f.PSObject.Properties.Name -contains "Evidence") {
                $f.Evidence = @($f.Evidence | Where-Object { $_ } | ForEach-Object { [string]$_ })
            } else {
                $f | Add-Member -NotePropertyName Evidence -NotePropertyValue @() -Force
            }
        } catch { }

        $ctx = @{}
        if ($Domain) { $ctx["Domain"] = [string]$Domain }
        if ($TargetUrl) { $ctx["TargetUrl"] = [string]$TargetUrl }

        # Type inference (post-pass) so report/dictionary is resilient even if earlier logic missed it.
        $ft = ""
        try { if ($f.PSObject.Properties.Name -contains "Type") { $ft = [string]$f.Type } } catch { $ft = "" }
        if (-not $ft) {
            try {
                $inf = Infer-FindingType -Title ([string]$f.Title) -Rec ([string]$f.Rec) -Detail ([string]$f.Detail)
                if ($inf -and $inf.Type) {
                    $ft = [string]$inf.Type
                    try { $f.Type = $ft } catch { }
                }
                if ($inf -and $inf.Context) {
                    foreach ($k in $inf.Context.Keys) {
                        $kk = [string]$k
                        if (-not $ctx.ContainsKey($kk)) { $ctx[$kk] = $inf.Context[$k] }
                    }
                }
            } catch { }
        }

        # Catalog defaults (post-pass).
        $cat = $null
        if ($ft -and $catalog -and $catalog.ContainsKey($ft)) {
            try { $cat = $catalog[$ft] } catch { $cat = $null }
        }
        if ($cat) {
            try { if (-not $f.Title -and $cat.Title) { $f.Title = Expand-FindingTemplate -Template ([string]$cat.Title) -Context $ctx } } catch { }
            try { if ((-not $f.PlainEnglish) -and $cat.PlainEnglish) { $f.PlainEnglish = Expand-FindingTemplate -Template ([string]$cat.PlainEnglish) -Context $ctx } } catch { }
            try { if ((-not $f.Impact) -and $cat.Impact) { $f.Impact = Expand-FindingTemplate -Template ([string]$cat.Impact) -Context $ctx } } catch { }
            try { if ((-not $f.Owner) -and $cat.Owner) { $f.Owner = Expand-FindingTemplate -Template ([string]$cat.Owner) -Context $ctx } } catch { }
            try { if ((-not $f.Effort) -and $cat.Effort) { $f.Effort = Expand-FindingTemplate -Template ([string]$cat.Effort) -Context $ctx } } catch { }
            try { if ((-not $f.Confidence) -and $cat.Confidence) { $f.Confidence = Expand-FindingTemplate -Template ([string]$cat.Confidence) -Context $ctx } } catch { }
            try { if ((-not $f.Retest) -and $cat.Retest) { $f.Retest = Expand-FindingTemplate -Template ([string]$cat.Retest) -Context $ctx } } catch { }
        }

        # Backfill remaining human/engineer fields.
        try { if (-not $f.PlainEnglish) { $f.PlainEnglish = Layman-SummaryLine -Finding $f -Domain $Domain } } catch { }
        try { if (-not $f.Impact) { $f.Impact = Guess-Impact -Finding $f } } catch { }
        try { if (-not $f.Owner) { $f.Owner = Guess-Owner -Finding $f } } catch { }
        try { if (-not $f.Effort) { $f.Effort = Guess-Effort -Finding $f } } catch { }
        try { if (-not $f.Confidence) { $f.Confidence = Guess-Confidence -Finding $f } } catch { }
        try { if (-not $f.Retest) { $f.Retest = Build-RetestHint -Finding $f -Domain $Domain -TargetUrl $TargetUrl } } catch { }

        # Customer profile owner aliases (presentation-level remap).
        try {
            if ($script:CustomerProfile -and $script:CustomerProfile.ContainsKey("OwnerAliases")) {
                $aliases = $script:CustomerProfile["OwnerAliases"]
                if ($aliases -and -not ($aliases -is [hashtable])) { $aliases = ConvertTo-HashtableDeep -InputObject $aliases }
                $own = [string]$f.Owner
                if ($own -and $aliases -and $aliases.ContainsKey($own) -and $aliases[$own]) {
                    $f.Owner = [string]$aliases[$own]
                }
            }
        } catch { }

        # Default policy/triage fields.
        try { if (-not ($f.PSObject.Properties.Name -contains "Suppressed")) { $f | Add-Member -NotePropertyName Suppressed -NotePropertyValue $false -Force } } catch { }
        try { if (-not ($f.PSObject.Properties.Name -contains "Disposition")) { $f | Add-Member -NotePropertyName Disposition -NotePropertyValue "" -Force } } catch { }
        try { if (-not ($f.PSObject.Properties.Name -contains "EvidenceStrength")) { $f | Add-Member -NotePropertyName EvidenceStrength -NotePropertyValue (Get-EvidenceStrength -Finding $f) -Force } else { $f.EvidenceStrength = Get-EvidenceStrength -Finding $f } } catch { }
    }
}

function Verify-FindingsAgainstArtifacts {
    param(
        [Parameter(Mandatory=$true)]$Findings,
        [string]$ArtifactsRoot
    )
    $res = [System.Collections.Generic.List[PSCustomObject]]::new()
    if (-not $ArtifactsRoot -or -not (Test-Path $ArtifactsRoot)) { return $res }

    function Try-LoadJsonLocal {
        param([string]$FileName)
        try {
            $p = Join-Path $ArtifactsRoot $FileName
            if (-not (Test-Path $p)) { return $null }
            $txt = Get-Content -Path $p -Raw -ErrorAction SilentlyContinue
            if (-not $txt) { return $null }
            return ($txt | ConvertFrom-Json -ErrorAction Stop)
        } catch { return $null }
    }

    $dns = Try-LoadJsonLocal "dns_security_evidence.json"
    $secTxt = Try-LoadJsonLocal "security_txt_results.json"
    $head = Try-LoadJsonLocal "web_response_head.json"
    $get  = Try-LoadJsonLocal "web_response_get.json"
    $wafTxt = ""
    try {
        $wp = Join-Path $ArtifactsRoot "waf_detection_nmap.txt"
        if (Test-Path $wp) { $wafTxt = (Get-Content -Path $wp -Raw -ErrorAction SilentlyContinue) }
    } catch { $wafTxt = "" }
    $nmapDisc = ""
    $nmapDet  = ""
    try {
        $p1 = Join-Path $ArtifactsRoot "nmap_tcp_discovery.txt"
        if (Test-Path $p1) { $nmapDisc = (Get-Content -Path $p1 -Raw -ErrorAction SilentlyContinue) }
    } catch { }
    try {
        $p2 = Join-Path $ArtifactsRoot "nmap_tcp_detail.txt"
        if (Test-Path $p2) { $nmapDet = (Get-Content -Path $p2 -Raw -ErrorAction SilentlyContinue) }
    } catch { }

    function Header-PresentLocal {
        param($Obj,[string]$Name)
        if (-not $Obj) { return $false }
        try {
            if ($Obj.Headers -and ($Obj.Headers.PSObject.Properties.Name -contains $Name)) { return $true }
            if ($Obj.Headers -and $Obj.Headers.$Name) { return $true }
        } catch { }
        return $false
    }

    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $t = ""; try { $t = [string]$f.Type } catch { $t = "" }
        $title = ""; try { $title = [string]$f.Title } catch { $title = "" }
        $verified = $false
        $method = ""
        $note = ""

        try {
            switch ($t) {
                "dns.spf.missing" {
                    if ($dns -and $dns.SPF) { $verified = (-not [bool]$dns.SPF.Present); $method="dns_security_evidence.json"; $note="SPF.Present=$($dns.SPF.Present)" }
                }
                "dns.dmarc.missing" {
                    if ($dns -and $dns.DMARC) { $verified = (-not [bool]$dns.DMARC.Present); $method="dns_security_evidence.json"; $note="DMARC.Present=$($dns.DMARC.Present)" }
                }
                "dns.dkim.not_confirmed" {
                    if ($dns -and $dns.DKIM) { $verified = ($dns.DKIM.Notes -ne $null); $method="dns_security_evidence.json"; $note="SelectorFound=$($dns.DKIM.SelectorFound)" }
                }
                "policy.securitytxt.missing" {
                    if ($secTxt) { $verified = (-not [bool]$secTxt.Found); $method="security_txt_results.json"; $note="Found=$($secTxt.Found)" }
                }
                "edge.waf.not_detected" {
                    if ($wafTxt) { $verified = (-not ($wafTxt -match "WAF detected|Firewall detected")); $method="waf_detection_nmap.txt"; $note="nmap http-waf-detect output" }
                }
                "net.ssh.exposed" {
                    $src = $(if ($nmapDisc) { $nmapDisc } else { $nmapDet })
                    if ($src) { $verified = ($src -match '(?m)^22/tcp\\s+open\\b'); $method=$(if ($nmapDisc) { "nmap_tcp_discovery.txt" } else { "nmap_tcp_detail.txt" }); $note="22/tcp open" }
                }
                default {
                    if ($t -like "web.header.missing.*" -and $title -match '^Missing Header:\\s*(.+)$') {
                        $hn = $Matches[1].Trim()
                        $present = (Header-PresentLocal -Obj $head -Name $hn) -or (Header-PresentLocal -Obj $get -Name $hn)
                        $verified = (-not $present)
                        $method = "web_response_head.json/web_response_get.json"
                        $note = "$hn present=$present"
                    } elseif ($t -like "web.info_disclosure.header.*" -and $title -match '^Info Disclosure:\\s*(.+)$') {
                        $hn2 = $Matches[1].Trim()
                        $present2 = (Header-PresentLocal -Obj $head -Name $hn2) -or (Header-PresentLocal -Obj $get -Name $hn2)
                        $verified = ($present2)
                        $method = "web_response_head.json/web_response_get.json"
                        $note = "$hn2 present=$present2"
                    } else {
                        $verified = $false
                        $method = "Not verified"
                        $note = "No verifier implemented for type='$t'"
                    }
                }
            }
        } catch {
            $verified = $false
            $method = "Verifier error"
            $note = $_.Exception.Message
        }

        $res.Add([PSCustomObject]@{
            Title = $title
            Type = $t
            Verified = [bool]$verified
            Method = $method
            Notes = $note
        })
    }

    return $res
}
function Add-Section {
    param([string]$Title,[string]$Html)
    $script:htmlSections.Add([PSCustomObject]@{Title=$Title;Html=$Html})
}

function Set-Phase {
    param([string]$Name)
    if ($Name) { $script:CurrentPhase = $Name }
}

function Add-ScanIssue {
    param(
        [string]$Operation,
        [string]$Message,
        [string]$Phase = ""
    )
    if (-not $Operation) { $Operation = "Unspecified" }
    if (-not $Message) { $Message = "Unknown error" }
    if (-not $Phase) { $Phase = if ($script:CurrentPhase) { $script:CurrentPhase } else { "General" } }

    $normMessage = ($Message -replace '\s+', ' ').Trim()
    if ($normMessage.Length -gt 180) { $normMessage = $normMessage.Substring(0,177) + "..." }
    $key = "$Phase|$Operation|$normMessage"

    if ($script:scanIssueMap.ContainsKey($key)) {
        $script:scanIssueMap[$key].Count++
    } else {
        $script:scanIssueMap[$key] = [PSCustomObject]@{
            Phase = $Phase
            Operation = $Operation
            Message = $normMessage
            Count = 1
        }
    }
}

function Set-Coverage {
    param([string]$Area,[string]$Status,[string]$Notes="")
    if (-not $Area) { return }
    $script:coverageMap[$Area] = [PSCustomObject]@{
        Area = $Area
        Status = $Status
        Notes = $Notes
    }
}

function Resolve-ConfigPath {
    param([string]$PathValue)
    if (-not $PathValue) { return "" }
    try {
        if ([System.IO.Path]::IsPathRooted($PathValue)) { return [string]$PathValue }
    } catch { }
    try {
        if ($PSScriptRoot) { return (Join-Path $PSScriptRoot $PathValue) }
    } catch { }
    return [string]$PathValue
}

function Read-JsonFileSafe {
    param([string]$Path)
    if (-not $Path) { return $null }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $txt = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
        if (-not $txt) { return $null }
        return ($txt | ConvertFrom-Json -Depth 64 -ErrorAction Stop)
    } catch {
        Add-ScanIssue -Operation "Config JSON parse" -Message ("{0}: {1}" -f $Path, $_.Exception.Message) -Phase "Initialization"
        return $null
    }
}

function ConvertTo-HashtableDeep {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in $InputObject.Keys) { $h[[string]$k] = ConvertTo-HashtableDeep -InputObject $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [pscustomobject]) {
        $h2 = @{}
        foreach ($p in $InputObject.PSObject.Properties) { $h2[[string]$p.Name] = ConvertTo-HashtableDeep -InputObject $p.Value }
        return $h2
    }
    if (($InputObject -is [System.Collections.IEnumerable]) -and -not ($InputObject -is [string])) {
        $arr = @()
        foreach ($x in $InputObject) { $arr += ,(ConvertTo-HashtableDeep -InputObject $x) }
        return $arr
    }
    return $InputObject
}

function Merge-HashtableShallow {
    param(
        [hashtable]$Base,
        [hashtable]$Override
    )
    if (-not $Base) { $Base = @{} }
    if (-not $Override) { return $Base }
    foreach ($k in $Override.Keys) {
        $kk = [string]$k
        $v = $Override[$k]
        if ($Base.ContainsKey($kk) -and ($Base[$kk] -is [hashtable]) -and ($v -is [hashtable])) {
            $b2 = @{}
            foreach ($bk in $Base[$kk].Keys) { $b2[[string]$bk] = $Base[$kk][$bk] }
            foreach ($ok in $v.Keys) { $b2[[string]$ok] = $v[$ok] }
            $Base[$kk] = $b2
        } else {
            $Base[$kk] = $v
        }
    }
    return $Base
}

function Initialize-OptionalConfigs {
    # Customer profile
    try {
        $cpPath = ""
        if ($CustomerProfileFile) { $cpPath = Resolve-ConfigPath -PathValue $CustomerProfileFile }
        else {
            $candidate = Resolve-ConfigPath -PathValue "customer_profile.json"
            if (Test-Path -LiteralPath $candidate) { $cpPath = $candidate }
        }
        if ($cpPath) {
            $cpObj = Read-JsonFileSafe -Path $cpPath
            if ($cpObj) {
                $script:CustomerProfile = ConvertTo-HashtableDeep -InputObject $cpObj
                Log-Info ("Customer profile loaded: {0}" -f $cpPath)
            }
        }
    } catch { }

    # Policy exceptions
    try {
        $polPath = ""
        if ($PolicyFile) { $polPath = Resolve-ConfigPath -PathValue $PolicyFile }
        else {
            $candidate2 = Resolve-ConfigPath -PathValue "policy_exceptions.json"
            if (Test-Path -LiteralPath $candidate2) { $polPath = $candidate2 }
        }
        if ($polPath) {
            $polObj = Read-JsonFileSafe -Path $polPath
            if ($polObj) {
                $script:PolicyConfig = ConvertTo-HashtableDeep -InputObject $polObj
                Log-Info ("Policy exceptions loaded: {0}" -f $polPath)
            }
        }
    } catch { }

    # Finding catalog overrides
    try {
        $fcPath = ""
        if ($FindingCatalogFile) { $fcPath = Resolve-ConfigPath -PathValue $FindingCatalogFile }
        else {
            $candidate3 = Resolve-ConfigPath -PathValue "finding_catalog_overrides.json"
            if (Test-Path -LiteralPath $candidate3) { $fcPath = $candidate3 }
        }
        if ($fcPath) {
            $fcObj = Read-JsonFileSafe -Path $fcPath
            if ($fcObj) {
                $script:FindingCatalogOverride = ConvertTo-HashtableDeep -InputObject $fcObj
                Log-Info ("Finding catalog overrides loaded: {0}" -f $fcPath)
            }
        }
    } catch { }
}

# Load optional external configs (customer profile, policy exceptions, catalog overrides).
try { Initialize-OptionalConfigs } catch { }

function Test-PolicyRuleMatch {
    param(
        [PSCustomObject]$Finding,
        [hashtable]$Rule
    )
    if (-not $Finding -or -not $Rule) { return $false }
    $m = @{}
    try { if ($Rule.ContainsKey("match")) { $m = $Rule["match"] } } catch { $m = @{} }
    if (-not $m) { $m = @{} }
    if (-not ($m -is [hashtable])) { try { $m = ConvertTo-HashtableDeep -InputObject $m } catch { $m = @{} } }

    try {
        if ($m.ContainsKey("type")) {
            $ft = ""; try { $ft = [string]$Finding.Type } catch { $ft = "" }
            if ($ft -ne [string]$m["type"]) { return $false }
        }
        if ($m.ContainsKey("risk")) {
            $fr = ""; try { $fr = [string]$Finding.Risk } catch { $fr = "" }
            if ($fr -ne [string]$m["risk"]) { return $false }
        }
        if ($m.ContainsKey("title_regex")) {
            $t = ""; try { $t = [string]$Finding.Title } catch { $t = "" }
            if ($t -notmatch [string]$m["title_regex"]) { return $false }
        }
        if ($m.ContainsKey("phase_regex")) {
            $ph = ""; try { $ph = [string]$Finding.Phase } catch { $ph = "" }
            if ($ph -notmatch [string]$m["phase_regex"]) { return $false }
        }
        if ($m.ContainsKey("evidence_contains")) {
            $needle = [string]$m["evidence_contains"]
            $ev = @(); try { $ev = @($Finding.Evidence | ForEach-Object { [string]$_ }) } catch { $ev = @() }
            if (-not (($ev -join " ") -match [regex]::Escape($needle))) { return $false }
        }
    } catch {
        return $false
    }
    return $true
}

function Apply-PolicyRules {
    param([Parameter(Mandatory=$true)]$Findings)
    if (-not $script:PolicyConfig) { return }
    $rules = @()
    try { if ($script:PolicyConfig.ContainsKey("rules")) { $rules = @($script:PolicyConfig["rules"]) } } catch { $rules = @() }
    if ($rules.Count -eq 0) { return }

    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        foreach ($rObj in $rules) {
            $r = $rObj
            if (-not ($r -is [hashtable])) { $r = ConvertTo-HashtableDeep -InputObject $rObj }
            if (-not $r) { continue }
            if (-not (Test-PolicyRuleMatch -Finding $f -Rule $r)) { continue }

            $action = "accept"
            try { if ($r.ContainsKey("action") -and $r["action"]) { $action = ([string]$r["action"]).ToLowerInvariant() } } catch { $action = "accept" }
            $ruleId = ""; $reason = ""; $exp = ""
            try { if ($r.ContainsKey("id")) { $ruleId = [string]$r["id"] } } catch { }
            try { if ($r.ContainsKey("reason")) { $reason = [string]$r["reason"] } } catch { }
            try { if ($r.ContainsKey("expires")) { $exp = [string]$r["expires"] } } catch { }

            try { $f | Add-Member -NotePropertyName PolicyRuleId -NotePropertyValue $ruleId -Force } catch { }
            try { $f | Add-Member -NotePropertyName PolicyReason -NotePropertyValue $reason -Force } catch { }
            try { $f | Add-Member -NotePropertyName PolicyExpires -NotePropertyValue $exp -Force } catch { }
            try { $f | Add-Member -NotePropertyName PolicyAction -NotePropertyValue $action -Force } catch { }

            if ($action -in @("accept","accepted","suppress","suppressed")) {
                $disp = if ($action -like "suppress*") { "Suppressed" } else { "Accepted Risk" }
                try { $f | Add-Member -NotePropertyName Suppressed -NotePropertyValue $true -Force } catch { }
                try { $f | Add-Member -NotePropertyName Disposition -NotePropertyValue $disp -Force } catch { }
            }
            break
        }
    }
}

function Get-EvidenceStrength {
    param([PSCustomObject]$Finding)
    $conf = ""; try { $conf = [string]$Finding.Confidence } catch { $conf = "" }
    $evCount = 0
    try { $evCount = @($Finding.Evidence | Where-Object { $_ }).Count } catch { $evCount = 0 }
    $detailLen = 0
    try { if ($Finding.Detail) { $detailLen = ([string]$Finding.Detail).Length } } catch { $detailLen = 0 }
    if ($conf -eq "High" -and ($evCount -ge 1 -or $detailLen -ge 40)) { return "Strong" }
    if ($conf -eq "Medium" -or $evCount -ge 1 -or $detailLen -ge 20) { return "Moderate" }
    return "Weak"
}

function Get-FindingKey {
    param([PSCustomObject]$Finding)
    if (-not $Finding) { return "" }
    $t = ""; $ty = ""
    try { $t = ([string]$Finding.Title).Trim().ToLowerInvariant() } catch { $t = "" }
    try { $ty = ([string]$Finding.Type).Trim().ToLowerInvariant() } catch { $ty = "" }
    if ($ty) { return "$ty|$t" }
    return $t
}

function Compare-FindingSets {
    param(
        [Parameter(Mandatory=$true)]$CurrentFindings,
        [Parameter(Mandatory=$true)]$PreviousFindings
    )
    $curMap = @{}
    $prevMap = @{}
    foreach ($f in @($CurrentFindings)) {
        $k = Get-FindingKey -Finding $f
        if (-not $k) { continue }
        if (-not $curMap.ContainsKey($k)) { $curMap[$k] = $f }
    }
    foreach ($f in @($PreviousFindings)) {
        $k = Get-FindingKey -Finding $f
        if (-not $k) { continue }
        if (-not $prevMap.ContainsKey($k)) { $prevMap[$k] = $f }
    }
    $newKeys = @($curMap.Keys | Where-Object { -not $prevMap.ContainsKey($_) } | Sort-Object)
    $resolvedKeys = @($prevMap.Keys | Where-Object { -not $curMap.ContainsKey($_) } | Sort-Object)
    $unchangedKeys = @($curMap.Keys | Where-Object { $prevMap.ContainsKey($_) } | Sort-Object)
    return [PSCustomObject]@{
        New = @($newKeys | ForEach-Object { $curMap[$_] })
        Resolved = @($resolvedKeys | ForEach-Object { $prevMap[$_] })
        Unchanged = @($unchangedKeys | ForEach-Object { $curMap[$_] })
        NewCount = $newKeys.Count
        ResolvedCount = $resolvedKeys.Count
        UnchangedCount = $unchangedKeys.Count
    }
}

function Find-PreviousArtifactsDir {
    param(
        [string]$CurrentArtifactsDir,
        [string]$Domain
    )
    if (-not $CurrentArtifactsDir -or -not $Domain) { return "" }
    try {
        $parent = Split-Path -Parent $CurrentArtifactsDir
        if (-not $parent -or -not (Test-Path $parent)) { return "" }
        $safeDom = ($Domain -replace '[^A-Za-z0-9.-]','_')
        $dirs = Get-ChildItem -Path $parent -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like ("Artifacts_{0}_*" -f $safeDom) -and $_.FullName -ne $CurrentArtifactsDir } |
            Sort-Object LastWriteTime -Descending
        foreach ($d in $dirs) {
            $fp = Join-Path $d.FullName "findings.json"
            if (Test-Path $fp) { return [string]$d.FullName }
        }
    } catch { }
    return ""
}

function Get-ProfileValue {
    param(
        [string[]]$Keys,
        [string]$Default = ""
    )
    if (-not $script:CustomerProfile) { return $Default }
    foreach ($k in @($Keys | Where-Object { $_ })) {
        try {
            if ($k -match '\.') {
                $cur = $script:CustomerProfile
                $ok = $true
                foreach ($part in ($k -split '\.')) {
                    if (-not $cur) { $ok = $false; break }
                    if ($cur -is [hashtable] -and $cur.ContainsKey($part)) {
                        $cur = $cur[$part]
                    } else {
                        $ok = $false
                        break
                    }
                }
                if ($ok -and $cur) { return [string]$cur }
            } else {
                if ($script:CustomerProfile.ContainsKey($k) -and $script:CustomerProfile[$k]) { return [string]$script:CustomerProfile[$k] }
            }
        } catch { }
    }
    return $Default
}

function Get-ProfileColor {
    param(
        [string[]]$Keys,
        [string]$Default
    )
    $v = ""
    try { $v = Get-ProfileValue -Keys $Keys -Default "" } catch { $v = "" }
    if ($v -and $v -match '^#[0-9A-Fa-f]{6}$') { return $v }
    return $Default
}

function Read-FindingsFromArtifact {
    param([string]$FindingsJsonPath)
    if (-not $FindingsJsonPath -or -not (Test-Path -LiteralPath $FindingsJsonPath)) { return @() }
    try {
        $txt = Get-Content -LiteralPath $FindingsJsonPath -Raw -ErrorAction SilentlyContinue
        if (-not $txt) { return @() }
        $obj = $txt | ConvertFrom-Json -ErrorAction Stop
        return @($obj)
    } catch { return @() }
}

function Convert-FindingsToCsvText {
    param(
        [Parameter(Mandatory=$true)]$Findings,
        [string]$RunId = "",
        [string]$Domain = "",
        [string]$TargetUrl = ""
    )
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $ev = ""
        try { $ev = (@($f.Evidence | Where-Object { $_ } | ForEach-Object { [string]$_ }) -join ";") } catch { $ev = "" }
        $rows.Add([PSCustomObject]@{
            RunId = $RunId
            Domain = $Domain
            TargetUrl = $TargetUrl
            Risk = [string]$f.Risk
            Title = [string]$f.Title
            Type = [string]$f.Type
            Disposition = [string]$f.Disposition
            Suppressed = [bool]$f.Suppressed
            Owner = [string]$f.Owner
            Effort = [string]$f.Effort
            Confidence = [string]$f.Confidence
            EvidenceStrength = [string]$f.EvidenceStrength
            Phase = [string]$f.Phase
            Recommendation = [string]$f.Rec
            PlainEnglish = [string]$f.PlainEnglish
            Impact = [string]$f.Impact
            Retest = [string]$f.Retest
            Evidence = $ev
            Detail = [string]$f.Detail
        })
    }
    if ($rows.Count -eq 0) {
        return "RunId,Domain,TargetUrl,Risk,Title,Type,Disposition,Suppressed,Owner,Effort,Confidence,EvidenceStrength,Phase,Recommendation,PlainEnglish,Impact,Retest,Evidence,Detail"
    }
    return (($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n")
}

function Convert-FindingsToSarifObject {
    param(
        [Parameter(Mandatory=$true)]$Findings,
        [string]$TargetUrl = "",
        [string]$ToolVersion = "9.0"
    )
    $results = [System.Collections.Generic.List[object]]::new()
    $ruleSet = @{}
    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $ruleId = ""
        try { $ruleId = [string]$f.Type } catch { $ruleId = "" }
        if (-not $ruleId) {
            try { $ruleId = ("custom." + (([string]$f.Title -replace '[^A-Za-z0-9]+','_').Trim('_').ToLowerInvariant())) } catch { $ruleId = "custom.finding" }
        }
        if (-not $ruleSet.ContainsKey($ruleId)) {
            $ruleSet[$ruleId] = [PSCustomObject]@{
                id = $ruleId
                shortDescription = [PSCustomObject]@{ text = [string]$f.Title }
                fullDescription = [PSCustomObject]@{ text = [string]$f.Rec }
                properties = [PSCustomObject]@{
                    risk = [string]$f.Risk
                    owner = [string]$f.Owner
                }
            }
        }
        $level = "note"
        switch ([string]$f.Risk) {
            "Critical" { $level = "error" }
            "High"     { $level = "error" }
            "Medium"   { $level = "warning" }
            "Low"      { $level = "note" }
            default    { $level = "note" }
        }
        $loc = $null
        if ($TargetUrl) {
            $loc = @(
                [PSCustomObject]@{
                    physicalLocation = [PSCustomObject]@{
                        artifactLocation = [PSCustomObject]@{ uri = $TargetUrl }
                    }
                }
            )
        }
        $results.Add([PSCustomObject]@{
            ruleId = $ruleId
            level = $level
            message = [PSCustomObject]@{ text = [string]$f.Title }
            locations = $loc
            properties = [PSCustomObject]@{
                risk = [string]$f.Risk
                confidence = [string]$f.Confidence
                evidenceStrength = [string]$f.EvidenceStrength
                phase = [string]$f.Phase
                disposition = [string]$f.Disposition
                suppressed = [bool]$f.Suppressed
                owner = [string]$f.Owner
                effort = [string]$f.Effort
                recommendation = [string]$f.Rec
            }
        })
    }
    $rules = @($ruleSet.Values | Sort-Object id)
    return [PSCustomObject]@{
        version = "2.1.0"
        '$schema' = "https://json.schemastore.org/sarif-2.1.0.json"
        runs = @(
            [PSCustomObject]@{
                tool = [PSCustomObject]@{
                    driver = [PSCustomObject]@{
                        name = "Blue Team Assessment Tool"
                        informationUri = "https://localhost/blue-team-assessment"
                        version = $ToolVersion
                        rules = $rules
                    }
                }
                results = @($results)
            }
        )
    }
}

function Build-ArtifactManifest {
    param(
        [Parameter(Mandatory=$true)][string]$ArtifactsRoot,
        [string]$RunId = "",
        [string]$ToolVersion = "9.0"
    )
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    try {
        $files = Get-ChildItem -Path $ArtifactsRoot -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne "artifact_manifest.json" } |
            Sort-Object Name
        foreach ($f in $files) {
            $sha = ""
            try { $sha = Get-FileSha256Hex -Path $f.FullName } catch { $sha = "" }
            $rows.Add([PSCustomObject]@{
                Name = [string]$f.Name
                RelativePath = [string]$f.Name
                Bytes = [int64]$f.Length
                LastWriteTimeUtc = $f.LastWriteTimeUtc.ToString("o")
                Sha256 = $sha
            })
        }
    } catch { }
    return [PSCustomObject]@{
        ToolVersion = $ToolVersion
        RunId = $RunId
        GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
        FileCount = @($rows).Count
        Files = @($rows)
    }
}

# ── HTTP helpers (proxy, retry, rate limiting) ────────────────
function Wait-MinHttpInterval {
    if (-not $script:MinRequestIntervalMs -or $script:MinRequestIntervalMs -le 0) { return }
    try {
        $delta = (Get-Date) - $script:LastHttpRequestAt
        $need = $script:MinRequestIntervalMs - [int]$delta.TotalMilliseconds
        if ($need -gt 0) { Start-Sleep -Milliseconds $need }
    } catch { }
}

function Invoke-WebRequestSafe {
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [string]$Method = "GET",
        [int]$TimeoutSec = 10,
        [hashtable]$Headers = $null
    )
    $attempts = [Math]::Max(1, ($script:HttpMaxRetries + 1))
    for ($a = 1; $a -le $attempts; $a++) {
        try {
            Wait-MinHttpInterval
            $h = @{}
            $h["User-Agent"] = $script:HttpUserAgent
            if ($Headers) { foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] } }

            $params = @{
                Uri = $Uri
                Method = $Method
                UseBasicParsing = $true
                TimeoutSec = $TimeoutSec
                Headers = $h
                ErrorAction = "Stop"
            }
            if ($script:HttpProxyUrl) { $params["Proxy"] = $script:HttpProxyUrl }

            $resp = Invoke-WebRequest @params
            $script:LastHttpRequestAt = Get-Date
            return $resp
        } catch {
            $script:LastHttpRequestAt = Get-Date
            $sc = Get-ExceptionStatusCode $_
            $retryable = $false
            if ($null -ne $sc -and ($sc -in @(408, 425, 429, 500, 502, 503, 504))) { $retryable = $true }
            if (-not $retryable -or $a -ge $attempts) { throw }
            Start-Sleep -Milliseconds (250 * $a)
        }
    }
}

function Invoke-RestMethodSafe {
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [int]$TimeoutSec = 15,
        [hashtable]$Headers = $null
    )
    $attempts = [Math]::Max(1, ($script:HttpMaxRetries + 1))
    for ($a = 1; $a -le $attempts; $a++) {
        try {
            Wait-MinHttpInterval
            $h = @{}
            $h["User-Agent"] = $script:HttpUserAgent
            if ($Headers) { foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] } }

            $params = @{
                Uri = $Uri
                TimeoutSec = $TimeoutSec
                Headers = $h
                ErrorAction = "Stop"
            }
            if ($script:HttpProxyUrl) { $params["Proxy"] = $script:HttpProxyUrl }

            $resp = Invoke-RestMethod @params
            $script:LastHttpRequestAt = Get-Date
            return $resp
        } catch {
            $script:LastHttpRequestAt = Get-Date
            $sc = Get-ExceptionStatusCode $_
            $retryable = $false
            if ($null -ne $sc -and ($sc -in @(408, 425, 429, 500, 502, 503, 504))) { $retryable = $true }
            if (-not $retryable -or $a -ge $attempts) { throw }
            Start-Sleep -Milliseconds (250 * $a)
        }
    }
}

# ── HTML helpers ──────────────────────────────────────────────
function EH { param([string]$t); $t -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' }

function hBadge {
    param([string]$text,[string]$cls)
    "<span class='b b-$cls'>$text</span>"
}

function Try-ResolveHost {
    param([string]$HostName)
    if (-not $HostName) { return $false }
    try {
        $a = Resolve-DnsName -Name $HostName -Type A -ErrorAction Stop
        if ($a) { return $true }
    } catch { }
    try {
        $aaaa = Resolve-DnsName -Name $HostName -Type AAAA -ErrorAction Stop
        if ($aaaa) { return $true }
    } catch { }
    try {
        $c = Resolve-DnsName -Name $HostName -Type CNAME -ErrorAction Stop
        if ($c) { return $true }
    } catch { }
    return $false
}

function Get-TlsSanDnsNames {
    param(
        [string]$HostName,
        [int]$Port = 443,
        [int]$TimeoutSec = 8
    )
    $names = [System.Collections.Generic.List[string]]::new()
    if (-not $HostName) { return @() }

    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutSec * 1000, $false)) {
            try { $client.Close() } catch { }
            return @()
        }
        $client.EndConnect($iar) | Out-Null

        $ssl = New-Object System.Net.Security.SslStream(
            $client.GetStream(),
            $false,
            { param($sender, $certificate, $chain, $sslPolicyErrors) return $true }
        )
        $ssl.ReadTimeout = $TimeoutSec * 1000
        $ssl.WriteTimeout = $TimeoutSec * 1000
        $ssl.AuthenticateAsClient($HostName)

        if ($ssl.RemoteCertificate) {
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
            if ($cert.Subject) {
                $m = [regex]::Match($cert.Subject, "CN=([^,]+)")
                if ($m.Success) { $names.Add($m.Groups[1].Value.Trim()) }
            }

            foreach ($ext in $cert.Extensions) {
                if ($ext.Oid -and $ext.Oid.Value -eq "2.5.29.17") {
                    $txt = $ext.Format($true)
                    foreach ($line in ($txt -split "`r?`n")) {
                        $mm = [regex]::Match($line, "DNS Name=(.+)$")
                        if ($mm.Success) { $names.Add($mm.Groups[1].Value.Trim()) }
                    }
                }
            }
        }
        try { $ssl.Close() } catch { }
        try { $client.Close() } catch { }
    } catch {
        Add-ScanIssue -Operation "TLS SAN extraction" -Message $_.Exception.Message
    }

    # Only keep same-apex names; the caller will filter further.
    ($names | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-TlsCertDetails {
    param(
        [string]$HostName,
        [int]$Port = 443,
        [int]$TimeoutSec = 8
    )
    if (-not $HostName) { return $null }
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutSec * 1000, $false)) {
            try { $client.Close() } catch {}
            return $null
        }
        $client.EndConnect($iar) | Out-Null
        $ssl = New-Object System.Net.Security.SslStream(
            $client.GetStream(),
            $false,
            { param($s,$c,$ch,$e) return $true }
        )
        $ssl.ReadTimeout  = $TimeoutSec * 1000
        $ssl.WriteTimeout = $TimeoutSec * 1000
        $ssl.AuthenticateAsClient($HostName)
        if (-not $ssl.RemoteCertificate) {
            try { $ssl.Close() } catch {}
            try { $client.Close() } catch {}
            return $null
        }
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        try { $ssl.Close() } catch {}
        try { $client.Close() } catch {}
        return $cert
    } catch {
        return $null
    }
}

function hTable {
    param([string[]]$heads,[object[][]]$rows,[string]$cls="")
    $h = "<tr>" + ($heads|%{"<th>$_</th>"}) -join "" + "</tr>"
    $r = ($rows|%{ $row=$_; "<tr>"+($row|%{"<td>$_</td>"}) -join ""+"</tr>" }) -join ""
    "<table class='$cls'>$h$r</table>"
}
function hList  { param([string[]]$items); "<ul>"+($items|%{"<li>$_</li>"}) -join ""+"</ul>" }
function hPre   { param([string]$code);    "<pre>$(EH $code)</pre>" }
function hAlert { param([string]$msg,[string]$t="info"); "<div class='alert a-$t'>$msg</div>" }
function hPass  { param([string]$m); "<div class='check-pass'>&#10003; $m</div>" }
function hFail  { param([string]$m); "<div class='check-fail'>&#10007; $m</div>" }
function hWarn  { param([string]$m); "<div class='check-warn'>&#9651; $m</div>" }
function hInfo  { param([string]$m); "<div class='check-info'>&#9432; $m</div>" }

function To-OneLine {
    param(
        $Value,
        [int]$MaxLen = 160
    )
    if ($null -eq $Value) { return "" }
    $s = ""
    try {
        if ($Value -is [System.Array]) {
            $s = (($Value | ForEach-Object { [string]$_ }) -join " ")
        } else {
            $s = [string]$Value
        }
    } catch {
        $s = ""
    }
    $s = ($s -replace '\s+', ' ').Trim()
    if ($MaxLen -gt 0 -and $s.Length -gt $MaxLen) { $s = $s.Substring(0,$MaxLen) }
    return $s
}

function Normalize-TargetUrlInput {
    param([string]$Url)
    $u = [string]$Url
    if (-not $u) { return $u }
    $u = $u.Trim()
    if (-not $u) { return $u }

    # Common operator typo: duplicated scheme prefix (for example: https://https://example.com).
    for ($i = 0; $i -lt 4; $i++) {
        if ($u -match '^(?<outer>https?)://(?<inner>https?://.+)$') {
            $inner = [string]$Matches["inner"]
            $inner = ($inner -replace '^(https?://)+','')
            $u = ("{0}://{1}" -f $Matches["outer"], $inner)
        } else {
            break
        }
    }

    # If no scheme was provided, default to HTTPS for safety.
    if ($u -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
        $u = "https://$u"
    }

    return $u
}

function Safe-FileName {
    param([string]$Name)
    if (-not $Name) { return "artifact.txt" }
    ($Name -replace '[^A-Za-z0-9._-]','_')
}

function Write-TextUtf8NoBom {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [string]$Content = ""
    )
    try {
        $enc = New-Object System.Text.UTF8Encoding($false) # no BOM
        [System.IO.File]::WriteAllText($Path, $Content, $enc)
    } catch {
        throw
    }
}

function Write-ArtifactText {
    param(
        [string]$FileName,
        [string]$Content
    )
    if (-not $script:SaveArtifactsEnabled) { return }
    if (-not $script:ArtifactsRoot) { return }
    try {
        $fn = Safe-FileName $FileName
        $path = Join-Path $script:ArtifactsRoot $fn
        Write-TextUtf8NoBom -Path $path -Content $Content
    } catch {
        Add-ScanIssue -Operation "Artifacts write ($FileName)" -Message $_.Exception.Message
    }
}

function Write-ArtifactJson {
    param(
        [string]$FileName,
        $Object,
        [int]$Depth = 8
    )
    if (-not $script:SaveArtifactsEnabled) { return }
    if (-not $script:ArtifactsRoot) { return }
    try {
        $fn = Safe-FileName $FileName
        $path = Join-Path $script:ArtifactsRoot $fn
        if ($null -eq $Object) {
            Write-TextUtf8NoBom -Path $path -Content "null"
            return
        }
        # ConvertTo-Json emits nothing for some empty collections; force [] for clarity.
        if (($Object -is [System.Collections.IEnumerable]) -and -not ($Object -is [string])) {
            $arr = @($Object)
            if ($arr.Count -eq 0) {
                Write-TextUtf8NoBom -Path $path -Content "[]"
                return
            }
        }
        $json = ($Object | ConvertTo-Json -Depth $Depth)
        Write-TextUtf8NoBom -Path $path -Content $json
    } catch {
        Add-ScanIssue -Operation "Artifacts write ($FileName)" -Message $_.Exception.Message
    }
}

function Get-FileSha256Hex {
    param([string]$Path)
    if (-not $Path) { return "" }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return "" }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $fs = [System.IO.File]::OpenRead($Path)
            try {
                $hash = $sha.ComputeHash($fs)
                return ([System.BitConverter]::ToString($hash) -replace '-','')
            } finally {
                try { $fs.Dispose() } catch { }
            }
        } finally {
            try { $sha.Dispose() } catch { }
        }
    } catch { return "" }
}

function Redact-SetCookieValue {
    param([string]$SetCookieLine)
    if (-not $SetCookieLine) { return "" }
    $s = [string]$SetCookieLine
    $parts = @($s -split ';')
    if ($parts.Count -lt 1) { return "<redacted>" }
    $nv = ([string]$parts[0]).Trim()
    $name = $nv
    try {
        if ($nv -match '^\s*([^=\s;]+)\s*=') { $name = $Matches[1] }
        else { $name = ($nv.Split('=')[0]).Trim() }
    } catch { }
    $attrs = @()
    if ($parts.Count -gt 1) {
        $attrs = @($parts[1..($parts.Count-1)] | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    }
    if ($attrs.Count -gt 0) { return ("{0}=<redacted>; {1}" -f $name, ($attrs -join '; ')) }
    return ("{0}=<redacted>" -f $name)
}

function Get-HeaderEvidenceMap {
    param($Headers)
    $out = [ordered]@{}
    if (-not $Headers) { return $out }
    try {
        $keys = $null
        try { $keys = $Headers.AllKeys } catch { $keys = $null }
        if (-not $keys) {
            try { $keys = @($Headers.Keys) } catch { $keys = $null }
        }
        if ($keys -and @($keys).Count -gt 0) {
            foreach ($k in $keys) {
                if (-not $k) { continue }
                if ($k -ieq "Set-Cookie") {
                    $raw = $null
                    try { $raw = $Headers[$k] } catch { $raw = $null }
                    $vals = @()
                    try { $vals = @($Headers.GetValues($k)) } catch { }
                    if ($vals.Count -eq 0 -and $null -ne $raw) {
                        if ($raw -is [string]) { $vals = @(([string]$raw) -split "`n") }
                        elseif ($raw -is [System.Collections.IEnumerable]) { $vals = @($raw | ForEach-Object { [string]$_ }) }
                        else { $vals = @([string]$raw) }
                    }
                    $out["Set-Cookie"] = @($vals | ForEach-Object { Redact-SetCookieValue -SetCookieLine ([string]$_) } | Where-Object { $_ })
                } else {
                    $v = ""
                    try { $v = [string]$Headers[$k] } catch { $v = "" }
                    $out[[string]$k] = $v
                }
            }
            return $out
        }
    } catch { }
    return $out
}

function Get-WebResponseEvidence {
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [string]$Method = "GET",
        [int]$TimeoutSec = 10,
        [hashtable]$Headers = $null
    )
    try {
        $r = Invoke-WebRequestSafe -Uri $Uri -Method $Method -TimeoutSec $TimeoutSec -Headers $Headers
        $finalUrl = ""
        try { $finalUrl = [string]$r.BaseResponse.ResponseUri.AbsoluteUri } catch { }
        $status = -1
        try { $status = [int]$r.StatusCode } catch { }
        $bodyLen = 0
        $title = ""
        try {
            $body = [string]$r.Content
            $bodyLen = $body.Length
            $title = Get-ResponseTitle $body
        } catch { }
        return [PSCustomObject]@{
            Url = $Uri
            FinalUrl = $finalUrl
            Method = $Method
            Status = $status
            Headers = (Get-HeaderEvidenceMap -Headers $r.Headers)
            BodyLength = $bodyLen
            Title = $title
            Error = ""
        }
    } catch {
        $sc = Get-ExceptionStatusCode $_
        $hdr = $null
        try { if ($_.Exception.Response) { $hdr = $_.Exception.Response.Headers } } catch { $hdr = $null }
        return [PSCustomObject]@{
            Url = $Uri
            FinalUrl = ""
            Method = $Method
            Status = $(if ($null -ne $sc) { [int]$sc } else { -1 })
            Headers = (Get-HeaderEvidenceMap -Headers $hdr)
            BodyLength = 0
            Title = ""
            Error = (To-OneLine -Value $_.Exception.Message -MaxLen 240)
        }
    }
}

function Get-ConservativeApexDomain {
    param(
        [Parameter(Mandatory=$true)][string]$TargetHost,
        [string]$ExplicitApex = ""
    )
    $h = $TargetHost.Trim().TrimEnd(".").ToLowerInvariant()
    if (-not $h) { return "" }

    if ($ExplicitApex) {
        $a = $ExplicitApex.Trim().TrimEnd(".").ToLowerInvariant()
        if ($a -and $a -ne $h) {
            if ($h -ne $a -and (-not $h.EndsWith("." + $a))) {
                throw "ApexDomain '$ExplicitApex' is not within the target host '$TargetHost'."
            }
            if ($a -notmatch '\.' -or $a.Length -lt 4) {
                throw "ApexDomain '$ExplicitApex' does not look like a valid registrable domain."
            }
        }
        return $(if ($a) { $a } else { $h })
    }

    $labels = $h -split '\.'
    if ($labels.Count -le 2) { return $h }

    # Conservative widening only for common ccTLD + second-level public suffix patterns (e.g., example.co.uk).
    $tld = $labels[$labels.Count - 1]
    $sld = $labels[$labels.Count - 2]
    $ccSld = @("co","com","net","org","gov","ac","edu")
    if ($tld.Length -eq 2 -and $ccSld -contains $sld -and $labels.Count -ge 3) {
        return (($labels[($labels.Count - 3)..($labels.Count - 1)]) -join ".")
    }

    # Default: do not guess; keep scope at the provided host to avoid over-broad sweeps on platform domains.
    return $h
}

function Test-SameApexScope {
    param(
        [Parameter(Mandatory=$true)][string]$HostName,
        [Parameter(Mandatory=$true)][string]$ApexDomain
    )
    $h = $HostName.Trim().TrimEnd(".").ToLowerInvariant()
    $a = $ApexDomain.Trim().TrimEnd(".").ToLowerInvariant()
    if (-not $h -or -not $a) { return $false }
    ($h -eq $a -or $h.EndsWith("." + $a))
}

function Test-IsPrivateIp {
    param([string]$Ip)
    if (-not $Ip) { return $false }
    $s = $Ip.Trim()
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$addr)) { return $false }

    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $addr.GetAddressBytes()
        $o1 = [int]$b[0]; $o2 = [int]$b[1]
        if ($o1 -eq 10) { return $true }
        if ($o1 -eq 127) { return $true }
        if ($o1 -eq 0) { return $true }
        if ($o1 -eq 169 -and $o2 -eq 254) { return $true }
        if ($o1 -eq 192 -and $o2 -eq 168) { return $true }
        if ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) { return $true }
        if ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) { return $true } # CGNAT
        return $false
    }

    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $bytes = $addr.GetAddressBytes()
        if ($addr.IsIPv6Loopback) { return $true } # ::1
        if (($bytes[0] -band 0xFE) -eq 0xFC) { return $true } # fc00::/7
        if ($bytes[0] -eq 0xFE -and (($bytes[1] -band 0xC0) -eq 0x80)) { return $true } # fe80::/10
        return $false
    }
    return $false
}

function Resolve-HostIPs {
    param([string]$HostName)
    $ips = [System.Collections.Generic.List[string]]::new()
    if (-not $HostName) { return @() }
    try {
        $a = Resolve-DnsName -Name $HostName -Type A -ErrorAction Stop
        foreach ($r in $a) { if ($r.IPAddress) { $ips.Add([string]$r.IPAddress) } }
    } catch { }
    try {
        $aaaa = Resolve-DnsName -Name $HostName -Type AAAA -ErrorAction Stop
        foreach ($r in $aaaa) { if ($r.IPAddress) { $ips.Add([string]$r.IPAddress) } }
    } catch { }
    return ($ips | Sort-Object -Unique)
}

function Try-ResolveDnsTxt {
    param([string]$Name)
    try {
        $recs = Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop
        $out = @()
        foreach ($r in $recs) {
            try {
                if ($r.Strings) { $out += @($r.Strings | ForEach-Object { [string]$_ }) }
            } catch { }
        }
        $out = @($out | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        return [PSCustomObject]@{ Ok=$true; Error=""; Records=$out }
    } catch {
        return [PSCustomObject]@{ Ok=$false; Error=$_.Exception.Message; Records=@() }
    }
}

function Try-ResolveDnsType {
    param([string]$Name,[string]$Type)
    try {
        $recs = Resolve-DnsName -Name $Name -Type $Type -ErrorAction Stop
        return [PSCustomObject]@{ Ok=$true; Error=""; Records=@($recs) }
    } catch {
        return [PSCustomObject]@{ Ok=$false; Error=$_.Exception.Message; Records=@() }
    }
}

function Invoke-WebRequestSafeNoRedirect {
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [string]$Method = "GET",
        [int]$TimeoutSec = 10,
        [hashtable]$Headers = $null
    )
    try {
        Wait-MinHttpInterval
        $h = @{}
        $h["User-Agent"] = $script:HttpUserAgent
        if ($Headers) { foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] } }

        $params = @{
            Uri = $Uri
            Method = $Method
            UseBasicParsing = $true
            TimeoutSec = $TimeoutSec
            Headers = $h
            MaximumRedirection = 0
            ErrorAction = "Stop"
        }
        if ($script:HttpProxyUrl) { $params["Proxy"] = $script:HttpProxyUrl }

        $resp = Invoke-WebRequest @params
        $script:LastHttpRequestAt = Get-Date
        return [PSCustomObject]@{
            Status = [int]$resp.StatusCode
            Headers = $resp.Headers
            Content = [string]$resp.Content
        }
    } catch {
        $script:LastHttpRequestAt = Get-Date
        $sc = Get-ExceptionStatusCode $_
        $hdr = $null
        try { if ($_.Exception.Response -and $_.Exception.Response.Headers) { $hdr = $_.Exception.Response.Headers } } catch { }
        return [PSCustomObject]@{
            Status = if ($null -ne $sc) { [int]$sc } else { -1 }
            Headers = $hdr
            Content = ""
        }
    }
}

function Get-RedirectChain {
    param(
        [Parameter(Mandatory=$true)][string]$StartUrl,
        [string]$ApexDomain,
        [int]$MaxHops = 6,
        [int]$TimeoutSec = 8,
        [hashtable]$Headers = $null
    )
    $hops = [System.Collections.Generic.List[PSCustomObject]]::new()
    $cur = $StartUrl
    for ($i=0; $i -lt $MaxHops; $i++) {
        $r = Invoke-WebRequestSafeNoRedirect -Uri $cur -Method "HEAD" -TimeoutSec $TimeoutSec -Headers $Headers
        $loc = $null
        try { if ($r.Headers) { $loc = $r.Headers["Location"] } } catch { $loc = $null }
        $hops.Add([PSCustomObject]@{ Url=$cur; Status=$r.Status; Location=$loc })
        if ($r.Status -notin @(301,302,303,307,308) -or -not $loc) { break }

        $next = $null
        try {
            $base = [Uri]$cur
            $next = ([Uri]::new($base, [string]$loc)).AbsoluteUri
        } catch { break }

        if ($ApexDomain) {
            try {
                $nh = ([Uri]$next).Host
                if (-not (Test-SameApexScope -HostName $nh -ApexDomain $ApexDomain)) {
                    $hops.Add([PSCustomObject]@{ Url="(stopped)"; Status=0; Location=("off-scope redirect to " + $nh) })
                    break
                }
            } catch { }
        }

        if ($next -eq $cur) { break }
        $cur = $next
    }
    return $hops
}

function Summarize-RedirectChain {
    param([System.Collections.Generic.List[PSCustomObject]]$Chain)
    if (-not $Chain -or $Chain.Count -eq 0) { return "" }
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($h in $Chain) {
        if ($h.Url -eq "(stopped)") {
            $parts.Add([string]$h.Location)
        } else {
            $u = ""
            try { $u = ([Uri]$h.Url).AbsoluteUri } catch { $u = [string]$h.Url }
            $parts.Add(("{0} {1}" -f $h.Status, $u))
        }
    }
    return ($parts -join " -> ")
}

function Get-CanonicalTarget {
    param(
        [Parameter(Mandatory=$true)][string]$StartUrl,
        [string]$ApexDomain = "",
        [int]$MaxHops = 6,
        [int]$TimeoutSec = 8
    )
    $chain = @()
    try {
        $chain = Get-RedirectChain -StartUrl $StartUrl -ApexDomain $ApexDomain -MaxHops $MaxHops -TimeoutSec $TimeoutSec -Headers $null
    } catch {
        Add-ScanIssue -Operation "Canonical URL" -Message $_.Exception.Message -Phase "Initialization"
        $chain = @([PSCustomObject]@{ Url=$StartUrl; Status=-1; Location=$null })
    }

    $final = $StartUrl
    $offScopeStop = $false
    try {
        $valid = @($chain | Where-Object { $_.Url -and $_.Url -ne "(stopped)" })
        if ($valid.Count -gt 0) { $final = [string]$valid[$valid.Count-1].Url }
        if (@($chain | Where-Object { $_.Url -eq "(stopped)" }).Count -gt 0) { $offScopeStop = $true }
    } catch { }

    # Avoid PowerShell automatic variable $Host (read-only) by not using $host/$Host as a local variable name.
    $finalHostName = ""
    $finalScheme = ""
    $finalOrigin = ""
    try {
        $u = [Uri]$final
        $finalHostName = $u.Host
        $finalScheme = $u.Scheme
        $finalOrigin = ("{0}://{1}" -f $u.Scheme, $u.Host)
    } catch { }

    return [PSCustomObject]@{
        StartUrl = $StartUrl
        FinalUrl = $final
        FinalHost = $finalHostName
        FinalScheme = $finalScheme
        FinalOrigin = $finalOrigin
        Chain = @($chain)
        OffScopeStop = [bool]$offScopeStop
        Summary = Summarize-RedirectChain -Chain $chain
    }
}

function Parse-HeaderDirectives {
    param([string]$HeaderValue)
    $dirs = @{}
    if (-not $HeaderValue) { return $dirs }
    foreach ($seg in ($HeaderValue -split ';')) {
        $s = ($seg -replace '\s+',' ').Trim()
        if (-not $s) { continue }
        $parts = $s.Split(' ',[System.StringSplitOptions]::RemoveEmptyEntries)
        if ($parts.Count -lt 1) { continue }
        $name = $parts[0].ToLowerInvariant()
        $vals = @()
        if ($parts.Count -gt 1) { $vals = @($parts[1..($parts.Count-1)] | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        if (-not $dirs.ContainsKey($name)) { $dirs[$name] = @() }
        $dirs[$name] = @($dirs[$name] + $vals)
    }
    return $dirs
}

function Analyze-CspHeader {
    param(
        [string]$CspValue,
        [string]$XfoValue = "",
        [switch]$ReportOnly
    )
    $finds = [System.Collections.Generic.List[PSCustomObject]]::new()
    if (-not $CspValue) { return $finds }

    $dirs = Parse-HeaderDirectives -HeaderValue $CspValue
    $scriptSrc = @()
    $styleSrc = @()
    if ($dirs.ContainsKey("script-src")) { $scriptSrc = @($dirs["script-src"]) }
    elseif ($dirs.ContainsKey("default-src")) { $scriptSrc = @($dirs["default-src"]) }
    if ($dirs.ContainsKey("style-src")) { $styleSrc = @($dirs["style-src"]) }

    $frameAnc = @()
    if ($dirs.ContainsKey("frame-ancestors")) { $frameAnc = @($dirs["frame-ancestors"]) }

    $hasNonceOrHash = $false
    if (($scriptSrc -join " ") -match "(?i)'nonce-|sha256-|sha384-|sha512-") { $hasNonceOrHash = $true }

    if (($scriptSrc -join " ") -match "(?i)'unsafe-eval'") {
        $finds.Add([PSCustomObject]@{ Risk="High"; Title="CSP Allows unsafe-eval"; Rec="Remove 'unsafe-eval' from script-src. Prefer nonces/hashes and avoid eval()-like constructs."; Evidence=$CspValue })
    }
    if (($scriptSrc -join " ") -match "(?i)'unsafe-inline'") {
        $risk = $(if ($hasNonceOrHash) { "Medium" } else { "High" })
        $finds.Add([PSCustomObject]@{ Risk=$risk; Title="CSP Allows unsafe-inline (scripts)"; Rec="Remove 'unsafe-inline' from script-src. Use nonces/hashes for inline scripts."; Evidence=$CspValue })
    }
    if (($styleSrc -join " ") -match "(?i)'unsafe-inline'") {
        $finds.Add([PSCustomObject]@{ Risk="Medium"; Title="CSP Allows unsafe-inline (styles)"; Rec="Avoid 'unsafe-inline' in style-src. Prefer nonces/hashes or external stylesheets."; Evidence=$CspValue })
    }
    if (($scriptSrc -join " ") -match "(?i)\b\*\b") {
        $finds.Add([PSCustomObject]@{ Risk="Medium"; Title="CSP Uses Wildcard Source (*)"; Rec="Avoid '*' in CSP sources. Restrict to exact domains and schemes."; Evidence=$CspValue })
    }
    if (-not $dirs.ContainsKey("default-src")) {
        $finds.Add([PSCustomObject]@{ Risk="Low"; Title="CSP Missing default-src"; Rec="Define a restrictive default-src (for example: default-src 'self')."; Evidence=$CspValue })
    }
    if (-not $dirs.ContainsKey("frame-ancestors")) {
        # If X-Frame-Options is also missing, clickjacking protection is likely absent.
        if (-not $XfoValue) {
            $finds.Add([PSCustomObject]@{ Risk="Medium"; Title="Clickjacking Protection Not Explicit (no frame-ancestors/XFO)"; Rec="Set CSP frame-ancestors 'none' (preferred) and/or X-Frame-Options DENY/SAMEORIGIN."; Evidence=$CspValue })
        } else {
            $finds.Add([PSCustomObject]@{ Risk="Low"; Title="CSP Missing frame-ancestors"; Rec="Prefer CSP frame-ancestors over X-Frame-Options for clickjacking control."; Evidence=$CspValue })
        }
    } elseif (($frameAnc -join " ") -match "(?i)\b\*\b") {
        $finds.Add([PSCustomObject]@{ Risk="Medium"; Title="CSP frame-ancestors is Wildcard"; Rec="Restrict frame-ancestors to 'none' or exact trusted origins only."; Evidence=$CspValue })
    }

    if ($ReportOnly) {
        $finds.Add([PSCustomObject]@{ Risk="Low"; Title="CSP is Report-Only"; Rec="Move Content-Security-Policy-Report-Only to enforcing Content-Security-Policy after validation."; Evidence=$CspValue })
    }

    return $finds
}

function Analyze-HstsHeader {
    param([string]$HstsValue)
    $finds = [System.Collections.Generic.List[PSCustomObject]]::new()
    if (-not $HstsValue) { return $finds }
    $maxAge = -1
    $hasInclude = $false
    $hasPreload = $false
    foreach ($seg in ($HstsValue -split ';')) {
        $s = ($seg -replace '\s+','').Trim()
        if (-not $s) { continue }
        if ($s -match '(?i)^max-age=(\d+)$') { try { $maxAge = [int]$Matches[1] } catch { } }
        if ($s -match '(?i)^includesubdomains$') { $hasInclude = $true }
        if ($s -match '(?i)^preload$') { $hasPreload = $true }
    }
    if ($maxAge -ge 0 -and $maxAge -lt 15552000) {
        $finds.Add([PSCustomObject]@{ Risk="Medium"; Title="HSTS max-age is Low"; Rec="Increase HSTS max-age (recommend at least 15552000 (180d), ideally 31536000 (365d))."; Evidence=$HstsValue })
    }
    if (-not $hasInclude) {
        $finds.Add([PSCustomObject]@{ Risk="Low"; Title="HSTS Missing includeSubDomains"; Rec="Add includeSubDomains if all subdomains are HTTPS-only and should be protected."; Evidence=$HstsValue })
    }
    if (-not $hasPreload -and $maxAge -ge 31536000 -and $hasInclude) {
        $finds.Add([PSCustomObject]@{ Risk="Low"; Title="HSTS Not Preload-Ready"; Rec="If appropriate, add 'preload' and submit to the HSTS preload list (only if you can commit long-term)."; Evidence=$HstsValue })
    }
    return $finds
}

function Test-CorsPolicy {
    param(
        [Parameter(Mandatory=$true)][string]$Url,
        [string]$ProbeOrigin = "https://evil.example",
        [int]$TimeoutSec = 10
    )
    $hdrs = @{ "Origin" = $ProbeOrigin }
    try {
        $r = Invoke-WebRequestSafe -Uri $Url -Method "GET" -TimeoutSec $TimeoutSec -Headers $hdrs
        $h = $r.Headers
        $acao = ""; $acac = ""; $vary = ""
        try { if ($h.ContainsKey("Access-Control-Allow-Origin")) { $acao = [string]($h["Access-Control-Allow-Origin"] -join ",") } } catch { }
        try { if ($h.ContainsKey("Access-Control-Allow-Credentials")) { $acac = [string]($h["Access-Control-Allow-Credentials"] -join ",") } } catch { }
        try { if ($h.ContainsKey("Vary")) { $vary = [string]($h["Vary"] -join ",") } } catch { }
        return [PSCustomObject]@{ Ok=$true; Status=[int]$r.StatusCode; ACAO=$acao; ACAC=$acac; Vary=$vary; Url=$Url; Origin=$ProbeOrigin }
    } catch {
        $sc = Get-ExceptionStatusCode $_
        return [PSCustomObject]@{ Ok=$false; Status=$(if ($null -ne $sc) { [int]$sc } else { -1 }); ACAO=""; ACAC=""; Vary=""; Url=$Url; Origin=$ProbeOrigin; Error=$_.Exception.Message }
    }
}

function Invoke-WslPreflight {
    param(
        [string]$TargetHost,
        [string]$Distro = ""
    )
    $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
    $o = [ordered]@{
        WslPresent = [bool]($wslCmd -ne $null)
        Distro = $Distro
        DistroList = @()
        NiktoPresent = $false
        DnsResolveOk = $false
        HttpsFetchOk = $false
        Fix = @()
    }
    if (-not $wslCmd) {
        $o.Fix += "Install/enable WSL and a Linux distro, then install Nikto inside WSL."
        $o.Fix += "Then rerun with: -WebAppTest -PreferWslNikto"
        return [PSCustomObject]$o
    }

    try {
        $dl = & $wslCmd.Source -l -q 2>$null
        if ($dl) {
            # Some environments return UTF-16-ish output with embedded NULs; strip them for readability.
            $o.DistroList = @(
                $dl |
                    ForEach-Object { (([string]$_) -replace "\0","").Trim() } |
                    Where-Object { $_ }
            )
        }
    } catch { }

    $wslArgsBase = @()
    if ($Distro) { $wslArgsBase += @("-d", $Distro) }

    try {
        $chk = & $wslCmd.Source @($wslArgsBase + @("-e","bash","-lc","command -v nikto >/dev/null 2>&1 && echo OK")) 2>$null
        if ([string]$chk -match "OK") { $o.NiktoPresent = $true }
    } catch { }

    if ($TargetHost) {
        try {
            $dns = & $wslCmd.Source @($wslArgsBase + @("-e","bash","-lc",("getent hosts {0} >/dev/null 2>&1 && echo OK || (nslookup {0} >/dev/null 2>&1 && echo OK)" -f $TargetHost))) 2>$null
            if ([string]$dns -match "OK") { $o.DnsResolveOk = $true }
        } catch { }

        try {
            $https = & $wslCmd.Source @($wslArgsBase + @("-e","bash","-lc",("curl -fsSIL --max-time 8 https://{0}/ >/dev/null 2>&1 && echo OK || (wget -q --spider --timeout=8 https://{0}/ 2>/dev/null && echo OK)" -f $TargetHost))) 2>$null
            if ([string]$https -match "OK") { $o.HttpsFetchOk = $true }
        } catch { }
    }

    $o.Fix += "Install Nikto in WSL: wsl -e bash -lc `"sudo apt-get update && sudo apt-get install -y nikto`""
    $o.Fix += "If you lost sudo access in WSL: wsl -u root (then reset password / add user to sudoers)."
    $o.Fix += "If no distros are installed: wsl --install -d Ubuntu (then rerun preflight)."
    $o.Fix += "If apt-get is behind a proxy: set Acquire::http::Proxy and Acquire::https::Proxy in /etc/apt/apt.conf.d/."
    $o.Fix += 'If WSL networking is flaky: add Acquire::ForceIPv4 "true"; then retry apt-get.'
    return [PSCustomObject]$o
}

function Get-NmapExePath {
    param([string]$Override = "")
    if ($Override) {
        try {
            if (Test-Path $Override) {
                try {
                    $it = Get-Item -LiteralPath $Override -ErrorAction SilentlyContinue
                    if ($it -and $it.PSIsContainer) {
                        $cand = Join-Path ([string]$Override) "nmap.exe"
                        if (Test-Path $cand) { return [string]$cand }
                    } else {
                        return [string]$Override
                    }
                } catch {
                    return [string]$Override
                }
            }
        } catch { }
        try {
            $ocmd = Get-Command $Override -ErrorAction SilentlyContinue
            if ($ocmd -and $ocmd.Source) { return [string]$ocmd.Source }
        } catch { }
        return ""
    }
    # Prefer PATH, then common install locations.
    try {
        $cmd = Get-Command nmap -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) { return [string]$cmd.Source }
    } catch { }

    foreach ($p in @(
        "C:\\Program Files (x86)\\Nmap\\nmap.exe",
        "C:\\Program Files\\Nmap\\nmap.exe",
        "C:\\ProgramData\\chocolatey\\bin\\nmap.exe"
    )) {
        try { if (Test-Path $p) { return $p } } catch { }
    }
    return ""
}

function Test-WslNiktoPresent {
    param([string]$Distro = "")
    $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wslCmd) { return $false }
    try {
        $wslArgs = @()
        if ($Distro) { $wslArgs += @("-d", $Distro) }
        $wslArgs += @("-e","bash","-lc","command -v nikto >/dev/null 2>&1 && echo OK")
        $o = & $wslCmd.Source @wslArgs 2>$null
        return ([string]$o -match "OK")
    } catch { return $false }
}

function Get-WslNiktoCommand {
    param([string]$Distro = "")
    $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wslCmd) { return $null }
    if (-not (Test-WslNiktoPresent -Distro $Distro)) { return $null }
    return [PSCustomObject]@{ Mode="wsl"; Command=$wslCmd.Source; Distro=$Distro }
}

function Get-NiktoCommand {
    $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue

    if ($PreferWslNikto) {
        $w = Get-WslNiktoCommand -Distro $WslDistro
        if ($w) { return $w }
    }

    $niktoCmd = Get-Command nikto -ErrorAction SilentlyContinue
    if ($niktoCmd) { return [PSCustomObject]@{ Mode="nikto"; Command=$niktoCmd.Source } }

    $perlCmd = Get-Command perl -ErrorAction SilentlyContinue
    $niktoPl = "C:\Tools\nikto\program\nikto.pl"

    if (-not $perlCmd) {
        $perlFallback = "C:\Strawberry\perl\bin\perl.exe"
        if (Test-Path $perlFallback) {
            $perlCmd = [PSCustomObject]@{ Source=$perlFallback }
        }
    }

    if ($perlCmd -and (Test-Path $niktoPl)) {
        return [PSCustomObject]@{ Mode="perl"; Perl=$perlCmd.Source; Script=$niktoPl }
    }

    $w2 = Get-WslNiktoCommand -Distro $WslDistro
    if ($w2) { return $w2 }

    return $null
}

function Invoke-NmapWithProgress {
    param(
        [string[]]$NmapArgs,
        [string]$Label = "Nmap",
        [int]$ProgressEverySec = 30,
        [int]$MaxRuntimeSec = 0
    )
    $tmp = Join-Path $env:TEMP ("bf_nmap_{0}.txt" -f ([Guid]::NewGuid().ToString("N")))
    $stdout = Join-Path $env:TEMP ("bf_nmap_{0}_out.txt" -f ([Guid]::NewGuid().ToString("N")))
    $stderr = Join-Path $env:TEMP ("bf_nmap_{0}_err.txt" -f ([Guid]::NewGuid().ToString("N")))
    $allArgs = @()
    if ($NmapArgs) { $allArgs += $NmapArgs }
    # Encourage periodic progress output for long scans (goes to stdout/stderr, not the -oN file).
    try {
        if ($ProgressEverySec -lt 5) { $ProgressEverySec = 5 }
        if ($allArgs -notcontains "--stats-every") {
            $allArgs = @("--stats-every", ("{0}s" -f $ProgressEverySec)) + $allArgs
        }
    } catch { }
    $allArgs += @("-oN", $tmp)
	    $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $timedOut = $false

	    $exe = $(if ($script:NmapExe) { $script:NmapExe } else { "nmap" })
	    $p = Start-Process -FilePath $exe -ArgumentList $allArgs -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
	    $lastCpu = -1.0
		    while (-not $p.HasExited) {
                if ($MaxRuntimeSec -gt 0 -and $sw.Elapsed.TotalSeconds -ge $MaxRuntimeSec) {
                    $timedOut = $true
                    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
                    Log-Warn ("{0} exceeded watchdog timeout ({1} min). Process was terminated." -f $Label, [Math]::Round(($MaxRuntimeSec/60.0),1))
                    break
                }
		        Start-Sleep -Seconds $ProgressEverySec
		        if ($p.HasExited) { break }
	        $kbTmp = 0
	        $kbStdout = 0
	        $kbStderr = 0
	        $cpu = $null
	        try { if (Test-Path $tmp) { $kbTmp = [Math]::Round(((Get-Item $tmp).Length / 1KB), 0) } } catch {}
	        try { if (Test-Path $stdout) { $kbStdout = [Math]::Round(((Get-Item $stdout).Length / 1KB), 0) } } catch {}
	        try { if (Test-Path $stderr) { $kbStderr = [Math]::Round(((Get-Item $stderr).Length / 1KB), 0) } } catch {}
	        try {
	            $gp = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
	            if ($gp) { $cpu = [double]$gp.CPU }
	        } catch {}
	        $cpuStr = ""
	        if ($null -ne $cpu) {
	            $cpuStr = (" cpu={0}s" -f ([Math]::Round($cpu,1)))
	            $lastCpu = $cpu
	        }
	        Log-Info ("{0} still running... elapsed {1} min (nmapOutput={2}KB, stdout={3}KB, stderr={4}KB{5})" -f $Label, ([Math]::Round($sw.Elapsed.TotalMinutes,1)), $kbTmp, $kbStdout, $kbStderr, $cpuStr)
	    }
	    $p.WaitForExit()
	    $sw.Stop()

    $out = ""
    $so = ""
    $se = ""
	    try { if (Test-Path $tmp) { $out = Get-Content -Path $tmp -Raw } } catch {}
	    try { if (Test-Path $stdout) { $so = Get-Content -Path $stdout -Raw } } catch {}
	    try { if (Test-Path $stderr) { $se = Get-Content -Path $stderr -Raw } } catch {}
	    if (-not $out -and $so) { $out = $so } # Some Nmap modes may write primarily to stdout.
    try { Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue } catch {}
    try { Remove-Item -Path $stdout -Force -ErrorAction SilentlyContinue } catch {}
    try { Remove-Item -Path $stderr -Force -ErrorAction SilentlyContinue } catch {}

	    return [PSCustomObject]@{
	        ExitCode = $p.ExitCode
	        Output = $out
	        Stdout = $so
	        Stderr = $se
	        Elapsed = $sw.Elapsed
	        Args = $allArgs
            TimedOut = [bool]$timedOut
	    }
}

function Get-OpenTcpPortsFromNmapOutput {
    param([string]$NmapOutput)
    $ports = [System.Collections.Generic.List[int]]::new()
    if (-not $NmapOutput) { return $ports }
    foreach ($line in ($NmapOutput -split "`n")) {
        $t = $line.Trim()
        if ($t -match '^(\d+)/tcp\s+open\b') {
            try { $ports.Add([int]$Matches[1]) } catch {}
        }
    }
    return ($ports | Sort-Object -Unique)
}

function Get-IPv4FromNmapReport {
    param([string]$NmapOutput)
    if (-not $NmapOutput) { return "" }
    $m = [regex]::Match($NmapOutput, "\((\d{1,3}(?:\.\d{1,3}){3})\)")
    if ($m.Success) { return $m.Groups[1].Value }
    return ""
}

function Test-NmapNoTargets {
    param([string]$Output, $Stderr)
    $s = (To-OneLine -Value $Stderr -MaxLen 400)
    $o = (To-OneLine -Value $Output -MaxLen 400)
    (($s + " " + $o) -match "No targets were specified|Failed to resolve")
}

function Test-NmapHasHostScan {
    param([string]$Output, $Stderr)
    if (-not $Output) { return $false }
    if (Test-NmapNoTargets -Output $Output -Stderr $Stderr) { return $false }
    # Heuristic: a real host scan usually includes a scan report + PORT table or "Host is up".
    if ($Output -match "Nmap scan report for" -and ($Output -match "^PORT\s+STATE\s+SERVICE" -or $Output -match "Host is up")) { return $true }
    return $false
}

function Get-ResponseTitle {
    param([string]$Content)
    if (-not $Content) { return "" }
    $m = [regex]::Match($Content, "(?is)<title[^>]*>(.*?)</title>")
    if ($m.Success) {
        return (($m.Groups[1].Value -replace '\s+', ' ').Trim())
    }
    return ""
}

function Get-HttpProbeResult {
    param(
        [string]$Url,
        [string]$Method = "GET",
        [int]$ProbeTimeoutSec = 8,
        [hashtable]$Headers = $null
    )
    try {
        $resp = Invoke-WebRequestSafe -Uri $Url -Method $Method -TimeoutSec $ProbeTimeoutSec -Headers $Headers
        $body = [string]$resp.Content
        return [PSCustomObject]@{
            Status = [int]$resp.StatusCode
            Length = $body.Length
            Title  = Get-ResponseTitle $body
            Url    = $Url
        }
    } catch {
        if ($_.Exception.Response) {
            try {
                return [PSCustomObject]@{
                    Status = [int]$_.Exception.Response.StatusCode
                    Length = 0
                    Title  = ""
                    Url    = $Url
                }
            } catch {}
        }
        Add-ScanIssue -Operation "HTTP probe" -Message $_.Exception.Message
        return [PSCustomObject]@{
            Status = -1
            Length = 0
            Title  = ""
            Url    = $Url
        }
    }
}

function Get-HttpResponseSummary {
    param(
        [string]$Url,
        [string]$Method = "GET",
        [int]$ProbeTimeoutSec = 8,
        [hashtable]$Headers = $null
    )
    try {
        $resp = Invoke-WebRequestSafe -Uri $Url -Method $Method -TimeoutSec $ProbeTimeoutSec -Headers $Headers
        $body = [string]$resp.Content
        return [PSCustomObject]@{
            Status  = [int]$resp.StatusCode
            Length  = $body.Length
            Title   = Get-ResponseTitle $body
            Url     = $Url
            Headers = $resp.Headers
            Body    = $body
        }
    } catch {
        $sc = Get-ExceptionStatusCode $_
        if ($null -eq $sc) { Add-ScanIssue -Operation "HTTP request" -Message $_.Exception.Message }
        return [PSCustomObject]@{
            Status  = if ($null -ne $sc) {$sc} else {-1}
            Length  = 0
            Title   = ""
            Url     = $Url
            Headers = $null
            Body    = ""
        }
    }
}

function Invoke-DiscoveredHostSweep {
    param(
        [Parameter(Mandatory=$true)][string[]]$Hosts,
        [Parameter(Mandatory=$true)][string]$ApexDomain,
        [Parameter(Mandatory=$true)][string]$PrimaryHost,
        [string[]]$PrimaryIps = @(),
        [int]$MaxHosts = 10,
        [int]$TimeoutSec = 8,
        [int]$Concurrency = 6
    )
    # Defensive: inputs can contain embedded newlines (e.g., CT multi-name entries). Split and normalize before scope test.
    $normHosts = @($Hosts | Where-Object { $_ } | ForEach-Object { [string]$_ -split '[\s\r\n]+' } | ForEach-Object { $_.Trim().TrimEnd('.') } | Where-Object { $_ })
    $inScope = @($normHosts | Where-Object { Test-SameApexScope -HostName $_ -ApexDomain $ApexDomain } | Sort-Object -Unique)
    $picked = @($inScope | Select-Object -First $MaxHosts)

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($Concurrency -gt 1 -and $picked.Count -gt 1) {
        $sb = {
            param($HostName,$Apex,$PrimaryIpsLocal,$TimeoutSecLocal,$UserAgentLocal,$ProxyLocal)

            function IsPrivateIpLocal {
                param([string]$Ip)
                if (-not $Ip) { return $false }
                $addr = $null
                if (-not [System.Net.IPAddress]::TryParse($Ip.Trim(), [ref]$addr)) { return $false }
                if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                    $b = $addr.GetAddressBytes()
                    $o1=[int]$b[0]; $o2=[int]$b[1]
                    if ($o1 -eq 10 -or $o1 -eq 127 -or $o1 -eq 0) { return $true }
                    if ($o1 -eq 169 -and $o2 -eq 254) { return $true }
                    if ($o1 -eq 192 -and $o2 -eq 168) { return $true }
                    if ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) { return $true }
                    if ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) { return $true }
                    return $false
                }
                if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                    if ($addr.IsIPv6Loopback) { return $true }
                    $bytes = $addr.GetAddressBytes()
                    if (($bytes[0] -band 0xFE) -eq 0xFC) { return $true }
                    if ($bytes[0] -eq 0xFE -and (($bytes[1] -band 0xC0) -eq 0x80)) { return $true }
                    return $false
                }
                return $false
            }

            function SameApexLocal {
                param([string]$Host,[string]$ApexDomain)
                if (-not $Host -or -not $ApexDomain) { return $false }
                $h = $Host.Trim().TrimEnd(".").ToLowerInvariant()
                $a = $ApexDomain.Trim().TrimEnd(".").ToLowerInvariant()
                ($h -eq $a -or $h.EndsWith("." + $a))
            }

            function HeadNoRedirect {
                param([string]$Url)
                $req = [System.Net.HttpWebRequest]::Create($Url)
                $req.Method = "HEAD"
                $req.AllowAutoRedirect = $false
                $req.Timeout = [int]($TimeoutSecLocal * 1000)
                $req.ReadWriteTimeout = [int]($TimeoutSecLocal * 1000)
                $req.UserAgent = $UserAgentLocal
                if ($ProxyLocal) { $req.Proxy = New-Object System.Net.WebProxy($ProxyLocal) }
                try {
                    $resp = $req.GetResponse()
                    $status = [int]$resp.StatusCode
                    $loc = $resp.Headers["Location"]
                    $server = $resp.Headers["Server"]
                    $hdr = $resp.Headers
                    try { $resp.Close() } catch { }
                    return [PSCustomObject]@{ Status=$status; Location=$loc; Server=$server; Headers=$hdr }
                } catch [System.Net.WebException] {
                    $resp = $_.Exception.Response
                    if ($resp) {
                        $status = [int]$resp.StatusCode
                        $loc = $resp.Headers["Location"]
                        $server = $resp.Headers["Server"]
                        $hdr = $resp.Headers
                        try { $resp.Close() } catch { }
                        return [PSCustomObject]@{ Status=$status; Location=$loc; Server=$server; Headers=$hdr }
                    }
                    return [PSCustomObject]@{ Status=-1; Location=$null; Server=""; Headers=$null }
                } catch {
                    return [PSCustomObject]@{ Status=-1; Location=$null; Server=""; Headers=$null }
                }
            }

            function RedirectChainLocal {
                param([string]$StartUrl,[string]$ApexDomain)
                $hops = New-Object System.Collections.Generic.List[object]
                $cur = $StartUrl
                for ($i=0; $i -lt 6; $i++) {
                    $r = HeadNoRedirect -Url $cur
                    $hops.Add([PSCustomObject]@{ Url=$cur; Status=$r.Status; Location=$r.Location })
                    if ($r.Status -notin @(301,302,303,307,308) -or -not $r.Location) { break }
                    $next = $null
                    try { $next = ([Uri]::new([Uri]$cur, [string]$r.Location)).AbsoluteUri } catch { break }
                    try {
                        $nh = ([Uri]$next).Host
                        if (-not (SameApexLocal -Host $nh -ApexDomain $ApexDomain)) {
                            $hops.Add([PSCustomObject]@{ Url="(stopped)"; Status=0; Location=("off-scope redirect to " + $nh) })
                            break
                        }
                    } catch { }
                    if ($next -eq $cur) { break }
                    $cur = $next
                }
                return $hops
            }

            function SummarizeChainLocal {
                param($Chain)
                if (-not $Chain -or $Chain.Count -eq 0) { return "" }
                $parts = New-Object System.Collections.Generic.List[string]
                foreach ($h in $Chain) {
                    if ($h.Url -eq "(stopped)") { $parts.Add([string]$h.Location) }
                    else { $parts.Add(("{0} {1}" -f $h.Status, $h.Url)) }
                }
                return ($parts -join " -> ")
            }

            $hn = ([string]$HostName).Trim().TrimEnd(".")
            if (-not $hn) { return $null }

            $ips = New-Object System.Collections.Generic.List[string]
            $resolveErr = ""
            try {
                $a = Resolve-DnsName -Name $hn -Type A -ErrorAction Stop
                foreach ($r in $a) { if ($r.IPAddress) { $ips.Add([string]$r.IPAddress) } }
            } catch { $resolveErr = $_.Exception.Message }
            try {
                $aaaa = Resolve-DnsName -Name $hn -Type AAAA -ErrorAction SilentlyContinue
                foreach ($r in $aaaa) { if ($r.IPAddress) { $ips.Add([string]$r.IPAddress) } }
            } catch { }
            $ipsU = @($ips | Sort-Object -Unique)

            $hasPrivate = $false
            foreach ($ip in $ipsU) { if (IsPrivateIpLocal -Ip $ip) { $hasPrivate = $true; break } }

            $httpsUrl = "https://$hn/"
            $httpUrl  = "http://$hn/"
            $httpsChain = RedirectChainLocal -StartUrl $httpsUrl -ApexDomain $Apex
            $httpChain  = RedirectChainLocal -StartUrl $httpUrl  -ApexDomain $Apex
            $httpsSummary = SummarizeChainLocal -Chain $httpsChain
            $httpSummary  = SummarizeChainLocal -Chain $httpChain

            $httpsFinalStatus = -1
            $httpFinalStatus = -1
            try {
                $hLast = @($httpsChain | Where-Object { $_.Url -ne "(stopped)" } | Select-Object -Last 1)
                if ($hLast.Count -gt 0) { $httpsFinalStatus = [int]$hLast[0].Status }
            } catch { }
            try {
                $hLast2 = @($httpChain | Where-Object { $_.Url -ne "(stopped)" } | Select-Object -Last 1)
                if ($hLast2.Count -gt 0) { $httpFinalStatus = [int]$hLast2[0].Status }
            } catch { }

            $httpToHttps = $false
            foreach ($hop in $httpChain) {
                try { if ($hop.Location -and ([string]$hop.Location).ToLowerInvariant().StartsWith("https://")) { $httpToHttps = $true; break } } catch { }
            }

            # Final HTTPS headers (best-effort)
            $server = ""
            $hsts = $false; $csp=$false; $xfo=$false; $xcto=$false
            try {
                $lastUrl = $httpsUrl
                if ($httpsChain -and $httpsChain.Count -gt 0) { $lastUrl = [string]$httpsChain[$httpsChain.Count-1].Url }
                $hh = HeadNoRedirect -Url $lastUrl
                if ($hh.Server) { $server = [string]$hh.Server }
                if ($hh.Headers) {
                    if ($hh.Headers["Strict-Transport-Security"]) { $hsts = $true }
                    if ($hh.Headers["Content-Security-Policy"]) { $csp = $true }
                    if ($hh.Headers["X-Frame-Options"]) { $xfo = $true }
                    if ($hh.Headers["X-Content-Type-Options"]) { $xcto = $true }
                }
            } catch { }

            $ipDelta = ""
            if ($ipsU.Count -gt 0 -and $PrimaryIpsLocal -and $PrimaryIpsLocal.Count -gt 0) {
                $overlap = $false
                foreach ($ip in $ipsU) { if ($PrimaryIpsLocal -contains $ip) { $overlap = $true; break } }
                if (-not $overlap) { $ipDelta = "Different IP than primary target" }
            }

            return [PSCustomObject]@{
                Host = $hn
                ResolvedIPs = $ipsU
                ResolveError = $resolveErr
                PrivateIP = [bool]$hasPrivate
                Server = $server
                HttpRedirectsToHttps = [bool]$httpToHttps
                HttpFinalStatus = $httpFinalStatus
                HttpsFinalStatus = $httpsFinalStatus
                HSTS = [bool]$hsts
                CSP  = [bool]$csp
                XFrameOptions = [bool]$xfo
                XContentTypeOptions = [bool]$xcto
                HttpsChain = $httpsSummary
                HttpChain  = $httpSummary
                Note = $ipDelta
            }
        }

        $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, [Math]::Max(1,[int]$Concurrency))
        $pool.Open()
        $handles = @()
        foreach ($h in $picked) {
            $ps = [System.Management.Automation.PowerShell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($sb).AddArgument([string]$h).AddArgument([string]$ApexDomain).AddArgument($PrimaryIps).AddArgument([int]$TimeoutSec).AddArgument([string]$script:HttpUserAgent).AddArgument([string]$script:HttpProxyUrl)
            $handle = $ps.BeginInvoke()
            $handles += [PSCustomObject]@{ PS=$ps; Handle=$handle }
        }
        foreach ($h in $handles) {
            try {
                $r = $h.PS.EndInvoke($h.Handle)
                foreach ($x in @($r)) { if ($x) { $results.Add($x) } }
            } catch { }
            try { $h.PS.Dispose() } catch { }
        }
        try { $pool.Close(); $pool.Dispose() } catch { }

        return $results
    }
    foreach ($h in $picked) {
        $hn = ([string]$h).Trim().TrimEnd(".")
        if (-not $hn) { continue }

        $ips = @()
        $resolveErr = ""
        try { $ips = Resolve-HostIPs -HostName $hn } catch { $resolveErr = $_.Exception.Message }
        $hasPrivate = $false
        foreach ($ip in $ips) { if (Test-IsPrivateIp -Ip $ip) { $hasPrivate = $true; break } }

        $httpsUrl = "https://$hn/"
        $httpUrl  = "http://$hn/"
        $httpsChain = Get-RedirectChain -StartUrl $httpsUrl -ApexDomain $ApexDomain -TimeoutSec $TimeoutSec
        $httpChain  = Get-RedirectChain -StartUrl $httpUrl  -ApexDomain $ApexDomain -TimeoutSec $TimeoutSec
        $httpsSummary = Summarize-RedirectChain -Chain $httpsChain
        $httpSummary  = Summarize-RedirectChain -Chain $httpChain

        $httpsFinalStatus = -1
        $httpFinalStatus = -1
        try {
            $hLast = @($httpsChain | Where-Object { $_.Url -ne "(stopped)" } | Select-Object -Last 1)
            if ($hLast.Count -gt 0) { $httpsFinalStatus = [int]$hLast[0].Status }
        } catch { }
        try {
            $hLast2 = @($httpChain | Where-Object { $_.Url -ne "(stopped)" } | Select-Object -Last 1)
            if ($hLast2.Count -gt 0) { $httpFinalStatus = [int]$hLast2[0].Status }
        } catch { }

        $httpsFinal = $httpsUrl
        if ($httpsChain -and $httpsChain.Count -gt 0) { $httpsFinal = [string]$httpsChain[$httpsChain.Count-1].Url }
        $httpFinal = $httpUrl
        if ($httpChain -and $httpChain.Count -gt 0) { $httpFinal = [string]$httpChain[$httpChain.Count-1].Url }

        $httpToHttps = $false
        foreach ($hop in $httpChain) {
            try {
                if ($hop.Location -and ([string]$hop.Location).ToLowerInvariant().StartsWith("https://")) { $httpToHttps = $true; break }
            } catch { }
        }

        $hdr = $null
        try {
            $finalHead = Invoke-WebRequestSafeNoRedirect -Uri $httpsFinal -Method "HEAD" -TimeoutSec $TimeoutSec -Headers $null
            $hdr = $finalHead.Headers
        } catch { }

        $hsts = $false; $csp=$false; $xfo=$false; $xcto=$false
        try { if ($hdr -and $hdr["Strict-Transport-Security"]) { $hsts = $true } } catch { }
        try { if ($hdr -and $hdr["Content-Security-Policy"]) { $csp = $true } } catch { }
        try { if ($hdr -and $hdr["X-Frame-Options"]) { $xfo = $true } } catch { }
        try { if ($hdr -and $hdr["X-Content-Type-Options"]) { $xcto = $true } } catch { }
        $server = ""
        try { if ($hdr -and $hdr["Server"]) { $server = To-OneLine -Value $hdr["Server"] -MaxLen 80 } } catch { }

        $ipDelta = ""
        if ($ips.Count -gt 0 -and $PrimaryIps.Count -gt 0) {
            $overlap = $false
            foreach ($ip in $ips) { if ($PrimaryIps -contains $ip) { $overlap = $true; break } }
            if (-not $overlap) { $ipDelta = "Different IP than primary target" }
        }

        $results.Add([PSCustomObject]@{
            Host = $hn
            ResolvedIPs = $ips
            ResolveError = $resolveErr
            PrivateIP = [bool]$hasPrivate
            Server = $server
            HttpRedirectsToHttps = [bool]$httpToHttps
            HttpFinalStatus = $httpFinalStatus
            HttpsFinalStatus = $httpsFinalStatus
            HSTS = [bool]$hsts
            CSP  = [bool]$csp
            XFrameOptions = [bool]$xfo
            XContentTypeOptions = [bool]$xcto
            HttpsChain = $httpsSummary
            HttpChain  = $httpSummary
            Note = $ipDelta
        })
    }

    return $results
}

function Normalize-CookieHeader {
    param([string]$CookieHeaderRaw)
    if (-not $CookieHeaderRaw) { return "" }
    $c = $CookieHeaderRaw.Trim()
    if ($c -match '^(?i)cookie\s*:\s*(.+)$') { $c = $Matches[1] }
    # collapse whitespace
    $c = ($c -replace '[\r\n]', ' ')
    $c = ($c -replace '\s{2,}', ' ').Trim()
    return $c
}

function Mask-CookieHeader {
    param([string]$CookieValue)
    if (-not $CookieValue) { return "" }
    $pairs = $CookieValue -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    $masked = foreach ($p in $pairs) {
        $kv = $p -split '=',2
        $k = $kv[0].Trim()
        if (-not $k) { continue }
        "$k=***"
    }
    return ($masked -join '; ')
}

function Validate-CookieHeaderRaw {
    param([string]$CookieHeaderRaw)
    if (-not $CookieHeaderRaw) {
        return [PSCustomObject]@{ Ok=$false; Reason="Cookie header not provided." }
    }
    if ($CookieHeaderRaw -match "[\r\n]") {
        return [PSCustomObject]@{ Ok=$false; Reason="Cookie header contains newline characters; paste a single-line value only." }
    }
    if ($CookieHeaderRaw -match '^(?i)\s*authorization\s*:') {
        return [PSCustomObject]@{ Ok=$false; Reason="CookieHeader appears to be an Authorization header. Provide a Cookie header/value instead." }
    }
    if ($CookieHeaderRaw.Length -gt 8192) {
        return [PSCustomObject]@{ Ok=$false; Reason="Cookie header is unusually large (>8KB). Ensure you copied only the Cookie value for this site." }
    }
    return [PSCustomObject]@{ Ok=$true; Reason="" }
}

function Normalize-UrlForCrawl {
    param([string]$Url)
    if (-not $Url) { return "" }
    try {
        $u = [Uri]$Url
        $b = [UriBuilder]$u
        $b.Fragment = ""
        # Drop query to avoid infinite variations; path discovery is what we need.
        $b.Query = ""
        return $b.Uri.AbsoluteUri
    } catch {
        return ""
    }
}

function Normalize-PathCandidate {
    param(
        [string]$Value,
        [string]$ExpectedHost = ""
    )
    if (-not $Value) { return "" }
    $v = $Value.Trim()
    if (-not $v) { return "" }

    # URL -> absolute path
    if ($v -match '^(?i)https?://') {
        try {
            $u = [Uri]$v
            if ($ExpectedHost -and $u.Host -ne $ExpectedHost) { return "" }
            $p = [string]$u.AbsolutePath
            if (-not $p.StartsWith("/")) { $p = "/" + $p }
            return $p
        } catch { return "" }
    }

    # robots/sitemap may provide path-like values.
    if (-not $v.StartsWith("/")) { return "" }
    if ($v -match '\*|\$') { return "" } # skip glob/regex-like directives
    $p2 = $v.Split('#')[0].Split('?')[0].Trim()
    if (-not $p2.StartsWith("/")) { return "" }
    if ($p2.Length -gt 300) { return "" }
    if ($p2 -match '\.\.') { return "" }
    return $p2
}

function Get-DirectoryPathsFromUrl {
    param([string]$Url)
    $dirs = [System.Collections.Generic.List[string]]::new()
    if (-not $Url) { return $dirs }
    try {
        $u = [Uri]$Url
        $path = $u.AbsolutePath
        if (-not $path) { return $dirs }
        if (-not $path.StartsWith("/")) { $path = "/" + $path }

        # Ensure we have a directory base
        $base = $path
        if (-not $base.EndsWith("/")) {
            $lastSlash = $base.LastIndexOf("/")
            if ($lastSlash -ge 0) {
                $base = $base.Substring(0, $lastSlash + 1)
            } else {
                $base = "/"
            }
        }

        # Build parent dirs up to root
        $cur = $base
        while ($true) {
            if (-not $dirs.Contains($cur)) { $dirs.Add($cur) }
            if ($cur -eq "/") { break }
            $trim = $cur.TrimEnd("/")
            $idx = $trim.LastIndexOf("/")
            if ($idx -le 0) { $cur = "/" } else { $cur = $trim.Substring(0, $idx + 1) }
        }
    } catch {}
    return $dirs
}

function Invoke-SimpleCrawl {
    param(
        [string]$SeedUrl,
        [int]$MaxPages = 60,
        [int]$MaxDepth = 2,
        [hashtable]$Headers = $null,
        [int]$ReqTimeoutSec = 10
    )
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not $SeedUrl) { return $out }

    $seedNorm = Normalize-UrlForCrawl $SeedUrl
    if (-not $seedNorm) { return $out }

    $seedUri = $null
    try { $seedUri = [Uri]$seedNorm } catch { return $out }

    $q = [System.Collections.Generic.Queue[PSCustomObject]]::new()
    $seen = @{}
    $q.Enqueue([PSCustomObject]@{ Url=$seedNorm; Depth=0 })
    $seen[$seedNorm] = $true

    while ($q.Count -gt 0 -and $out.Count -lt $MaxPages) {
        $node = $q.Dequeue()
        $url = [string]$node.Url
        $depth = [int]$node.Depth
        $out.Add($url)

        if ($depth -ge $MaxDepth) { continue }

        $r = Get-HttpResponseSummary -Url $url -Method GET -ProbeTimeoutSec $ReqTimeoutSec -Headers $Headers
        if ($r.Status -lt 200 -or $r.Status -ge 400) { continue }
        if (-not $r.Body) { continue }

        $links = Get-LinksFromHtml -Html $r.Body -BaseUrl $url
        foreach ($lnk in $links) {
            $n = Normalize-UrlForCrawl $lnk
            if (-not $n) { continue }
            try { if (([Uri]$n).Host -ne $seedUri.Host) { continue } } catch { continue }
            if (-not $seen.ContainsKey($n)) {
                $seen[$n] = $true
                $q.Enqueue([PSCustomObject]@{ Url=$n; Depth=($depth + 1) })
            }
            if ($q.Count + $out.Count -ge $MaxPages) { break }
        }
    }

    return ($out | Sort-Object -Unique)
}

function Invoke-MultiSeedCrawl {
    param(
        [Parameter(Mandatory=$true)][string[]]$SeedUrls,
        [int]$MaxPages = 60,
        [int]$MaxDepth = 2,
        [hashtable]$Headers = $null,
        [int]$ReqTimeoutSec = 10
    )
    $seeds = @($SeedUrls | Where-Object { $_ } | Sort-Object -Unique)
    if ($seeds.Count -eq 0) { return @() }

    $capPerSeed = [int][Math]::Ceiling([double]$MaxPages / [double]$seeds.Count)
    $outSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $seeds) {
        if ($outSet.Count -ge $MaxPages) { break }
        $remaining = $MaxPages - $outSet.Count
        $cap = [Math]::Max(1, [Math]::Min($capPerSeed, $remaining))
        $urls = Invoke-SimpleCrawl -SeedUrl $s -MaxPages $cap -MaxDepth $MaxDepth -Headers $Headers -ReqTimeoutSec $ReqTimeoutSec
        foreach ($u in $urls) {
            if ($outSet.Count -ge $MaxPages) { break }
            [void]$outSet.Add([string]$u)
        }
    }
    return @($outSet | Sort-Object -Unique)
}

function Get-LinksFromHtml {
    param(
        [string]$Html,
        [string]$BaseUrl
    )
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not $Html -or -not $BaseUrl) { return $out }
    try { $base = [Uri]$BaseUrl } catch { return $out }

    $matches = [regex]::Matches($Html, "(?is)<a[^>]+href\s*=\s*[\x22']([^\x22']+)[\x22']")
    foreach ($m in $matches) {
        $href = [string]$m.Groups[1].Value
        if (-not $href) { continue }
        if ($href.StartsWith('#')) { continue }
        if ($href -match '^(?i)javascript:') { continue }
        if ($href -match '^(?i)mailto:') { continue }
        if ($href -match '^(?i)tel:') { continue }

        $u = $null
        try {
            if ($href -match '^(?i)https?://') {
                $u = [Uri]$href
            } elseif ($href -match '^//') {
                $u = [Uri]("$($base.Scheme):$href")
            } else {
                $u = [Uri]::new($base, $href)
            }
        } catch { continue }

        # keep same host only
        if ($u.Host -ne $base.Host) { continue }

        # skip common static extensions
        if ($u.AbsolutePath -match '\.(?:png|jpg|jpeg|gif|svg|ico|css|js|map|woff2?|ttf|eot)$') { continue }
        $out.Add($u.AbsoluteUri)
    }

    return ($out | Sort-Object -Unique)
}

function Get-ScriptSrcFromHtml {
    param(
        [string]$Html,
        [string]$BaseUrl
    )
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not $Html -or -not $BaseUrl) { return $out }
    try { $base = [Uri]$BaseUrl } catch { return $out }

    $matches = [regex]::Matches($Html, "(?is)<script[^>]+src\s*=\s*[\x22']([^\x22']+)[\x22']")
    foreach ($m in $matches) {
        $src = [string]$m.Groups[1].Value
        if (-not $src) { continue }
        if ($src -match '^(?i)javascript:') { continue }
        $u = $null
        try {
            if ($src -match '^(?i)https?://') {
                $u = [Uri]$src
            } elseif ($src -match '^//') {
                $u = [Uri]("$($base.Scheme):$src")
            } else {
                $u = [Uri]::new($base, $src)
            }
        } catch { continue }
        if ($u.Host -ne $base.Host) { continue }
        if ($u.AbsolutePath -notmatch '\.js(\?|$)') { continue }
        $out.Add($u.AbsoluteUri)
    }
    return ($out | Sort-Object -Unique)
}

function Get-JsHintPathsFromSeeds {
    param(
        [string[]]$SeedUrls,
        [string]$ExpectedHost,
        [int]$MaxJsFiles = 10,
        [int]$MaxHints = 200,
        [int]$ReqTimeoutSec = 12,
        [hashtable]$Headers = $null
    )
    $paths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $jsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($s in @($SeedUrls | Where-Object { $_ } | Select-Object -First 8)) {
        $r = Get-HttpResponseSummary -Url $s -Method GET -ProbeTimeoutSec $ReqTimeoutSec -Headers $Headers
        if ($r.Status -lt 200 -or $r.Status -ge 400 -or -not $r.Body) { continue }
        $js = Get-ScriptSrcFromHtml -Html $r.Body -BaseUrl $s
        foreach ($j in $js) {
            if ($jsSet.Count -ge $MaxJsFiles) { break }
            [void]$jsSet.Add($j)
        }
        if ($jsSet.Count -ge $MaxJsFiles) { break }
    }

    foreach ($j in @($jsSet)) {
        if ($paths.Count -ge $MaxHints) { break }
        try {
            $resp = Invoke-WebRequestSafe -Uri $j -Method GET -TimeoutSec $ReqTimeoutSec -Headers $Headers
            $txt = [string]$resp.Content
            if (-not $txt) { continue }

            foreach ($m in [regex]::Matches($txt, '(?i)(/+(?:api|admin|internal|private|graphql|swagger|openapi|v\d+)[A-Za-z0-9_./\-]{1,120})')) {
                if ($paths.Count -ge $MaxHints) { break }
                $p = Normalize-PathCandidate -Value $m.Groups[1].Value -ExpectedHost ""
                if ($p) { [void]$paths.Add($p) }
            }
        } catch { }
    }

    return @($paths | Sort-Object -Unique)
}

function Get-ExceptionStatusCode {
    param($ErrorRecord)
    try {
        if ($ErrorRecord -and $ErrorRecord.Exception -and $ErrorRecord.Exception.Response) {
            return [int]$ErrorRecord.Exception.Response.StatusCode
        }
    } catch {}
    return $null
}

function Test-ProbeLooksLikeBaseline {
    param(
        [PSCustomObject]$Probe,
        [PSCustomObject]$Baseline
    )
    if ($null -eq $Probe -or $null -eq $Baseline) { return $false }
    if ($Probe.Status -ne $Baseline.Status) { return $false }

    $probeTitle = ([string]$Probe.Title).Trim().ToLowerInvariant()
    $baseTitle  = ([string]$Baseline.Title).Trim().ToLowerInvariant()
    if ($probeTitle -and $baseTitle -and $probeTitle -eq $baseTitle) { return $true }

    if ($Probe.Length -gt 0 -and $Baseline.Length -gt 0) {
        $delta = [Math]::Abs([int]$Probe.Length - [int]$Baseline.Length)
        $tolerance = [Math]::Max(96, [int]($Baseline.Length * 0.15))
        if ($delta -le $tolerance) { return $true }
    }
    return $false
}

function Test-IsLikelyLoginPage {
    param(
        [PSCustomObject]$Resp
    )
    if (-not $Resp) { return $false }
    $t = ([string]$Resp.Title).ToLowerInvariant()
    if ($t -match '\blogin\b|\bsign in\b|\bsign-in\b|\bauthentication\b') { return $true }

    $b = ([string]$Resp.Body).ToLowerInvariant()
    if ($b -match "type\s*=\s*[\x22']password[\x22']") { return $true }
    if ($b -match "name\s*=\s*[\x22']password[\x22']") { return $true }
    if ($b -match '\bforgot password\b') { return $true }
    return $false
}

function RiskClass {
    param([string]$r)
    switch($r){"Critical"{"critical"}"High"{"high"}"Medium"{"medium"}"Low"{"low"}default{"info"}}
}
function RiskBadge {
    param([string]$r)
    switch($r){
        "Critical"{hBadge "CRITICAL" "critical"}
        "High"    {hBadge "HIGH"     "high"}
        "Medium"  {hBadge "MEDIUM"   "medium"}
        "Low"     {hBadge "LOW"      "low"}
        default   {hBadge "INFO"     "info"}
    }
}

function Guess-Owner {
    param([PSCustomObject]$Finding)
    try { if ($Finding.PSObject.Properties.Name -contains "Owner" -and $Finding.Owner) { return [string]$Finding.Owner } } catch { }
    $t = ([string]$Finding.Title)
    $p = ([string]$Finding.Phase)
    if ($t -match "SPF|DMARC|DKIM|DNSSEC|Zone Transfer") { return "DNS/Email Admin" }
    if ($t -match "Missing Header:|Insecure Cookie|Dangerous HTTP Method|Sensitive Paths in robots|Sitemap") { return "Web/App Team" }
    if ($t -match "Open$|Exposed$|Services Exposed|SSH Exposed|RDP Exposed|SMB Exposed|FTP Open|Telnet Open|MySQL Exposed|PostgreSQL Exposed|MongoDB Exposed|Redis Exposed|Elasticsearch Exposed|Docker API") { return "Infra/Network Team" }
    if ($t -match "^Exposed:|Full Git Repo Exposed|Secret in JavaScript") { return "Web/App Team" }
    if ($t -match "Weak TLS|TLS|Cipher|HSTS") { return "Infra/Platform Team" }
    if ($t -match "^Nikto:") { return "Web/App Team" }
    if ($p -match "Phase 10") { return "Infra/Network Team" }
    return "Owner TBD"
}

function Guess-Effort {
    param([PSCustomObject]$Finding)
    try { if ($Finding.PSObject.Properties.Name -contains "Effort" -and $Finding.Effort) { return [string]$Finding.Effort } } catch { }
    $t = ([string]$Finding.Title)
    if ($t -match "Missing Header:|Insecure Cookie|Dangerous HTTP Method") { return "S (hours)" }
    if ($t -match "SPF|DMARC|DKIM") { return "S (hours)" }
    if ($t -match "Weak TLS|TLS 1\.0|TLS 1\.1|SSLv3") { return "M (1-2 days)" }
    if ($t -match "Full Git Repo Exposed|Secret in JavaScript") { return "M (1-2 days)" }
    if ($t -match "^Nikto:") { return "M (1-2 days)" }
    if ($t -match "Services Exposed|Open$|Exposed$|RDP Exposed|SMB Exposed|Docker API") { return "M (1-2 days)" }
    return "M (1-2 days)"
}

function Guess-Impact {
    param([PSCustomObject]$Finding)
    try { if ($Finding.PSObject.Properties.Name -contains "Impact" -and $Finding.Impact) { return [string]$Finding.Impact } } catch { }
    $t = ([string]$Finding.Title)
    $r = ([string]$Finding.Risk)
    if ($t -match "^Missing SPF Record") {
        return "Attackers can spoof emails from your domain; increases phishing, invoice fraud, and brand impersonation risk."
    }
    if ($t -match "^Missing DMARC Record") {
        return "Email policy enforcement is missing, allowing spoofing and reducing your ability to block fraudulent mail."
    }
    if ($t -match "DKIM Not Confirmed") {
        return "DKIM could not be confirmed. Without DKIM alignment, DMARC enforcement is weaker and spoofing defenses are less effective."
    }
    if ($t -match "Missing CAA DNS Record") {
        return "Any certificate authority could issue a certificate for this domain; CAA helps reduce mis-issuance risk."
    }
    if ($t -match "No security\.txt") {
        return "No public security contact is published for responsible disclosure, which slows down safe reporting and response."
    }
    if ($t -match "No WAF Detected") {
        return "Limited edge protection against common web attacks and abuse; a WAF/CDN can reduce exposure and improve resilience."
    }
    if ($t -match "HTTPS Not Available|TLS Certificate Expired|Weak TLS|Weak Cipher|Heartbleed|POODLE|Logjam") {
        return "Traffic confidentiality/integrity can be compromised; clients may block access; attacker-in-the-middle risk increases."
    }
    if ($t -match "Full Git Repo Exposed|Exposed: \.(env|git)|backup\.sql|dump\.sql|appsettings\.json|web\.config") {
        return "Sensitive configuration, secrets, or source may be disclosed, enabling credential theft, lateral movement, or full application compromise."
    }
    if ($t -match "Services Exposed|SSH Exposed|RDP Exposed|SMB Exposed|FTP Open|Telnet Open|Docker API") {
        return "Exposed network services expand the attack surface and may allow direct compromise or credential attacks."
    }
    if ($t -match "Potential Auth Enforcement Gaps") {
        return "Users may access protected content without authentication, leading to data exposure or privilege violations."
    }
    if ($t -match "Missing Header:|Insecure Cookie") {
        return "Browser-side protections are reduced, increasing the likelihood or impact of common web attacks."
    }
    if ($r -eq "Critical") { return "High likelihood of exploitation and/or high impact if exploited." }
    if ($r -eq "High") { return "Material security risk; likely to be exploitable depending on environment and controls." }
    if ($r -eq "Medium") { return "Moderate security risk; should be addressed in normal remediation cycle." }
    if ($r -eq "Low") { return "Low security risk or hardening opportunity." }
    return "Informational finding."
}

function Layman-SummaryLine {
    param(
        [Parameter(Mandatory=$true)][PSCustomObject]$Finding,
        [string]$Domain = ""
    )
    try {
        if ($Finding.PSObject.Properties.Name -contains "PlainEnglish" -and $Finding.PlainEnglish) { return [string]$Finding.PlainEnglish }
    } catch { }
    $t = [string]$Finding.Title
    switch -Regex ($t) {
        '^Missing SPF Record' { return "Email spoofing risk: SPF is not set up, so attackers may send emails that look like they come from $Domain." }
        '^Missing DMARC Record' { return "Email spoofing risk: DMARC is not set up, so fraudulent mail is harder to block." }
        'DKIM Not Confirmed' { return "Email protection may be incomplete: DKIM could not be confirmed (needs your mail provider selector)." }
        '^SSH Exposed' { return "Remote admin access (SSH) is reachable from the public internet, increasing the chance of password attacks." }
        '^No WAF Detected' { return "No web firewall/CDN protection was detected in front of the site, increasing exposure to automated attacks." }
        '^Missing Header: Strict-Transport-Security' { return "Browsers are not told to always use encryption for this site (HSTS is missing)." }
        '^Missing Header: Content-Security-Policy' { return "Browsers are not given rules about where scripts/content may load from (CSP is missing)." }
        '^No security\.txt Published' { return "There is no public security contact file (security.txt) for reporting vulnerabilities." }
        '^Missing CAA DNS Record' { return "Certificate issuance is not restricted (CAA is missing), which can increase risk if a CA mis-issues a certificate." }
        '^Missing Header:' { return "A recommended browser protection setting is missing (security header not set)." }
        '^Insecure Cookie:' { return "A website cookie is missing recommended security settings (this can increase risk of account compromise)." }
        default { return $t }
    }
}

function ConfidenceBadge {
    param([string]$c)
    switch ($c) {
        "High"   { return hBadge "CONF: HIGH" "pass" }
        "Medium" { return hBadge "CONF: MED"  "warn" }
        "Low"    { return hBadge "CONF: LOW"  "fail" }
        default  { return hBadge "CONF: ?"    "info" }
    }
}

function EvidenceBadge {
    param([string]$s)
    switch ($s) {
        "Strong"   { return hBadge "EVIDENCE: STRONG" "pass" }
        "Moderate" { return hBadge "EVIDENCE: MOD" "warn" }
        "Weak"     { return hBadge "EVIDENCE: WEAK" "fail" }
        default    { return hBadge "EVIDENCE: ?" "info" }
    }
}

function Guess-Confidence {
    param([PSCustomObject]$Finding)
    try { if ($Finding.PSObject.Properties.Name -contains "Confidence" -and $Finding.Confidence) { return [string]$Finding.Confidence } } catch { }
    $t = ([string]$Finding.Title)
    $p = ([string]$Finding.Phase)

    # Strong evidence sources
    if ($t -match "^Exposed:|Full Git Repo Exposed") { return "High" } # baseline-validated probe
    if ($t -match "TLS Certificate") { return "High" } # native cert inspection
    if ($t -match "DKIM Not Confirmed") { return "Low" }
    if ($t -match "SPF|DMARC|DNSSEC|Zone Transfer|CAA|MTA-STS") { return "High" }
    if ($t -match "Sensitive Paths in robots\.txt|Dev/Staging URLs in Sitemap|security\.txt") { return "High" }

    # Nmap-derived
    if ($p -match "Phase 10") {
        if ($script:NmapDetailOk -eq $true) { return "High" }
        if ($script:NmapTargetingFailed -eq $true) { return "Low" }
        return "Medium"
    }

    # Heuristic / best-effort checks
    if ($t -match "^Nikto:") { return "Medium" }
    if ($t -match "No WAF Detected") { return $(if ($SkipNmap) { "Low" } else { "Medium" }) }
    if ($t -match "Subdomain Takeover Risk") { return "Medium" }
    if ($t -match "Potential Auth Enforcement Gaps") { return "Low" } # similarity signal, not proof

    return "Medium"
}

function Build-RetestHint {
    param(
        [PSCustomObject]$Finding,
        [string]$Domain,
        [string]$TargetUrl
    )
    try { if ($Finding -and ($Finding.PSObject.Properties.Name -contains "Retest") -and $Finding.Retest) { return [string]$Finding.Retest } } catch { }
    $t = ([string]$Finding.Title)

    if ($t -match "^Missing Header: (.+)$") {
        $hn = $Matches[1]
        return "curl.exe -I $TargetUrl | findstr /I /C:$hn"
    }
    if ($t -match "^Missing SPF Record") { return "nslookup -type=txt $Domain" }
    if ($t -match "^Missing DMARC Record") { return "nslookup -type=txt _dmarc.$Domain" }
    if ($t -match "DKIM") { return "nslookup -type=txt selector1._domainkey.$Domain (adjust selector)" }
    if ($t -match "Dangerous HTTP Method Enabled: (.+)$") {
        $m = $Matches[1]
        return "curl.exe -X $m -I $TargetUrl"
    }
    if ($t -match "^Exposed: (.+) \\(HTTP (\\d+)\\)") {
        $path = $Matches[1]
        return "Open $TargetUrl/$path and confirm it returns 404/403 (and is not distinct content)."
    }
    if ($t -match "Full Git Repo Exposed") { return "Open $TargetUrl/.git/HEAD and confirm 404." }
    if ($t -match "No WAF Detected") { return "Confirm WAF/CDN in front of origin (DNS/CNAME + WAF headers/logs)." }
    if ($t -match "Weak TLS") { return "nmap -p 443 --script ssl-enum-ciphers $Domain" }
    if ($t -match "Services Exposed|SSH Exposed|RDP Exposed|SMB Exposed|FTP Open|Telnet Open") { return "nmap -Pn -p- $Domain (confirm ports filtered/closed as expected)" }
    if ($t -match "^Nikto:") { return "nikto -h $TargetUrl (retest after fixes)" }
    return "Re-run this tool with the same options and confirm the finding is no longer present."
}

# ── Validation ────────────────────────────────────────────────
try {
    $script:InputTargetUrl = [string]$TargetUrl
} catch {
    $script:InputTargetUrl = ""
}
try {
    $normalizedTargetUrl = Normalize-TargetUrlInput -Url $TargetUrl
    if ($normalizedTargetUrl -and $normalizedTargetUrl -ne $TargetUrl) {
        Log-Warn ("Target URL input was normalized from '{0}' to '{1}'." -f $TargetUrl, $normalizedTargetUrl)
        $TargetUrl = $normalizedTargetUrl
    }
} catch {
    Add-ScanIssue -Operation "Target URL normalization" -Message $_.Exception.Message -Phase "Initialization"
}

if ($script:IsPassiveMode) {
    # Passive mode only: keep to low-impact reconnaissance and hygiene checks.
    if (-not $SkipNmap) {
        $SkipNmap = $true
        $script:ActiveModeAdjustments.Add("Nmap scanning disabled")
    }
    if ($WebAppTest) {
        $WebAppTest = $false
        $script:ActiveModeAdjustments.Add("Nikto web app testing disabled")
    }
    if (-not $SkipFileProbe) {
        $SkipFileProbe = $true
        $script:ActiveModeAdjustments.Add("Sensitive file probing disabled")
    }
    if (-not $DisableCrawlDerivedProbe) {
        $DisableCrawlDerivedProbe = $true
        $script:ActiveModeAdjustments.Add("Crawl-derived probing disabled")
    }
    if ($ScanDiscoveredHosts) {
        $ScanDiscoveredHosts = $false
        $script:ActiveModeAdjustments.Add("Discovered host sweep disabled")
    }
    if ($CookieHeader) {
        $CookieHeader = ""
        $script:ActiveModeAdjustments.Add("Authenticated crawl disabled (cookie ignored)")
    }
    if ($EnableUdpScan) {
        $EnableUdpScan = $false
        $script:ActiveModeAdjustments.Add("UDP scan disabled")
    }
    if ($EnableIPv6Scan) {
        $EnableIPv6Scan = $false
        $script:ActiveModeAdjustments.Add("IPv6 active scan disabled")
    }
    $script:RunMethodAndApiProbes = $false
    $script:RunPathDiscoveryExpansion = $false
}

$script:NmapExe = ""
if ($NmapExe) {
    $script:NmapExe = Get-NmapExePath -Override $NmapExe
    if (-not $script:NmapExe) {
        Log-Warn "NmapExe override not found: $NmapExe (will try auto-detection next)"
    }
}
if (-not $script:NmapExe) { $script:NmapExe = Get-NmapExePath }
if (-not $SkipNmap -and -not $script:NmapExe) {
    Add-ScanIssue -Operation "Dependency check" -Message "nmap not found on PATH or common install locations. Continuing with -SkipNmap behavior."
    Log-Warn "nmap not found. Continuing without Nmap (equivalent to -SkipNmap). Install via: choco install nmap -y, or ensure Nmap is on PATH, or set -NmapExe to a full path."
    $SkipNmap = $true
} elseif (-not $SkipNmap -and $script:NmapExe) {
    Log-Info "Using Nmap: $script:NmapExe"
}
if ($WebAppTest -and -not (Get-NiktoCommand)) {
    Add-ScanIssue -Operation "Dependency check" -Message "Nikto not found. WebAppTest will be marked FAILED with setup guidance, but the scan will continue."
    Log-Warn "Nikto not found. WebAppTest will be skipped with setup guidance (no hard exit)."
}
try { $uri=$([System.Uri]$TargetUrl); $domain=$uri.Host; $scheme=$uri.Scheme }
catch { Log-Fail "Invalid URL: $TargetUrl"; exit 1 }

$script:ScopeApexDomain = ""
try {
    $script:ScopeApexDomain = Get-ConservativeApexDomain -TargetHost $domain -ExplicitApex $ApexDomain
} catch {
    Add-ScanIssue -Operation "Scope apex" -Message $_.Exception.Message -Phase "Initialization"
    $script:ScopeApexDomain = $domain
    Log-Warn "ApexDomain rejected: $($_.Exception.Message) (falling back to conservative scope=$domain)"
}

# Canonicalize target (follow in-scope redirects) so subsequent checks operate on the actual landing host/scheme.
try {
    $can = Get-CanonicalTarget -StartUrl $TargetUrl -ApexDomain $script:ScopeApexDomain -MaxHops 8 -TimeoutSec ([Math]::Max(6,[int]$TimeoutSec))
    $script:RedirectChain = @($can.Chain)
    $script:CanonicalUrl = [string]$can.FinalUrl
    $script:CanonicalOrigin = [string]$can.FinalOrigin
    $script:CanonicalHost = [string]$can.FinalHost
    $script:CanonicalScheme = [string]$can.FinalScheme

    if ($script:CanonicalUrl -and $script:CanonicalUrl -ne $TargetUrl) {
        Log-Info ("Canonical target: {0}" -f $script:CanonicalUrl)
        if ($can.OffScopeStop) {
            Log-Warn "Redirect chain contained an off-scope hop; canonicalization stopped at last in-scope URL."
            Add-ScanIssue -Operation "Canonical URL" -Message "Stopped at last in-scope URL due to off-scope redirect" -Phase "Initialization"
        }
        # Use canonical URL for the rest of the run (keeps downstream logic consistent).
        $TargetUrl = $script:CanonicalUrl
        try { $uri = [Uri]$TargetUrl; $domain = $uri.Host; $scheme = $uri.Scheme } catch { }
    }
} catch {
    Add-ScanIssue -Operation "Canonical URL" -Message $_.Exception.Message -Phase "Initialization"
}

$script:HttpProxyUrl = $ProxyUrl
$script:HttpMaxRetries = $HttpMaxRetries
$script:MinRequestIntervalMs = $MinRequestIntervalMs

# Apply presets only for parameters the user did not explicitly set.
	if ($Preset -eq "Deep") {
	    if (-not $PSBoundParameters.ContainsKey("NmapTcpProfile")) { $NmapTcpProfile = "Full" }
	    if (-not $PSBoundParameters.ContainsKey("NmapHostTimeoutMin")) { $NmapHostTimeoutMin = 120 }
	    if (-not $PSBoundParameters.ContainsKey("NmapVersionIntensity")) { $NmapVersionIntensity = 9 }
	    if (-not $PSBoundParameters.ContainsKey("NmapScriptTimeoutSec")) { $NmapScriptTimeoutSec = 120 }
	    if (-not $PSBoundParameters.ContainsKey("TimeoutSec")) { $TimeoutSec = 15 }
	    if (-not $PSBoundParameters.ContainsKey("CrawlMaxPages")) { $CrawlMaxPages = 120 }
	    if (-not $PSBoundParameters.ContainsKey("CrawlMaxDepth")) { $CrawlMaxDepth = 2 }
	    if (-not $PSBoundParameters.ContainsKey("CrawlDerivedMaxProbes")) { $CrawlDerivedMaxProbes = 1200 }
	    if (-not $PSBoundParameters.ContainsKey("PathDiscoveryMode")) { $PathDiscoveryMode = "Deep" }
	    if (-not $PSBoundParameters.ContainsKey("MaxDerivedPaths")) { $MaxDerivedPaths = 1200 }
	    if (-not $PSBoundParameters.ContainsKey("FileProbeThreads")) { $FileProbeThreads = 30 }
	}

$targetIPv4 = $null
$targetIPv6 = $null
$targetIP = $null
$targetDisplay = "N/A"
try {
    $addrList = [System.Net.Dns]::GetHostAddresses($domain)
    $targetIPv4 = $addrList |
        Where-Object {$_.AddressFamily -eq 'InterNetwork'} |
        Select-Object -First 1 -ExpandProperty IPAddressToString
    $targetIPv6 = $addrList |
        Where-Object {$_.AddressFamily -eq 'InterNetworkV6'} |
        Select-Object -First 1 -ExpandProperty IPAddressToString
    $targetIP = if ($targetIPv4) { $targetIPv4 } elseif ($targetIPv6) { $targetIPv6 } else { $null }

    $ipTokens = @()
    if ($targetIPv4) { $ipTokens += "IPv4: $targetIPv4" }
    if ($targetIPv6) { $ipTokens += "IPv6: $targetIPv6" }
    if ($ipTokens.Count -gt 0) { $targetDisplay = ($ipTokens -join " | ") }
} catch {
    Add-ScanIssue -Operation "DNS resolve" -Message $_.Exception.Message -Phase "Initialization"
}

Log-Info "Blue Team Assessment Tool v9.0"
Log-Info "Target : $TargetUrl  ($targetDisplay)"
Log-Info "Mode   : $($script:AssessmentMode)"
if ($script:ScopeApexDomain -and $script:ScopeApexDomain -ne $domain) {
    Log-Info "Scope  : apex=$($script:ScopeApexDomain) (derived/user-provided)"
} else {
    Log-Info "Scope  : apex=$domain (conservative default; set -ApexDomain to widen safely)"
}
if ($script:IsPassiveMode) {
    Log-Warn "Passive mode enabled: pentest-like modules are disabled by policy."
    if ($script:ActiveModeAdjustments.Count -gt 0) {
        Log-Info ("Passive mode adjustments: " + (($script:ActiveModeAdjustments | ForEach-Object { [string]$_ }) -join "; "))
    }
} else {
    Log-Warn "AuthorizedActive mode: includes active security testing. Use only with explicit authorization."
}
if ($Preset -eq "Deep") { Log-Warn "Preset: Deep (aggressive coverage; longer runtime)." }
if ($WebAppTest) { Log-Warn "WebAppTest mode ENABLED - active scanning with Nikto." }
if (-not $SkipNmap) { Log-Warn "Nmap scan enabled. Runtime varies widely (often 10-60+ minutes depending on filtering/timeouts)." }
if ($ProxyUrl) { Log-Info "HTTP Proxy: $ProxyUrl" }
	if ($SaveArtifacts) {
	    try {
	        $root = (Resolve-Path ".").Path
	        try {
	            # When -ArtifactsDir is not provided, prefer next-to-script to reduce operator confusion.
	            if (-not $PSBoundParameters.ContainsKey("ArtifactsDir") -and $PSScriptRoot) { $root = [string]$PSScriptRoot }
	        } catch { }
	        if (-not $ArtifactsDir) {
	            $safeDom = ($domain -replace '[^A-Za-z0-9.-]','_')
	            $runTag = [string]$script:RunId
	            try { if ($runTag.Length -gt 8) { $runTag = $runTag.Substring(0,8) } } catch { $runTag = "run" }
	            $ArtifactsDir = Join-Path $root ("Artifacts_{0}_{1}_{2}" -f $safeDom, (Get-Date -Format "yyyyMMdd_HHmmss"), $runTag)
	        } elseif (-not ([System.IO.Path]::IsPathRooted($ArtifactsDir))) {
	            $ArtifactsDir = Join-Path $root $ArtifactsDir
	        }
        New-Item -ItemType Directory -Force -Path $ArtifactsDir | Out-Null
        $script:SaveArtifactsEnabled = $true
        $script:ArtifactsRoot = $ArtifactsDir
        if (-not $reportFileExplicit) {
            # Use per-run report location by default to avoid collisions across parallel scans.
            $ReportFile = Join-Path $ArtifactsDir "Assessment_Report.html"
        }
        Log-Info "Artifacts: $ArtifactsDir"
        try {
            $canon = [ordered]@{
                InputTargetUrl = $script:InputTargetUrl
                CanonicalUrl = $script:CanonicalUrl
                CanonicalHost = $script:CanonicalHost
                CanonicalOrigin = $script:CanonicalOrigin
                RedirectChain = @($script:RedirectChain)
                RedirectSummary = (Summarize-RedirectChain -Chain $script:RedirectChain)
            }
            Write-ArtifactJson -FileName "canonical_target.json" -Object $canon -Depth 6
        } catch { }
    } catch {
        Add-ScanIssue -Operation "Artifacts init" -Message $_.Exception.Message -Phase "Initialization"
        Log-Warn "Artifacts init failed: $($_.Exception.Message)"
        $SaveArtifacts = $false
    }
}
Log-Info "Report : $ReportFile"

if ($WebAppTest) {
    try {
        $script:WslPreflight = Invoke-WslPreflight -TargetHost $domain -Distro $WslDistro
        if ($script:SaveArtifactsEnabled) { Write-ArtifactJson -FileName "wsl_preflight.json" -Object $script:WslPreflight -Depth 6 }
    } catch {
        Add-ScanIssue -Operation "WSL preflight" -Message $_.Exception.Message -Phase "Initialization"
        $script:WslPreflight = $null
    }
}

Set-Coverage "Nmap TCP Scan" $(if ($SkipNmap) {"Skipped"} else {"Planned"}) $(if ($SkipNmap) {"-SkipNmap enabled"} else {"Profile=$NmapTcpProfile, -T$NmapTimingTemplate, version-intensity=$NmapVersionIntensity, max-retries=$NmapMaxRetries, host-timeout=${NmapHostTimeoutMin}m"})
Set-Coverage "Nmap UDP top ports" $(if ($SkipNmap) {"Skipped"} elseif ($EnableUdpScan) {"Planned"} else {"Not enabled"}) $(if ($EnableUdpScan) {"Top $UdpTopPorts UDP ports"} else {"Enable with -EnableUdpScan"})
Set-Coverage "Nmap IPv6 spot check" $(if ($SkipNmap) {"Skipped"} elseif (-not $EnableIPv6Scan) {"Not enabled"} elseif ($targetIPv6) {"Planned"} else {"Not available"}) $(if ($targetIPv6) {$targetIPv6} else {"No AAAA address resolved"})
Set-Coverage "Sensitive file probe" $(if ($SkipFileProbe) {"Skipped"} else {"Planned"}) $(if ($SkipFileProbe) {"-SkipFileProbe enabled"} else {"Path existence validated against baseline response"})
Set-Coverage "Nikto web app test" $(if ($WebAppTest) {"Planned"} else {"Not enabled"}) $(if ($WebAppTest) {"Active scanning mode enabled"} else {"Enable with -WebAppTest"})
Set-Coverage "WSL Nikto preflight" $(if (-not $WebAppTest) {"Not enabled"} elseif (-not $script:WslPreflight) {"Failed"} elseif ($script:WslPreflight.WslPresent) {"Completed"} else {"Failed"}) $(if ($WebAppTest -and $script:WslPreflight) {"wsl=$($script:WslPreflight.WslPresent); nikto=$($script:WslPreflight.NiktoPresent); dns=$($script:WslPreflight.DnsResolveOk); https=$($script:WslPreflight.HttpsFetchOk)"} else {"Runs automatically when -WebAppTest is enabled"})
Set-Coverage "Authenticated crawl" $(if ($CookieHeader) {"Planned"} else {"Not enabled"}) $(if ($CookieHeader) {"Cookie header provided (not stored in report)"} else {"Provide -CookieHeader to enable"})
Set-Coverage "Crawl-derived probe" $(if ($DisableCrawlDerivedProbe) {"Disabled"} else {"Planned"}) $(if ($DisableCrawlDerivedProbe) {"Disabled explicitly"} else {"Derives directories from crawl and probes high-signal files"})
Set-Coverage "Discovered host sweep" $(if ($ScanDiscoveredHosts) {"Planned"} else {"Not enabled"}) $(if ($ScanDiscoveredHosts) {"Scans discovered same-apex hosts (safe HTTP probes only)"} else {"Enable with -ScanDiscoveredHosts"})
Set-Coverage "Active web probes (methods/API/CORS)" $(if ($script:RunMethodAndApiProbes) {"Planned"} else {"Skipped"}) $(if ($script:RunMethodAndApiProbes) {"Method and API/CORS probing enabled"} else {"Skipped in Passive mode"})
Set-Coverage "Path discovery expansion" $(if ($script:RunPathDiscoveryExpansion) {"Planned"} else {"Skipped"}) $(if ($script:RunPathDiscoveryExpansion) {"Mode=$PathDiscoveryMode; MaxDerivedPaths=$MaxDerivedPaths"} else {"Skipped in Passive mode"})
Set-Coverage "Artifacts bundle" $(if ($SaveArtifacts) {"Planned"} else {"Not enabled"}) $(if ($SaveArtifacts) {"Raw outputs will be saved to disk"} else {"Enable with -SaveArtifacts"})

# ════════════════════════════════════════════════════════════
# PHASE 1  WAF Detection
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 1 - WAF Detection"
Log-Info "Phase 1: WAF Detection..."
$p1 = ""
if (-not $SkipNmap) {
	    try {
	        $wafArgs = @("-p","80,443","--script","http-waf-detect,http-waf-fingerprint",$domain)
	        $wafRun = Invoke-NmapWithProgress -NmapArgs $wafArgs -Label "Nmap WAF Detect" -ProgressEverySec ([Math]::Max(10,[int]$NmapProgressEverySec)) -MaxRuntimeSec ([int]([Math]::Max(600, $NmapDiscoveryMaxMinutes * 60)))
	        $wafOut = [string]$wafRun.Output
            if ($wafRun.TimedOut) {
                Add-ScanIssue -Operation "WAF nmap script" -Message ("Timed out after {0} minute(s)." -f $NmapDiscoveryMaxMinutes)
                $p1 += hWarn ("WAF detection timed out after {0} minute(s)." -f $NmapDiscoveryMaxMinutes)
            }
	        if ($script:SaveArtifactsEnabled) { Write-ArtifactText -FileName "waf_detection_nmap.txt" -Content $wafOut }
	        $script:WafEvidence = [ordered]@{ Ran=$true; Detected=$false; Product=""; EvidenceArtifact="waf_detection_nmap.txt" }
	        if ($wafOut -match "WAF detected|Firewall detected") {
	            $wn = if ($wafOut -match "Product:\s*(.+)") {$Matches[1].Trim()} else {"Unknown"}
	            try { $script:WafEvidence.Detected = $true; $script:WafEvidence.Product = [string]$wn } catch { }
	            $p1 += hPass "WAF detected: $wn"
	            Log-Pass "WAF: $wn"
	        } else {
	            $p1 += hWarn "No WAF detected - origin server is directly reachable."
	            Add-Finding "Medium" "No WAF Detected" "Deploy Cloudflare, AWS WAF, or similar." "Nmap scripts http-waf-detect/http-waf-fingerprint did not detect a WAF. Origin appears directly reachable." @("waf_detection_nmap.txt")
	            Log-Warn "No WAF"
	        }
	    } catch {
	        Add-ScanIssue -Operation "WAF nmap script" -Message $_.Exception.Message
	        $p1 += hWarn "WAF detection failed: $(EH $_.Exception.Message)"
	        $script:WafEvidence = [ordered]@{ Ran=$true; Detected=$false; Product=""; EvidenceArtifact="waf_detection_nmap.txt"; Error=(To-OneLine -Value $_.Exception.Message -MaxLen 200) }
	    }
	} else { $p1 += hInfo "WAF check skipped (-SkipNmap)." }
if ($targetDisplay -ne "N/A") { $p1 += hInfo "Resolved IP(s): <code>$(EH $targetDisplay)</code>" }
Add-Section "1. Edge Protection (WAF/CDN)" $p1

# ════════════════════════════════════════════════════════════
# PHASE 2  Subdomain Recon
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 2 - Subdomain Recon"
Log-Info "Phase 2: Subdomain Recon..."
$p2 = ""
$scopeApex = $script:ScopeApexDomain
$allSubs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
[void]$allSubs.Add($domain)
$srcRows = [System.Collections.Generic.List[object[]]]::new()
$ctCount = 0
$sanCount = 0
$dnsCommonCount = 0
$htmlCount = 0

# 1) Certificate Transparency (best coverage, but often blocked/rate-limited in enterprise)
try {
    $ctUrl = "https://crt.sh/?q=%25.$scopeApex&output=json"
    $res = Invoke-RestMethodSafe -Uri $ctUrl -TimeoutSec 15 -Headers @{ }
    $ct = @()
    if ($res -is [string]) {
        try { $ct = $res | ConvertFrom-Json } catch { $ct = @() }
    } else {
        $ct = $res
    }
    # crt.sh name_value fields can include multiple hostnames separated by newlines; split + normalize.
    $subs = @($ct | Select-Object -ExpandProperty name_value -ErrorAction SilentlyContinue) |
        Where-Object { $_ } |
        ForEach-Object { [string]$_ -split '[\s\r\n]+' } |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and $_ -notmatch '\*' } |
        Sort-Object -Unique
    foreach ($s in $subs) { [void]$allSubs.Add($s) }
    $ctCount = $subs.Count
    $srcRows.Add(@("crt.sh (CT)", $(hBadge "OK" "pass"), "$ctCount", "<code>$(EH $ctUrl)</code>"))
} catch {
    Add-ScanIssue -Operation "crt.sh lookup" -Message $_.Exception.Message
    $srcRows.Add(@("crt.sh (CT)", $(hBadge "FAIL" "warn"), "0", "$(EH $_.Exception.Message)"))
}

# 2) Live certificate SANs from the target (no external dependency)
try {
    $sanNames = Get-TlsSanDnsNames -HostName $domain -TimeoutSec 8
    $sanSameApex = $sanNames | Where-Object { $_ -match ([regex]::Escape(".$scopeApex") + "$") -or $_ -ieq $scopeApex } | Sort-Object -Unique
    foreach ($s in $sanSameApex) { [void]$allSubs.Add($s) }
    $sanCount = $sanSameApex.Count
    $srcRows.Add(@("TLS certificate SAN", $(hBadge "OK" "pass"), "$sanCount", "Pulled from the live TLS certificate (SNI)."))
} catch {
    Add-ScanIssue -Operation "TLS SAN extraction" -Message $_.Exception.Message
    $srcRows.Add(@("TLS certificate SAN", $(hBadge "FAIL" "warn"), "0", "$(EH $_.Exception.Message)"))
}

# 3) Low-noise DNS checks for common hostnames (works offline)
$common = @(
    "www","api","app","auth","login","portal","admin","dashboard",
    "cdn","static","assets","media","files","img",
    "dev","test","staging","uat","beta",
    "mail","smtp","imap","pop","owa","webmail",
    "vpn","mfa","sso","id","identity"
)
try {
    $foundCommon = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $common) {
        $h = "$c.$scopeApex"
        if (Try-ResolveHost -HostName $h) { $foundCommon.Add($h) }
    }
    foreach ($s in ($foundCommon | Sort-Object -Unique)) { [void]$allSubs.Add($s) }
    $dnsCommonCount = ($foundCommon | Sort-Object -Unique).Count
    $srcRows.Add(@("DNS common-name sweep", $(hBadge "OK" "pass"), "$dnsCommonCount", "Checked $($common.Count) low-noise hostnames."))
} catch {
    Add-ScanIssue -Operation "DNS common-name sweep" -Message $_.Exception.Message
    $srcRows.Add(@("DNS common-name sweep", $(hBadge "FAIL" "warn"), "0", "$(EH $_.Exception.Message)"))
}

# 4) Same-apex hostnames referenced in HTML (no external dependency)
try {
    $page = Invoke-WebRequestSafe -Uri $TargetUrl -TimeoutSec $TimeoutSec
    $hosts = [regex]::Matches([string]$page.Content, "https?://([A-Za-z0-9.-]+)") | ForEach-Object { $_.Groups[1].Value } |
        Where-Object { $_ -and ($_ -ieq $scopeApex -or $_ -match ([regex]::Escape(".$scopeApex") + "$")) } |
        Sort-Object -Unique
    foreach ($s in $hosts) { [void]$allSubs.Add($s) }
    $htmlCount = $hosts.Count
    $srcRows.Add(@("HTML same-apex links", $(hBadge "OK" "pass"), "$htmlCount", "Extracted from home page HTML."))
} catch {
    Add-ScanIssue -Operation "HTML hostname extraction" -Message $_.Exception.Message
    $srcRows.Add(@("HTML same-apex links", $(hBadge "FAIL" "warn"), "0", "$(EH $_.Exception.Message)"))
}

$subsFinal = @($allSubs) | Where-Object { $_ } | Sort-Object -Unique
$p2 += "<h3>Sources</h3>"
$p2 += hTable @("Source","Status","Count","Notes") $srcRows

if ($subsFinal.Count -gt 0) {
    $p2 += "<p>Discovered <strong>$($subsFinal.Count)</strong> unique same-apex host(s):</p>"
    $p2 += hList ($subsFinal | ForEach-Object {"<code>$(EH $_)</code>"})
    if ($subsFinal.Count -gt 20) {
        Add-Finding "Medium" "Large Attack Surface ($($subsFinal.Count) subdomains)" "Review all subdomains for forgotten/orphaned services."
    }
    Log-Info ("Subdomain recon: {0} found (CT={1}, SAN={2}, DNS-common={3}, HTML={4})" -f $subsFinal.Count, $ctCount, $sanCount, $dnsCommonCount, $htmlCount)
    Set-Coverage "Subdomain recon" "Completed" "$($subsFinal.Count) host(s) discovered (CT=$ctCount, SAN=$sanCount, DNS-common=$dnsCommonCount, HTML=$htmlCount)"
    if ($script:SaveArtifactsEnabled) {
        Write-ArtifactText -FileName "subdomains.txt" -Content (($subsFinal | ForEach-Object { [string]$_ }) -join "`r`n")
    }
} else {
    $p2 += hWarn "No subdomains discovered via CT/SAN/DNS/HTML methods. This can happen if external CT is blocked and the site uses a single-host certificate."
    Log-Warn "Subdomain recon returned 0 results"
    Set-Coverage "Subdomain recon" "Completed" "0 discovered (CT may be blocked; SAN/DNS/HTML had no hits)"
}

# Subdomain takeover detection
$p2 += "<h3>Subdomain Takeover Detection</h3>"
if ($subsFinal.Count -gt 0) {
    $takeoverPatterns = @(
        @{Pattern="github.io";           Service="GitHub Pages"; Sig="There isn't a GitHub Pages site here"}
        @{Pattern="herokuapp.com";       Service="Heroku";       Sig="No such app"}
        @{Pattern="azurewebsites.net";   Service="Azure";        Sig="404 Web Site not found"}
        @{Pattern="s3.amazonaws.com";    Service="AWS S3";       Sig="NoSuchBucket"}
        @{Pattern="zendesk.com";         Service="Zendesk";      Sig="Help Center Closed"}
        @{Pattern="ghost.io";            Service="Ghost";        Sig="Domain not configured"}
        @{Pattern="surge.sh";            Service="Surge";        Sig="project not found"}
        @{Pattern="fastly.net";          Service="Fastly";       Sig="Fastly error: unknown domain"}
        @{Pattern="unbouncepages.com";   Service="Unbounce";     Sig="The requested URL was not found"}
    )
    $toRisks = [System.Collections.Generic.List[PSCustomObject]]::new()
    $subsToScan = @($subsFinal | Select-Object -First 30)
    foreach ($sub in $subsToScan) {
        try {
            $cname = Resolve-DnsName $sub -Type CNAME -ErrorAction SilentlyContinue |
                Select-Object -First 1 -ExpandProperty NameHost -ErrorAction SilentlyContinue
            if (-not $cname) { continue }
            foreach ($tp in $takeoverPatterns) {
                if ($cname -match [regex]::Escape($tp.Pattern)) {
                    try {
                        $tr = Invoke-WebRequestSafe -Uri "https://$sub" -TimeoutSec 8
                        if ($tr.Content -match [regex]::Escape($tp.Sig)) {
                            $toRisks.Add([PSCustomObject]@{Sub=$sub;CNAME=$cname;Service=$tp.Service})
                            Add-Finding "Critical" "Subdomain Takeover Risk: $sub" "Unclaimed $($tp.Service) resource. Register the resource or remove the CNAME immediately." "$sub CNAME -> $cname"
                            Log-Fail "Subdomain takeover: $sub -> $cname"
                        }
                    } catch {}
                }
            }
        } catch {}
    }
    if ($toRisks.Count -gt 0) {
        $trRows = $toRisks | ForEach-Object { ,@($(hBadge "AT RISK" "critical"), "<code>$(EH $_.Sub)</code>", "<code>$(EH $_.CNAME)</code>", $_.Service) }
        $p2 += hAlert "&#9888; $($toRisks.Count) potential subdomain takeover(s) detected!" "danger"
        $p2 += hTable @("Risk","Subdomain","CNAME Target","Service") $trRows
    } else {
        $p2 += hPass "No subdomain takeover vulnerabilities detected ($($subsToScan.Count) subdomain(s) checked against $($takeoverPatterns.Count) services)."
    }
} else {
    $p2 += hInfo "No subdomains discovered - takeover check skipped."
}
Add-Section "2. Internet-Visible Hostnames" $p2

# ════════════════════════════════════════════════════════════
# PHASE 2B  Discovered Host Sweep (Optional)
# ════════════════════════════════════════════════════════════
if ($ScanDiscoveredHosts) {
    Set-Phase "Phase 2B - Discovered Host Sweep"
    Log-Info "Phase 2B: Discovered host sweep (safe HTTP probes)..."

    $p2b = ""
    $p2b += hInfo "Scope enforcement: only hosts within apex <code>$(EH $script:ScopeApexDomain)</code> are scanned. Redirects off-scope are not followed."
    if (-not $ApexDomain -and $script:ScopeApexDomain -eq $domain) {
        $p2b += hWarn "Conservative scope is in effect (apex == target host). If you intended to sweep sibling subdomains, set <code>-ApexDomain</code> explicitly."
    }

    $primaryIps = @()
    if ($targetIPv4) { $primaryIps += $targetIPv4 }
    if ($targetIPv6) { $primaryIps += $targetIPv6 }

    $sweep = Invoke-DiscoveredHostSweep -Hosts $subsFinal -ApexDomain $script:ScopeApexDomain -PrimaryHost $domain -PrimaryIps $primaryIps -MaxHosts $MaxDiscoveredHosts -TimeoutSec ([Math]::Max(6, [int]$TimeoutSec)) -Concurrency $HostSweepConcurrency
    $script:HostSweepResults = $sweep
    if ($script:SaveArtifactsEnabled) { Write-ArtifactJson -FileName "host_sweep_results.json" -Object $sweep -Depth 7 }

    if (-not $sweep -or $sweep.Count -eq 0) {
        $p2b += hWarn "No in-scope hosts were available to sweep (or DNS resolution failed)."
        Set-Coverage "Discovered host sweep" "Failed" "No in-scope hosts resolved/probed"
    } else {
        $rows = $sweep | ForEach-Object {
            $ipTxt = if ($_.ResolvedIPs -and $_.ResolvedIPs.Count -gt 0) { "<code>$(EH (($_.ResolvedIPs -join ', ')))</code>" } else { hBadge "UNRESOLVED" "warn" }
            $priv = if ($_.PrivateIP) { hBadge "PRIVATE IP" "warn" } else { "" }
            $http = if ($_.HttpRedirectsToHttps) { hBadge "YES" "pass" } else { hBadge "NO" "fail" }
            $hsts = if ($_.HSTS) { hBadge "HSTS" "pass" } else { hBadge "no HSTS" "warn" }
            $csp  = if ($_.CSP)  { hBadge "CSP" "pass" }  else { hBadge "no CSP" "warn" }
            $note = @()
            if ($_.Note) { $note += $_.Note }
            if ($_.ResolveError) { $note += ("DNS: " + $_.ResolveError) }
            if ($_.HttpFinalStatus -gt 0) { $note += ("HTTP " + $_.HttpFinalStatus) }
            if ($_.HttpsFinalStatus -gt 0) { $note += ("HTTPS " + $_.HttpsFinalStatus) }
            ,@(
                "<code>$(EH $_.Host)</code>",
                $ipTxt,
                $priv,
                "<code>$(EH $_.Server)</code>",
                $http,
                $hsts + " " + $csp,
                "$(EH ($note -join ' | '))"
            )
        }
        $p2b += hTable @("Host","Resolved IPs","IP Scope","Server","HTTP->HTTPS","Headers","Notes") $rows

        $badHttp = @($sweep | Where-Object { -not $_.HttpRedirectsToHttps -and $_.HttpFinalStatus -in @(200,401,403) })
        if ($badHttp.Count -gt 0) {
            Add-Finding "Medium" "HTTP Exposed on Discovered Host(s) Without HTTPS Redirect" "Redirect all HTTP traffic to HTTPS and enable HSTS where appropriate." ("Hosts: " + (($badHttp | Select-Object -First 10 -ExpandProperty Host) -join ", "))
        }

        Set-Coverage "Discovered host sweep" "Completed" ("Swept {0} host(s) (max={1})" -f $sweep.Count, $MaxDiscoveredHosts)
    }

    Add-Section "2B. Discovered Host Review" $p2b
} else {
    Set-Coverage "Discovered host sweep" "Not enabled" "Enable with -ScanDiscoveredHosts"
}

# ════════════════════════════════════════════════════════════
# PHASE 3  DNS Security
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 3 - DNS Security"
Log-Info "Phase 3: DNS Security..."
$p3 = "<h3>Email Authentication</h3>"

$dnsEv = [ordered]@{
    Domain = $domain
    GeneratedAt = (Get-Date).ToString("o")
    SPF = [ordered]@{ Present=$false; Records=@() }
    DMARC = [ordered]@{ Present=$false; Records=@() }
    DKIM = [ordered]@{ SelectorFound=""; SelectorsTested=@(); Notes="" }
    DNSSEC = [ordered]@{ Present=$false }
    NS = @()
    ZoneTransfer = [ordered]@{ Attempted=$false; Vulnerable=$false; Notes="" }
    CAA = [ordered]@{ Present=$false; Parsed=@(); Source=""; QueryUrl=""; Raw=""; Error="" }
    MtaSts = [ordered]@{ DnsPresent=$false; DnsRaw=@(); PolicyUrl=("https://mta-sts.{0}/.well-known/mta-sts.txt" -f $domain); HttpStatus=-1; Mode=""; PolicySample=""; Error="" }
}

# SPF
$spf = Resolve-DnsName -Name $domain -Type TXT -ErrorAction SilentlyContinue |
    Where-Object {$_.Strings -match "v=spf1"}
if ($spf) {
    $spfRec = $spf.Strings -join " "
    $dnsEv.SPF.Present = $true
    $dnsEv.SPF.Records = @($spf.Strings | ForEach-Object { [string]$_ })
    $p3 += hPass "SPF: <code>$(EH $spfRec)</code>"
    if ($spfRec -match "~all") {
        $p3 += hWarn "SPF uses <code>~all</code> (softfail) - recommend <code>-all</code>"
        Add-Finding "Low" "SPF SoftFail (~all)" "Change to '-all' for hard-fail enforcement." $spfRec @("dns_security_evidence.json")
    }
    Log-Pass "SPF"
} else {
    $p3 += hFail "SPF missing - domain can be spoofed for phishing."
    Add-Finding "High" "Missing SPF Record" "Add TXT: v=spf1 include:provider.com -all" "No TXT record containing v=spf1 was observed for this domain resolver view." @("dns_security_evidence.json")
    Log-Fail "SPF missing"
}

# DMARC
$dmarc = Resolve-DnsName -Name "_dmarc.$domain" -Type TXT -ErrorAction SilentlyContinue |
    Where-Object {$_.Strings -match "v=DMARC1"}
if ($dmarc) {
    $dmarcRec = $dmarc.Strings -join " "
    $dnsEv.DMARC.Present = $true
    $dnsEv.DMARC.Records = @($dmarc.Strings | ForEach-Object { [string]$_ })
    $p3 += hPass "DMARC: <code>$(EH $dmarcRec)</code>"
    if ($dmarcRec -match "p=none") {
        $p3 += hWarn "DMARC policy is <code>p=none</code> (monitor only, no enforcement)"
        Add-Finding "Medium" "DMARC p=none (No Enforcement)" "Change to p=quarantine or p=reject." $dmarcRec @("dns_security_evidence.json")
    }
    Log-Pass "DMARC"
} else {
    $p3 += hFail "DMARC missing - no email policy enforced."
    Add-Finding "High" "Missing DMARC Record" "Add TXT on _dmarc.$($domain): v=DMARC1; p=reject; rua=mailto:dmarc@$domain" "No TXT record containing v=DMARC1 was observed at _dmarc.<domain> for this resolver view." @("dns_security_evidence.json")
    Log-Fail "DMARC missing"
}

# DKIM
$dkimSels = @("default","google","mail","smtp","dkim","k1","selector1","selector2","s1","s2","mandrill","sendgrid")
$dkimOk = $false
$dnsEv.DKIM.SelectorsTested = @($dkimSels)
foreach ($sel in $dkimSels) {
    $dk = Resolve-DnsName "$sel._domainkey.$domain" -Type TXT -ErrorAction SilentlyContinue |
        Where-Object {$_.Strings -match "v=DKIM1"}
    if ($dk) { $p3 += hPass "DKIM selector <code>$sel</code> found."; $dkimOk=$true; $dnsEv.DKIM.SelectorFound=[string]$sel; Log-Pass "DKIM ($sel)"; break }
}
if (-not $dkimOk) {
    $p3 += hWarn "DKIM: no common selectors found (checked: $($dkimSels -join ', '))."
    $dnsEv.DKIM.Notes = "No v=DKIM1 TXT record found for common selectors. DKIM cannot be conclusively assessed without the correct selector(s)."
    Add-Finding "Low" "DKIM Not Confirmed (Common Selectors Not Found)" "Verify DKIM by checking the selector used by your mail provider (e.g., selector1._domainkey). Configure DKIM signing and alignment." ("Selectors tested: " + ($dkimSels -join ", ")) @("dns_security_evidence.json")
}

# DNSSEC
$dnssec = Resolve-DnsName -Name $domain -Type DNSKEY -ErrorAction SilentlyContinue
$dnsEv.DNSSEC.Present = [bool]$dnssec
$p3 += if ($dnssec) { hPass "DNSSEC enabled." } else { hInfo "DNSSEC not detected from this resolver." }

# Zone Transfer
$p3 += "<h3>Zone Transfer Test</h3>"
$ns = Resolve-DnsName -Name $domain -Type NS -ErrorAction SilentlyContinue |
    Where-Object {$_.Type -eq "NS"} | Select-Object -ExpandProperty NameHost -ErrorAction SilentlyContinue
try { $dnsEv.NS = @($ns | ForEach-Object { [string]$_ }) } catch { }
		if ($ns -and -not $SkipNmap) {
		    $dnsEv.ZoneTransfer.Attempted = $true
		    $ztVuln = $false
		    foreach ($n in $ns) {
		        try {
		            $ztArgs = @("--script","dns-zone-transfer","-p","53","--script-args",("dns-zone-transfer.domain={0}" -f $domain),$n)
			            $ztRun = Invoke-NmapWithProgress -NmapArgs $ztArgs -Label ("Nmap Zone Transfer ({0})" -f $n) -ProgressEverySec ([Math]::Max(10,[int]$NmapProgressEverySec)) -MaxRuntimeSec ([int]([Math]::Max(600, $NmapDiscoveryMaxMinutes * 60)))
			            $zt = [string]$ztRun.Output
                        if ($ztRun.TimedOut) {
                            Add-ScanIssue -Operation ("DNS zone transfer test ({0})" -f $n) -Message ("Timed out after {0} minute(s)." -f $NmapDiscoveryMaxMinutes)
                        }
			            if ($zt -match "dns-zone-transfer:" -and $zt -notmatch "ERROR|failed|refused") {
		                $p3 += hFail "Zone Transfer ALLOWED on <code>$n</code> - full DNS zone exposed!"
		                Add-Finding "Critical" "DNS Zone Transfer Allowed ($n)" "Restrict AXFR to authorised secondaries only." $n @("dns_security_evidence.json")
		                $ztVuln = $true; Log-Fail "Zone transfer on $n"
		            }
		        } catch {
	            Add-ScanIssue -Operation "DNS zone transfer test ($n)" -Message $_.Exception.Message
	        }
	    }
	    if (-not $ztVuln) { $p3 += hPass "Zone transfer refused on all nameservers."; Log-Pass "Zone transfer refused" }
	    $dnsEv.ZoneTransfer.Vulnerable = [bool]$ztVuln
	} elseif ($SkipNmap) { $p3 += hInfo "Zone transfer skipped (-SkipNmap)." }
	else { $p3 += hInfo "Could not resolve nameservers." }

# CAA record (use DNS-over-HTTPS for broad compatibility; many Windows nslookup builds don't support CAA queries)
$p3 += "<h3>Certificate Authority Authorization (CAA)</h3>"
$caaRecs = @()
$caaOk = $false
foreach ($ep in @(
    @{ Name="Cloudflare DoH"; Url=("https://cloudflare-dns.com/dns-query?name={0}&type=CAA" -f $domain) },
    @{ Name="Google DoH";     Url=("https://dns.google/resolve?name={0}&type=CAA" -f $domain) }
)) {
    try {
        $dnsEv.CAA.Source = [string]$ep.Name
        $dnsEv.CAA.QueryUrl = [string]$ep.Url
        $resp = Invoke-RestMethodSafe -Uri $ep.Url -TimeoutSec 12 -Headers @{ "Accept" = "application/dns-json" }
        $dnsEv.CAA.Raw = ($resp | ConvertTo-Json -Depth 8)
        $ans = @()
        try { if ($resp.Answer) { $ans = @($resp.Answer) } } catch { $ans = @() }
        $data = @()
        foreach ($a in $ans) {
            try { if ($a.data) { $data += @([string]$a.data) } } catch { }
        }
        $caaRecs = @($data | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $caaOk = $true
        break
    } catch {
        $dnsEv.CAA.Error = (To-OneLine -Value $_.Exception.Message -MaxLen 240)
        continue
    }
}
if ($caaOk) {
    if ($caaRecs.Count -gt 0) {
        $dnsEv.CAA.Present = $true
        $dnsEv.CAA.Parsed = @($caaRecs | ForEach-Object { [string]$_ })
        $p3 += hPass "CAA record(s) found - certificate issuance restricted to authorized CAs."
        $p3 += hList ($caaRecs | ForEach-Object { "<code>$(EH $_)</code>" })
        Log-Pass "CAA"
    } else {
        $p3 += hWarn "No CAA DNS record - any Certificate Authority can issue certs for this domain."
        Add-Finding "Low" "Missing CAA DNS Record" "Add CAA records to restrict certificate issuance. Example: 0 issue 'letsencrypt.org'" "DoH query returned no CAA records." @("dns_security_evidence.json")
        Log-Warn "No CAA"
    }
} else {
    $p3 += hInfo "CAA check inconclusive (DoH query failed)."
    Add-ScanIssue -Operation "CAA DNS lookup" -Message $dnsEv.CAA.Error
}

# MTA-STS
	$p3 += "<h3>MTA-STS (Email Transport Security)</h3>"
	try {
	    $mtaStsDns = Resolve-DnsName "_mta-sts.$domain" -Type TXT -ErrorAction SilentlyContinue |
	        Where-Object { $_.Strings -match "v=STSv1" }
	    $mtaStsResp = $null
	    try { $mtaStsResp = Invoke-WebRequestSafe -Uri "https://mta-sts.$($domain)/.well-known/mta-sts.txt" -TimeoutSec 10 } catch {}
	    try {
	        $dnsEv.MtaSts.DnsPresent = [bool]$mtaStsDns
	        $dnsEv.MtaSts.DnsRaw = @($mtaStsDns | ForEach-Object { $_.Strings -join " " })
	        if ($mtaStsResp) {
	            $dnsEv.MtaSts.HttpStatus = [int]$mtaStsResp.StatusCode
	            $sample = [string]$mtaStsResp.Content
	            if ($sample.Length -gt 1200) { $sample = $sample.Substring(0,1200) + "..." }
	            $dnsEv.MtaSts.PolicySample = $sample
	        }
	    } catch { }
	    if ($mtaStsDns -and $mtaStsResp -and $mtaStsResp.StatusCode -eq 200) {
	        $mtaMode = if ($mtaStsResp.Content -match "mode:\s*(\w+)") { $Matches[1] } else { "unknown" }
	        $dnsEv.MtaSts.Mode = [string]$mtaMode
	        if ($mtaMode -eq "enforce") {
	            $p3 += hPass "MTA-STS mode:enforce configured - SMTP downgrade attacks blocked."
	        } elseif ($mtaMode -eq "testing") {
	            $p3 += hWarn "MTA-STS mode:testing (policy not enforced - reporting only)."
	            Add-Finding "Low" "MTA-STS mode:testing Not Enforced" "Change to mode:enforce to actively prevent SMTP downgrade attacks." "" @("dns_security_evidence.json")
	        } else {
	            $p3 += hWarn "MTA-STS mode is '$mtaMode'."
	            Add-Finding "Low" "MTA-STS Not Enforced (mode:$mtaMode)" "Change to mode:enforce." "" @("dns_security_evidence.json")
	        }
	        Log-Pass "MTA-STS (mode:$mtaMode)"
	    } elseif ($mtaStsDns) {
	        $p3 += hWarn "MTA-STS DNS record found but policy file missing at https://mta-sts.$($domain)/.well-known/mta-sts.txt"
	        Add-Finding "Low" "MTA-STS Policy File Missing" "Publish the mta-sts.txt policy file at the well-known URL." "" @("dns_security_evidence.json")
	        Log-Warn "MTA-STS DNS found, policy missing"
	    } else {
	        $p3 += hInfo "MTA-STS not configured - no protection against SMTP downgrade attacks on inbound email."
	        Add-Finding "Low" "MTA-STS Not Configured" "Deploy MTA-STS to protect inbound email from downgrade attacks." "" @("dns_security_evidence.json")
	        Log-Info "MTA-STS not found"
	    }
	} catch {
	    $p3 += hInfo "MTA-STS check inconclusive."
	    try { $dnsEv.MtaSts.Error = (To-OneLine -Value $_.Exception.Message -MaxLen 240) } catch { }
	    Add-ScanIssue -Operation "MTA-STS check" -Message $_.Exception.Message
	}

Write-ArtifactJson -FileName "dns_security_evidence.json" -Object $dnsEv -Depth 8
$script:DnsEvidence = $dnsEv

Add-Section "3. Email & DNS Trust Controls" $p3

# ════════════════════════════════════════════════════════════
# PHASE 4  Web Hygiene
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 4 - Web Hygiene"
Log-Info "Phase 4: Web Hygiene..."
$p4 = ""
try {
    # Capture both HEAD and GET because some stacks apply headers inconsistently by method (Nikto uses GET).
	    $headEv = Get-WebResponseEvidence -Uri $TargetUrl -Method "HEAD" -TimeoutSec $TimeoutSec -Headers $null
	    $getEv  = Get-WebResponseEvidence -Uri $TargetUrl -Method "GET"  -TimeoutSec $TimeoutSec -Headers $null
	    if ($script:SaveArtifactsEnabled) {
	        Write-ArtifactJson -FileName "web_response_head.json" -Object $headEv -Depth 6
	        Write-ArtifactJson -FileName "web_response_get.json"  -Object $getEv  -Depth 6
	    }
	    $script:WebEvidenceHead = $headEv
	    $script:WebEvidenceGet  = $getEv
	    $hHead = @{}
	    $hGet  = @{}
	    try { foreach ($k in $headEv.Headers.Keys) { $hHead[[string]$k] = $headEv.Headers[$k] } } catch { }
	    try { foreach ($k in $getEv.Headers.Keys)  { $hGet[[string]$k]  = $getEv.Headers[$k] } } catch { }
	    # Do not use output-based selection for hashtables (empty hashtables enumerate to no output).
	    $useH = $hHead
	    if ($hGet.Count -gt 0) { $useH = $hGet }
	    if (-not $useH) { $useH = @{} }
	    if ($useH -isnot [hashtable]) {
	        # Defensive: ensure header map supports ContainsKey/indexing even if upstream types change.
	        try {
	            $tmp = @{}
	            if ($useH -is [System.Collections.IDictionary]) {
	                foreach ($k in $useH.Keys) { $tmp[[string]$k] = $useH[$k] }
	            }
	            $useH = $tmp
	            Add-ScanIssue -Operation "Web header evidence map" -Message ("Normalized unexpected header-map type to hashtable: {0}" -f $useH.GetType().FullName)
	        } catch {
	            $useH = @{}
	            Add-ScanIssue -Operation "Web header evidence map" -Message ("Header-map normalization failed: {0}" -f (To-OneLine -Value $_.Exception.Message -MaxLen 200))
	        }
	    }

    # Security headers table
    $p4 += "<h3>Security Headers</h3>"
    $secH = [ordered]@{
        "Strict-Transport-Security"         = @{Risk="High";   Rec="max-age=31536000; includeSubDomains; preload"}
        "Content-Security-Policy"           = @{Risk="Medium"; Rec="default-src 'self'"}
        "X-Frame-Options"                   = @{Risk="Medium"; Rec="DENY"}
        "X-Content-Type-Options"            = @{Risk="Low";    Rec="nosniff"}
        "Referrer-Policy"                   = @{Risk="Low";    Rec="strict-origin-when-cross-origin"}
        "Permissions-Policy"                = @{Risk="Low";    Rec="geolocation=(), microphone=(), camera=()"}
        "Cross-Origin-Opener-Policy"        = @{Risk="Medium"; Rec="same-origin"}
        "Cross-Origin-Embedder-Policy"      = @{Risk="Low";    Rec="require-corp"}
        "Cross-Origin-Resource-Policy"      = @{Risk="Low";    Rec="same-origin"}
        "X-Permitted-Cross-Domain-Policies" = @{Risk="Low";    Rec="none"}
    }
    $hRows = @()
    foreach ($hk in $secH.Keys) {
        $m = $secH[$hk]
        if ($useH.ContainsKey($hk)) {
            $val = [string]$useH[$hk]
            if ($val.Length -gt 70) { $val = $val.Substring(0,67) + "..." }
            $hRows += ,@($(hBadge "PASS" "pass"), "<code>$hk</code>", "<code>$(EH $val)</code>")
        } else {
            $hRows += ,@($(hBadge "FAIL" "fail"), "<code>$hk</code>", "Missing - add: <code>$(EH $m.Rec)</code>")
            Add-Finding $m.Risk "Missing Header: $hk" "Add: $hk`: $($m.Rec)" ("Observed via " + $(if ($hGet.Count -gt 0) { "GET" } else { "HEAD" }) + " on $TargetUrl") @("web_response_get.json","web_response_head.json")
        }
    }
    $p4 += hTable @("Status","Header","Value / Recommendation") $hRows

    # Detect method-dependent inconsistencies (helps explain Nikto vs header evidence conflicts).
    $diffs = [System.Collections.Generic.List[string]]::new()
    foreach ($hk in $secH.Keys) {
        $inG = $hGet.ContainsKey($hk)
        $inH = $hHead.ContainsKey($hk)
        if ($inG -ne $inH) { $diffs.Add("$hk presence differs (GET=$inG, HEAD=$inH)") ; continue }
        if ($inG -and $inH) {
            $gv = [string]$hGet[$hk]
            $hv = [string]$hHead[$hk]
            if ($gv -ne $hv) { $diffs.Add("$hk value differs (GET vs HEAD)") }
        }
    }
    if ($diffs.Count -gt 0) {
        $p4 += hWarn ("Security headers appear inconsistent between GET and HEAD ({0})." -f ($diffs -join "; "))
        Add-Finding "Low" "Inconsistent Security Headers (GET vs HEAD)" "Ensure security headers are applied consistently for all methods (at minimum GET/HEAD)." ($diffs -join "; ") @("web_response_get.json","web_response_head.json")
    }

    # HSTS / CSP quality analysis (customer-expected)
    $p4 += "<h3 style='margin-top:16px'>Header Quality (HSTS / CSP)</h3>"
    $hstsVal = ""
    $cspVal  = ""
    $cspRoVal = ""
    $xfoVal = ""
    try { if ($useH.ContainsKey("Strict-Transport-Security")) { $hstsVal = [string]$useH["Strict-Transport-Security"] } } catch { }
    try { if ($useH.ContainsKey("Content-Security-Policy")) { $cspVal = [string]$useH["Content-Security-Policy"] } } catch { }
    try { if ($useH.ContainsKey("Content-Security-Policy-Report-Only")) { $cspRoVal = [string]$useH["Content-Security-Policy-Report-Only"] } } catch { }
    try { if ($useH.ContainsKey("X-Frame-Options")) { $xfoVal = [string]$useH["X-Frame-Options"] } } catch { }

	    $qualRows = [System.Collections.Generic.List[object[]]]::new()
	    if ($hstsVal) {
	        $qualRows.Add(@("<code>HSTS</code>", (hBadge "PRESENT" "pass"), "<code>$(EH ($hstsVal.Substring(0,[Math]::Min(90,$hstsVal.Length))))</code>"))
	        foreach ($fx in (Analyze-HstsHeader -HstsValue $hstsVal)) {
	            Add-Finding $fx.Risk $fx.Title $fx.Rec (To-OneLine -Value $fx.Evidence -MaxLen 180)
	            $qualRows.Add(@("<code>HSTS</code>", (hBadge $fx.Risk (RiskClass $fx.Risk)), "$(EH $fx.Title)"))
	        }
	    } else {
	        $qualRows.Add(@("<code>HSTS</code>", (hBadge "MISSING" "fail"), "Missing Strict-Transport-Security"))
	    }

	    if ($cspVal) {
	        $qualRows.Add(@("<code>CSP</code>", (hBadge "PRESENT" "pass"), "<code>$(EH ($cspVal.Substring(0,[Math]::Min(90,$cspVal.Length))))</code>"))
	        foreach ($fx in (Analyze-CspHeader -CspValue $cspVal -XfoValue $xfoVal)) {
	            Add-Finding $fx.Risk $fx.Title $fx.Rec (To-OneLine -Value $fx.Evidence -MaxLen 180)
	            $qualRows.Add(@("<code>CSP</code>", (hBadge $fx.Risk (RiskClass $fx.Risk)), "$(EH $fx.Title)"))
	        }
	    } elseif ($cspRoVal) {
	        $qualRows.Add(@("<code>CSP</code>", (hBadge "REPORT-ONLY" "warn"), "<code>$(EH ($cspRoVal.Substring(0,[Math]::Min(90,$cspRoVal.Length))))</code>"))
	        foreach ($fx in (Analyze-CspHeader -CspValue $cspRoVal -XfoValue $xfoVal -ReportOnly)) {
	            Add-Finding $fx.Risk $fx.Title $fx.Rec (To-OneLine -Value $fx.Evidence -MaxLen 180)
	            $qualRows.Add(@("<code>CSP</code>", (hBadge $fx.Risk (RiskClass $fx.Risk)), "$(EH $fx.Title)"))
	        }
	    } else {
	        $qualRows.Add(@("<code>CSP</code>", (hBadge "MISSING" "fail"), "Missing Content-Security-Policy"))
	    }
	    $p4 += hTable @("Control","Status","Notes") $qualRows

    # Info-leaking headers
    $p4 += "<h3 style='margin-top:16px'>Information Disclosure Headers</h3>"
    $leaky = @("Server","X-Powered-By","X-AspNet-Version","X-AspNetMvc-Version","X-Generator","X-Drupal-Cache","Via")
    $leakFound = $false
    foreach ($lh in $leaky) {
        if ($useH.ContainsKey($lh)) {
            $val = [string]$useH[$lh]
            $p4 += hWarn "<strong>$lh</strong>: <code>$(EH $val)</code> - reveals technology stack."
            Add-Finding "Low" "Info Disclosure: $lh" "Remove or sanitize the $lh response header." $val @("web_response_get.json","web_response_head.json")
            $leakFound = $true
        }
    }
	    if (-not $leakFound) { $p4 += hPass "No technology-disclosing response headers found." }
	
	    # Cookies
	    if ($useH.ContainsKey("Set-Cookie")) {
	        $p4 += "<h3 style='margin-top:16px'>Cookie Security</h3>"
	        $cks = $useH["Set-Cookie"]; if ($cks -is [string]) {$cks=@($cks)}
	        $cRows = @()
	        foreach ($c in $cks) {
	            $cn  = ($c -split "=")[0].Trim()
            $sec = $c -match "\bSecure\b"
            $ho  = $c -match "\bHttpOnly\b"
            $ss  = if ($c -match "SameSite=(\w+)") {$Matches[1]} else {"Missing"}
            $dom = if ($c -match "(?i)\bDomain=([^;]+)") { $Matches[1].Trim() } else { "" }
            $pth = if ($c -match "(?i)\bPath=([^;]+)") { $Matches[1].Trim() } else { "" }
            $secI  = if ($sec) {hBadge "YES" "pass"} else {hBadge "NO" "fail"}
            $hoI   = if ($ho)  {hBadge "YES" "pass"} else {hBadge "NO" "fail"}
            $ssI   = switch ($ss) {"Strict"{hBadge "Strict" "pass"}"Lax"{hBadge "Lax" "pass"}"None"{hBadge "None" "warn"}default{hBadge "Missing" "fail"}}
            $ok    = $sec -and $ho -and $ss -ne "Missing"
            $status = if ($ok) {hBadge "Secure" "pass"} else {hBadge "Insecure" "fail"}
            $notes = [System.Collections.Generic.List[string]]::new()
            if ($ss -eq "None" -and -not $sec) {
                $notes.Add("SameSite=None without Secure")
                Add-Finding "High" "Cookie SameSite=None Without Secure: $cn" "If SameSite=None is required, the cookie must also be Secure. Otherwise use Lax/Strict." $cn
            }
            if ($dom) {
                $notes.Add("Domain=$dom")
                if ($cn -match "(?i)session|sid|auth|token") {
                    Add-Finding "Low" "Session Cookie Uses Domain Attribute: $cn" "Avoid Domain= on session cookies unless required (wider cookie scope increases risk). Prefer host-only cookies." ("Domain=" + $dom)
                }
            }
            if ($pth) { $notes.Add("Path=$pth") }
            if ($cn -match "^__Host-" -and ($dom -or ($pth -and $pth -ne "/") -or -not $sec)) {
                Add-Finding "Medium" "__Host- Cookie Prefix Misused: $cn" "__Host- cookies must be Secure, Path=/, and must not include Domain=. Fix cookie attributes or remove the prefix." $cn
            }
            if ($cn -match "^__Secure-" -and -not $sec) {
                Add-Finding "Medium" "__Secure- Cookie Prefix Misused: $cn" "__Secure- cookies must include Secure. Fix cookie attributes or remove the prefix." $cn
            }
            $noteStr = ($notes -join "; ")
            $cRows += ,@("<code>$cn</code>", $secI, $hoI, $ssI, "$(EH $noteStr)", $status)
            if (-not $sec -or -not $ho) {
                $miss = @(); if (-not $sec){$miss+="Secure"}; if (-not $ho){$miss+="HttpOnly"}; if ($ss -eq "Missing"){$miss+="SameSite"}
                Add-Finding "Medium" "Insecure Cookie: $cn" "Add missing flags: $($miss -join ', ')" $c.Substring(0,[Math]::Min(100,$c.Length))
            }
        }
        $p4 += hTable @("Cookie","Secure","HttpOnly","SameSite","Scope / Notes","Status") $cRows
    }

    # CORS quick check (direct probe against canonical URL)
    $p4 += "<h3 style='margin-top:16px'>CORS Quick Check</h3>"
    if ($script:RunMethodAndApiProbes) {
        $cors = Test-CorsPolicy -Url $TargetUrl -ProbeOrigin "https://evil.example" -TimeoutSec ([Math]::Max(8,[int]$TimeoutSec))
        if (-not $cors.Ok) {
            $p4 += hInfo "CORS probe inconclusive (HTTP $($cors.Status))."
            Add-ScanIssue -Operation "CORS probe" -Message ("HTTP {0}: {1}" -f $cors.Status, $cors.Error)
        } elseif (-not $cors.ACAO) {
            $p4 += hPass "No Access-Control-Allow-Origin header observed on the main response."
        } else {
            $p4 += hInfo ("ACAO=<code>{0}</code> ACAC=<code>{1}</code> Vary=<code>{2}</code>" -f (EH $cors.ACAO), (EH $cors.ACAC), (EH $cors.Vary))
            $acao = $cors.ACAO.Trim()
            $acac = $cors.ACAC.Trim().ToLowerInvariant()
            if ($acao -eq "*" -and $acac -eq "true") {
                $p4 += hFail "CORS misconfiguration: wildcard origin (<code>*</code>) with credentials."
                Add-Finding "High" "CORS: Wildcard Origin With Credentials" "Do not combine ACAO:* with credentials. Restrict origins explicitly and avoid credentials unless required." ("ACAO=*; ACAC=true")
            } elseif ($acao -eq $cors.Origin) {
                $sev = $(if ($acac -eq "true") { "High" } else { "Medium" })
                $p4 += hWarn "CORS appears to reflect arbitrary Origin."
                Add-Finding $sev "CORS: Origin Reflection" "Do not reflect Origin. Use an allowlist of trusted origins and set Vary: Origin when appropriate." ("ACAO=" + $acao + "; ACAC=" + $acac)
            } else {
                $p4 += hPass "CORS header present, but does not obviously reflect a hostile origin in this quick check."
            }
        }
    } else {
        $p4 += hInfo "CORS active-origin probing skipped in Passive mode."
    }

    # HTTPS check
    if ($scheme -eq "http") {
        try {
            Invoke-WebRequestSafe -Uri ($TargetUrl -replace "^http://","https://") -Method Head -TimeoutSec $TimeoutSec | Out-Null
            $p4 += hPass "HTTPS is available."
        } catch {
            $p4 += hFail "HTTPS unavailable - site does not respond on port 443."
            Add-Finding "Critical" "HTTPS Not Available" "Enable TLS/HTTPS immediately."
        }
    }
} catch {
    Add-ScanIssue -Operation "Web hygiene HEAD request" -Message $_.Exception.Message
    $p4 = hAlert "Web hygiene check failed: $(EH $_.Exception.Message)" "warn"
    Log-Warn "Web hygiene failed: $($_.Exception.Message)"
}

# TLS Certificate Inspection (native .NET - works without nmap)
$p4 += "<h3>TLS Certificate</h3>"
$tlsCert = Get-TlsCertDetails -HostName $domain -Port 443 -TimeoutSec $TimeoutSec
if ($tlsCert) {
    $certExpiry   = $tlsCert.NotAfter
    $daysLeft     = [int]($certExpiry - (Get-Date)).TotalDays
    $certIssuer   = $tlsCert.Issuer
    $certSubject  = $tlsCert.Subject
    $certSigAlg   = $tlsCert.SignatureAlgorithm.FriendlyName
    $isSelfSigned = ($tlsCert.Issuer -eq $tlsCert.Subject)
    $certKeySize  = 0
    try { $certKeySize = $tlsCert.PublicKey.Key.KeySize } catch {}

    # Expiry
    if ($daysLeft -le 0) {
        $p4 += hFail "Certificate EXPIRED $([Math]::Abs($daysLeft)) day(s) ago!"
        Add-Finding "Critical" "TLS Certificate Expired" "Replace the certificate immediately." $certIssuer
    } elseif ($daysLeft -le 7) {
        $p4 += hFail "Certificate expires in <strong>$daysLeft day(s)</strong> on $($certExpiry.ToString('yyyy-MM-dd')) - renew IMMEDIATELY!"
        Add-Finding "Critical" "TLS Certificate Expiring in $daysLeft Days" "Renew immediately - browsers will block traffic in $daysLeft days." $certIssuer
    } elseif ($daysLeft -le 30) {
        $p4 += hWarn "Certificate expires in $daysLeft day(s) on $($certExpiry.ToString('yyyy-MM-dd')). Renew soon."
        Add-Finding "High" "TLS Certificate Expiring Soon ($daysLeft days)" "Schedule certificate renewal before expiry." $certIssuer
    } else {
        $p4 += hPass "Certificate valid for $daysLeft more day(s) (expires $($certExpiry.ToString('yyyy-MM-dd')))."
    }

    # Self-signed
    if ($isSelfSigned) {
        $p4 += hFail "Self-signed certificate - browsers will show security warnings for all visitors!"
        Add-Finding "High" "Self-Signed TLS Certificate" "Replace with a certificate from a trusted CA (Let's Encrypt is free)." $certSubject
    } else {
        $p4 += hPass "Issued by trusted CA: <code>$(EH $certIssuer)</code>"
    }

    # Signature algorithm
    if ($certSigAlg -match "(?i)sha1|md5|md2") {
        $p4 += hFail "Weak certificate signature algorithm: <code>$(EH $certSigAlg)</code>"
        Add-Finding "High" "Weak Certificate Signature Algorithm ($certSigAlg)" "Reissue certificate using SHA-256 or stronger." $certSubject
    } elseif ($certSigAlg) {
        $p4 += hPass "Signature algorithm: <code>$(EH $certSigAlg)</code>"
    }

    # Key size
    if ($certKeySize -gt 0) {
        if ($certKeySize -lt 2048) {
            $p4 += hFail "Weak key size: $certKeySize bits (minimum RSA 2048 / EC 256 required)"
            Add-Finding "High" "Weak TLS Certificate Key Size ($certKeySize bits)" "Reissue certificate with RSA 2048+ or EC P-256+ key." $certSubject
        } else {
            $p4 += hPass "Key size: $certKeySize bits"
        }
    }
    Set-Coverage "TLS certificate inspection" "Completed" "Expiry in $daysLeft days; Alg: $certSigAlg; KeySize: $certKeySize"
    Log-Pass "TLS cert: $daysLeft days, alg=$certSigAlg, keySize=$certKeySize"
} else {
    $p4 += hInfo "TLS certificate inspection unavailable (port 443 unreachable or non-HTTPS target)."
    Set-Coverage "TLS certificate inspection" "Not available" "Port 443 unreachable or non-HTTPS"
}

Add-Section "4. Website Security Configuration" $p4

# ════════════════════════════════════════════════════════════
# PHASE 5  robots.txt, sitemap.xml, HTTP Methods
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 5 - Recon and Methods"
Log-Info "Phase 5: robots.txt / sitemap / HTTP methods..."
$p5 = ""

# robots.txt
try {
    $rob = Invoke-WebRequestSafe -Uri "$TargetUrl/robots.txt" -TimeoutSec $TimeoutSec
    if ($rob.StatusCode -eq 200) {
        $disallowed = ($rob.Content -split "`n") | Where-Object {$_ -match "^Disallow:"} |
            ForEach-Object {($_ -split ":\s*",2)[1].Trim()} | Where-Object {$_}
        $script:RobotsDisallowPaths = @(
            $disallowed |
                ForEach-Object { Normalize-PathCandidate -Value $_ -ExpectedHost "" } |
                Where-Object { $_ } |
                Sort-Object -Unique
        )
        $p5 += "<h3>robots.txt</h3>"
        $p5 += hPass "robots.txt found. <strong>$($disallowed.Count)</strong> Disallow entries (hidden paths):"
        if ($disallowed) { $p5 += hList ($disallowed | ForEach-Object {"<code>$(EH $_)</code>"}) }
        $sensitive = $disallowed | Where-Object {$_ -match "admin|backup|config|private|secret|api|internal|staging|test|debug|login|dev"}
        if ($sensitive) {
            $p5 += hWarn "Sensitive Disallow paths detected - these paths exist and are being hidden:"
            $p5 += hList ($sensitive | ForEach-Object {"<code>$(EH $_)</code>"})
            Add-Finding "Medium" "Sensitive Paths in robots.txt" "robots.txt reveals hidden endpoints. Remove sensitive paths and protect them server-side." ($sensitive -join ", ")
        }
        Log-Pass "robots.txt parsed - $($disallowed.Count) disallow entries"
    }
} catch {
    $code = Get-ExceptionStatusCode $_
    if ($null -eq $code) { Add-ScanIssue -Operation "robots.txt request" -Message $_.Exception.Message }
    $script:RobotsDisallowPaths = @()
    $p5 += hInfo "robots.txt not found or inaccessible."
}

# sitemap.xml
try {
    $sm = Invoke-WebRequestSafe -Uri "$TargetUrl/sitemap.xml" -TimeoutSec $TimeoutSec
    if ($sm.StatusCode -eq 200) {
        $smUrls = [regex]::Matches($sm.Content,'<loc>([^<]+)</loc>') | ForEach-Object {$_.Groups[1].Value}
        $script:SitemapUrls = @($smUrls | Where-Object { $_ } | Sort-Object -Unique)
        $p5 += "<h3>sitemap.xml</h3>"
        $p5 += hPass "sitemap.xml found - $($smUrls.Count) URLs. Useful for attack surface mapping."
        $stagingUrls = $smUrls | Where-Object {$_ -match "staging|dev|test|uat|beta"}
        if ($stagingUrls) {
            $p5 += hWarn "Staging/dev URLs found in sitemap:"
            $p5 += hList ($stagingUrls | ForEach-Object {"<code>$(EH $_)</code>"})
            Add-Finding "Medium" "Dev/Staging URLs in Sitemap" "Remove staging URLs from public sitemap." ($stagingUrls -join ", ")
        }
    }
} catch {
    $code = Get-ExceptionStatusCode $_
    if ($null -eq $code) { Add-ScanIssue -Operation "sitemap.xml request" -Message $_.Exception.Message }
    $script:SitemapUrls = @()
    $p5 += hInfo "sitemap.xml not found."
}

# HTTP Methods
$p5 += "<h3>HTTP Method Testing</h3>"
if ($script:RunMethodAndApiProbes) {
    $methodRows = @()
    foreach ($method in @("OPTIONS","PUT","DELETE","TRACE","PATCH")) {
        try {
            $mr = Invoke-WebRequestSafe -Uri $TargetUrl -Method $method -TimeoutSec 8
            $dangerous = $method -in @("PUT","DELETE","TRACE")
            $badge = if ($dangerous) {hBadge "ENABLED" "fail"} else {hBadge "$($mr.StatusCode)" "warn"}
            $methodRows += ,@("<code>$method</code>", $badge, "HTTP $($mr.StatusCode)")
            if ($dangerous) {
                Add-Finding "High" "Dangerous HTTP Method Enabled: $method" "Disable the $method method in your web server configuration." "Returned HTTP $($mr.StatusCode)"
            }
        } catch {
            $sc = Get-ExceptionStatusCode $_
            if ($null -eq $sc) { Add-ScanIssue -Operation "HTTP method probe ($method)" -Message $_.Exception.Message }
            $code = if ($null -ne $sc) {$sc} else {"ERR"}
            $badge = if ($code -in @(405,501)) {hBadge "DISABLED" "pass"} else {hBadge "$code" "info"}
            $methodRows += ,@("<code>$method</code>", $badge, "HTTP $code")
        }
    }
    $p5 += hInfo "CONNECT method probing skipped (CONNECT is a proxy-tunneling verb; PowerShell web cmdlets do not reliably support testing it against origin servers)."
    $p5 += hTable @("Method","Status","Response") $methodRows
} else {
    $p5 += hInfo "HTTP method probing skipped in Passive mode."
}

# security.txt (RFC 9116)
$p5 += "<h3>Security Disclosure Policy (security.txt)</h3>"
$secTxtFound = $false
$secTxtEv = [ordered]@{
    Domain = $domain
    CheckedPaths = @("/.well-known/security.txt","/security.txt")
    Found = $false
    FoundPath = ""
    StatusByPath = [ordered]@{}
    Contact = ""
    Expires = ""
    Sample = ""
}
foreach ($secPath in @("/.well-known/security.txt", "/security.txt")) {
    try {
        $st = Invoke-WebRequestSafe -Uri "$($uri.Scheme)://$domain$secPath" -TimeoutSec 10
        try { $secTxtEv.StatusByPath[$secPath] = [int]$st.StatusCode } catch { $secTxtEv.StatusByPath[$secPath] = -1 }
        if ($st.StatusCode -eq 200 -and $st.Content -match "Contact:") {
            $stContact = if ($st.Content -match "Contact:\s*(.+)") { $Matches[1].Trim() } else { "(present)" }
            $stExpires = if ($st.Content -match "Expires:\s*(.+)")  { $Matches[1].Trim() } else { "not set" }
            $p5 += hPass "security.txt found at <code>$secPath</code>. Contact: <code>$(EH $stContact)</code>. Expires: <code>$(EH $stExpires)</code>"
            $secTxtEv.Found = $true
            $secTxtEv.FoundPath = $secPath
            $secTxtEv.Contact = [string]$stContact
            $secTxtEv.Expires = [string]$stExpires
            try {
                $sample = ([string]$st.Content)
                if ($sample.Length -gt 2000) { $sample = $sample.Substring(0,2000) + "..." }
                $secTxtEv.Sample = $sample
            } catch { }
            $secTxtFound = $true
            Log-Pass "security.txt"
            break
        }
    } catch {
        $stCode = Get-ExceptionStatusCode $_
        if ($null -eq $stCode) { Add-ScanIssue -Operation "security.txt check" -Message $_.Exception.Message }
        try { $secTxtEv.StatusByPath[$secPath] = $(if ($null -ne $stCode) { [int]$stCode } else { -1 }) } catch { }
    }
}
if ($script:SaveArtifactsEnabled) {
    Write-ArtifactJson -FileName "security_txt_results.json" -Object $secTxtEv -Depth 6
    if ($secTxtEv.Found -and $secTxtEv.Sample) { Write-ArtifactText -FileName "security_txt_excerpt.txt" -Content ([string]$secTxtEv.Sample) }
}
if (-not $secTxtFound) {
    $p5 += hInfo "No security.txt found. Publishing one (RFC 9116) defines your responsible disclosure policy."
    Add-Finding "Low" "No security.txt Published" "Create /.well-known/security.txt per RFC 9116 with a Contact and Expires field." "" @("security_txt_results.json")
}

# API and documentation endpoint discovery
$p5 += "<h3>API and Documentation Endpoint Discovery</h3>"
if ($script:RunMethodAndApiProbes) {
    $apiProbePaths = @(
        "/swagger.json","/swagger/v1/swagger.json","/swagger/v2/swagger.json",
        "/openapi.json","/openapi.yaml","/api-docs",
        "/api/swagger.json","/api/v1/swagger.json","/api/v2/swagger.json",
        "/v1/api-docs","/v2/api-docs",
        "/graphql","/graphiql","/api/graphql"
    )
    $apiFound = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($aPath in $apiProbePaths) {
        try {
            $ar = Invoke-WebRequestSafe -Uri "$($uri.Scheme)://$domain$aPath" -TimeoutSec 8
            if ($ar.StatusCode -eq 200) {
                $aType = if ($aPath -match "graphql|graphiql") { "GraphQL" } elseif ($aPath -match "openapi|swagger|api-docs") { "REST (OpenAPI/Swagger)" } else { "API" }
                $apiFound.Add([PSCustomObject]@{Path=$aPath;Type=$aType;Size=$ar.Content.Length})
            }
        } catch {
            $apiCode = Get-ExceptionStatusCode $_
            if ($null -eq $apiCode) { Add-ScanIssue -Operation "API discovery ($aPath)" -Message $_.Exception.Message }
        }
    }
    if ($apiFound.Count -gt 0) {
        $aRows = $apiFound | ForEach-Object { ,@($(hBadge "EXPOSED" "warn"), "<code>$(EH $_.Path)</code>", $_.Type, "$($_.Size) bytes") }
        $p5 += hAlert "&#9888; $($apiFound.Count) API documentation endpoint(s) publicly accessible." "warn"
        $p5 += hTable @("Status","Path","Type","Size") $aRows
        Add-Finding "Medium" "API Documentation Exposed ($($apiFound.Count) path(s))" "Restrict API docs to authenticated/internal access - exposed specs reveal all endpoints, parameters, and auth schemes." (($apiFound | ForEach-Object { $_.Path }) -join ", ")
        Log-Warn "API docs exposed: $($apiFound.Count)"

        # Feed discovered API endpoints into CORS probing (bounded, medium activeness).
        try {
            $script:DiscoveredApiEndpoints = @($apiFound | ForEach-Object { [string]$_.Path } | Sort-Object -Unique)
        } catch { $script:DiscoveredApiEndpoints = @() }

        $p5 += "<h3 style='margin-top:16px'>CORS Probe (API Endpoints)</h3>"
        $corsRows = [System.Collections.Generic.List[object[]]]::new()
        foreach ($p in @($script:DiscoveredApiEndpoints | Select-Object -First 6)) {
            $u = ("{0}://{1}{2}" -f $uri.Scheme, $domain, $p)
            $cr = Test-CorsPolicy -Url $u -ProbeOrigin "https://evil.example" -TimeoutSec 10
            if (-not $cr.Ok) {
                $corsRows.Add(@("<code>$(EH $p)</code>", (hBadge "INCONCLUSIVE" "info"), "<code>HTTP $($cr.Status)</code>"))
                continue
            }
            $acao = [string]$cr.ACAO
            $acac = ([string]$cr.ACAC).Trim().ToLowerInvariant()
            $status = hBadge "OK" "pass"
            $note = ""
            if ($acao -eq "*" -and $acac -eq "true") { $status = hBadge "BAD" "fail"; $note = "ACAO=* with credentials"; Add-Finding "High" "CORS: Wildcard Origin With Credentials (API)" "Restrict origins explicitly; do not combine wildcard ACAO with credentials." ("Path=" + $p) }
            elseif ($acao -eq "https://evil.example") { $status = hBadge "BAD" "warn"; $note = "Origin reflection signal"; Add-Finding "Medium" "CORS: Origin Reflection (API)" "Do not reflect Origin. Use an allowlist and set Vary: Origin." ("Path=" + $p) }
            else { $note = ("ACAO={0} ACAC={1}" -f $acao, $acac) }
            $corsRows.Add(@("<code>$(EH $p)</code>", $status, "<code>$(EH $note)</code>"))
        }
        if ($corsRows.Count -gt 0) { $p5 += hTable @("Path","Result","Observed") $corsRows }
    } else {
        $p5 += hPass "No public API documentation endpoints found ($($apiProbePaths.Count) paths checked)."
    }
} else {
    $script:DiscoveredApiEndpoints = @()
    $p5 += hInfo "API endpoint discovery and API CORS probing skipped in Passive mode."
}

Add-Section "5. Public Files & HTTP Method Safety" $p5

# ════════════════════════════════════════════════════════════
# PHASE 6  JavaScript Secret Scanning
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 6 - JavaScript Secret Scanning"
Log-Info "Phase 6: JavaScript secret scanning..."
$p6 = ""
$secretPatterns = @(
    @{Name="AWS Access Key";    Pattern="AKIA[0-9A-Z]{16}"}
    @{Name="Google API Key";    Pattern="AIza[0-9A-Za-z\-_]{35}"}
    @{Name="Stripe Live Key";   Pattern="sk_live_[0-9a-zA-Z]{24}|pk_live_[0-9a-zA-Z]{24}"}
    @{Name="Private Key";       Pattern="-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY"}
    @{Name="JWT Token";         Pattern="eyJ[A-Za-z0-9\-_=]{20,}\.[A-Za-z0-9\-_=]{20,}\."}
    @{Name="Password in code";  Pattern="(?i)password\s*[=:]\s*['""][^'""]{6,}"}
    @{Name="API Key in code";   Pattern="(?i)api[_\-]?key\s*[=:]\s*['""][^'""]{10,}"}
    @{Name="Secret in code";    Pattern="(?i)secret\s*[=:]\s*['""][^'""]{8,}"}
    @{Name="Bearer Token";      Pattern="(?i)bearer\s+[A-Za-z0-9\-_=]{20,}"}
)
try {
    $page = Invoke-WebRequestSafe -Uri $TargetUrl -TimeoutSec $TimeoutSec
    $scriptUrls = [regex]::Matches($page.Content,'<script[^>]+src=[''"]([^''"]+\.js[^''"]*)[''"]') |
        ForEach-Object {$_.Groups[1].Value} |
        Where-Object { $_ -notmatch "cdn\.|googleapis\.|jquery\.|bootstrap\.|cloudflare\.|stackpath\.|ajax\.googleapis" } |
        Select-Object -First 10

    $jsFindings = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($jsUrl in $scriptUrls) {
        $fullUrl = if ($jsUrl -match "^https?://") {$jsUrl} elseif ($jsUrl -match "^//") {"$scheme`:$jsUrl"} else {"$scheme`://$domain$jsUrl"}
        try {
            $js = Invoke-WebRequestSafe -Uri $fullUrl -TimeoutSec 10
            if ($js.Content.Length -gt 500000) { continue }  # skip >500KB
            foreach ($pat in $secretPatterns) {
                $matches2 = [regex]::Matches($js.Content, $pat.Pattern)
                if ($matches2.Count -gt 0) {
                    $snippet = $matches2[0].Value; if ($snippet.Length -gt 80) {$snippet=$snippet.Substring(0,77)+"..."}
                    $jsFindings.Add([PSCustomObject]@{File=$fullUrl;Type=$pat.Name;Snippet=$snippet})
                    Add-Finding "Critical" "Secret in JavaScript: $($pat.Name)" "Rotate the exposed credential immediately. Remove secrets from client-side code." "$fullUrl - $(EH $snippet)"
                }
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "JavaScript fetch ($fullUrl)" -Message $_.Exception.Message }
        }
    }

    if ($jsFindings.Count -gt 0) {
        $p6 += hAlert "&#9888; $($jsFindings.Count) potential secret(s) found in JavaScript files!" "danger"
        $jRows = $jsFindings | ForEach-Object { ,@("$(hBadge 'CRITICAL' 'critical')", "<code>$(EH $_.File)</code>", "$(EH $_.Type)", "<code>$(EH $_.Snippet)</code>") }
        $p6 += hTable @("Severity","File","Type","Match Preview") $jRows
    } else {
        $p6 += hPass "No secrets detected in $($scriptUrls.Count) scanned JavaScript file(s)."
        if ($scriptUrls.Count -eq 0) { $p6 += hInfo "No same-origin JavaScript files found to scan." }
    }
    Log-Info "JS scan: $($scriptUrls.Count) files, $($jsFindings.Count) potential secrets"
} catch {
    Add-ScanIssue -Operation "JavaScript seed page request" -Message $_.Exception.Message
    $p6 = hAlert "JS secret scan failed: $(EH $_.Exception.Message)" "warn"
    Log-Warn "JS scan failed"
}
Add-Section "6. Client-Side Secret Exposure" $p6

# ════════════════════════════════════════════════════════════
# PHASE 7  Cloud Bucket Enumeration
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 7 - Cloud Bucket Enumeration"
Log-Info "Phase 7: Cloud bucket enumeration..."
$p7   = ""
$base = $domain -replace "\..+$",""
$bucketNames = @($base,"$base-backup","$base-assets","$base-static","$base-media",
                 "$base-files","$base-prod","$base-dev","$base-staging","$base-uploads","$base-data")

$cloudRows = [System.Collections.Generic.List[object[]]]::new()
foreach ($bn in $bucketNames) {
    $checks = @(
        @{Provider="AWS S3";    Url="https://$bn.s3.amazonaws.com"}
        @{Provider="AWS S3";    Url="https://s3.amazonaws.com/$bn"}
        @{Provider="Azure";     Url="https://$bn.blob.core.windows.net"}
        @{Provider="GCS";       Url="https://storage.googleapis.com/$bn"}
        @{Provider="Firebase";  Url="https://$bn.firebaseio.com/.json"}
    )
    foreach ($chk in $checks) {
        try {
            $cr = Invoke-WebRequestSafe -Uri $chk.Url -TimeoutSec 8
            if ($cr.StatusCode -eq 200) {
                $isPublic = $cr.Content -match "ListBucketResult|Contents|<blobs>|\{"
                $badge = if ($isPublic) {hBadge "PUBLIC" "critical"} else {hBadge "EXISTS" "warn"}
                $cloudRows.Add(@($badge, $chk.Provider, "<code>$(EH $chk.Url)</code>", "HTTP $($cr.StatusCode)"))
                if ($isPublic) {
                    Add-Finding "Critical" "Public Cloud Bucket: $bn ($($chk.Provider))" "Restrict bucket/container ACL immediately. Enable public access block." $chk.Url
                } else {
                    Add-Finding "Medium" "Cloud Bucket Exists: $bn ($($chk.Provider))" "Verify bucket ACL - it responded but may not be fully public." $chk.Url
                }
                Log-Fail "Bucket found: $($chk.Url)"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) {
                $em = [string]$_.Exception.Message
                # Negative DNS results are expected for "does this bucket exist" checks.
                if ($em -match "No such host is known|The remote name could not be resolved") { continue }
                Add-ScanIssue -Operation "Cloud bucket probe ($($chk.Provider))" -Message $em
            }
        }
    }
}
if ($cloudRows.Count -gt 0) {
    $p7 += hAlert "&#9888; $($cloudRows.Count) cloud bucket(s) discovered!" "danger"
    $p7 += hTable @("Status","Provider","URL","Response") $cloudRows
} else {
    $p7 += hPass "No public cloud buckets found for common name variations of <code>$base</code>."
    $p7 += hInfo "Checked: AWS S3, Azure Blob, Google Cloud Storage, Firebase - $($bucketNames.Count) name variants."
}
Add-Section "7. Cloud Storage Exposure Check" $p7

# ════════════════════════════════════════════════════════════
# PHASE 8  CMS Detection
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 8 - CMS Detection"
Log-Info "Phase 8: CMS detection..."
$p8 = ""
$cmsDetected = "Unknown"
try {
    $mainPage = Invoke-WebRequestSafe -Uri $TargetUrl -TimeoutSec $TimeoutSec
    $body = $mainPage.Content
    $hdrs = $mainPage.Headers

    # WordPress
    if ($body -match "wp-content|wp-includes|wordpress" -or $hdrs.ContainsKey("X-Pingback")) {
        $cmsDetected = "WordPress"
        $p8 += hWarn "WordPress detected."

        # Version from readme
        try {
            $readme = Invoke-WebRequestSafe -Uri "$TargetUrl/readme.html" -TimeoutSec 8
            if ($readme.StatusCode -eq 200 -and $readme.Content -match "Version (\d+\.\d+[\.\d]*)") {
                $wpVer = $Matches[1]
                $p8 += hWarn "WordPress version <strong>$wpVer</strong> exposed via /readme.html"
                Add-Finding "Medium" "WordPress Version Exposed ($wpVer)" "Delete or restrict /readme.html from public access." "/readme.html"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/readme.html)" -Message $_.Exception.Message }
        }

        # User enumeration
        try {
            $users = Invoke-WebRequestSafe -Uri "$TargetUrl/wp-json/wp/v2/users" -TimeoutSec 8
            if ($users.StatusCode -eq 200 -and $users.Content -match '"slug"') {
                $p8 += hFail "WordPress user enumeration via <code>/wp-json/wp/v2/users</code> - usernames exposed!"
                Add-Finding "High" "WordPress User Enumeration" "Disable the users REST endpoint or restrict with a plugin." "/wp-json/wp/v2/users"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/wp-json/wp/v2/users)" -Message $_.Exception.Message }
        }

        # xmlrpc
        try {
            $xml = Invoke-WebRequestSafe -Uri "$TargetUrl/xmlrpc.php" -TimeoutSec 8
            if ($xml.StatusCode -eq 200) {
                $p8 += hFail "<code>xmlrpc.php</code> is accessible - enables brute-force amplification attacks."
                Add-Finding "High" "WordPress xmlrpc.php Enabled" "Disable xmlrpc.php via .htaccess or plugin unless required." "/xmlrpc.php"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/xmlrpc.php)" -Message $_.Exception.Message }
        }

        # Debug log
        try {
            $dbg = Invoke-WebRequestSafe -Uri "$TargetUrl/wp-content/debug.log" -TimeoutSec 8
            if ($dbg.StatusCode -eq 200) {
                $p8 += hFail "WordPress <code>debug.log</code> is publicly accessible - may contain credentials!"
                Add-Finding "Critical" "WordPress debug.log Exposed" "Delete or restrict /wp-content/debug.log immediately." "/wp-content/debug.log"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/wp-content/debug.log)" -Message $_.Exception.Message }
        }
    }
    # Drupal
    elseif ($body -match "Drupal|drupal" -or ($hdrs.ContainsKey("X-Generator") -and $hdrs["X-Generator"] -match "Drupal")) {
        $cmsDetected = "Drupal"
        $p8 += hWarn "Drupal detected."
        try {
            $chg = Invoke-WebRequestSafe -Uri "$TargetUrl/CHANGELOG.txt" -TimeoutSec 8
            if ($chg.StatusCode -eq 200 -and $chg.Content -match "Drupal (\d+\.\d+)") {
                $p8 += hFail "Drupal version <strong>$($Matches[1])</strong> exposed via /CHANGELOG.txt"
                Add-Finding "Medium" "Drupal Version Exposed" "Delete or restrict /CHANGELOG.txt" "/CHANGELOG.txt"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/CHANGELOG.txt)" -Message $_.Exception.Message }
        }
    }
    # Joomla
    elseif ($body -match "Joomla|joomla") {
        $cmsDetected = "Joomla"
        $p8 += hWarn "Joomla detected."
        try {
            $jadmin = Invoke-WebRequestSafe -Uri "$TargetUrl/administrator/" -TimeoutSec 8
            if ($jadmin.StatusCode -eq 200) {
                $p8 += hFail "Joomla admin panel accessible at <code>/administrator/</code>"
                Add-Finding "High" "Joomla Admin Panel Exposed" "Restrict /administrator/ to trusted IPs via firewall or .htaccess." "/administrator/"
            }
        } catch {
            $code = Get-ExceptionStatusCode $_
            if ($null -eq $code) { Add-ScanIssue -Operation "CMS probe (/administrator/)" -Message $_.Exception.Message }
        }
    }
    else {
        $p8 += hInfo "No major CMS (WordPress/Drupal/Joomla) detected from page source."
    }
    $p8 += hInfo "Detected CMS: <strong>$cmsDetected</strong>"
} catch {
    Add-ScanIssue -Operation "CMS main page request" -Message $_.Exception.Message
    $p8 = hAlert "CMS detection failed: $(EH $_.Exception.Message)" "warn"
}
Add-Section "8. Platform Fingerprinting (CMS)" $p8

# ════════════════════════════════════════════════════════════
# PHASE 8B  Authenticated Surface (Optional)
# ════════════════════════════════════════════════════════════
if ($CookieHeader) {
    Set-Phase "Phase 8B - Authenticated Surface"
    Log-Info "Phase 8B: Authenticated surface (cookie provided)..."

    $p8b = ""
    $val = Validate-CookieHeaderRaw -CookieHeaderRaw $CookieHeader
    if (-not $val.Ok) {
        $p8b += hFail "Cookie header rejected: $(EH $val.Reason)"
        $p8b += hInfo "Provide <code>-CookieHeader</code> as either <code>Cookie: name=value; ...</code> or just the cookie value (no newlines)."
        Set-Coverage "Authenticated crawl" "Failed" $val.Reason
        Add-Section "8B. Logged-In Surface Check" $p8b
    } else {
        $cookieValue = Normalize-CookieHeader $CookieHeader
        $maskedCookie = Mask-CookieHeader $cookieValue
        $authHeaders = @{ "Cookie" = $cookieValue }

        $p8b += hInfo "Authenticated mode enabled via pasted cookie header. Cookie value is not written to disk or included in this report."
        if ($maskedCookie) { $p8b += hInfo "Cookie keys (masked): <code>$(EH $maskedCookie)</code>" }

        # Seed URLs: target + optional extra seeds (same-host only).
        $seedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $seedWarn = [System.Collections.Generic.List[string]]::new()
        foreach ($s in @($TargetUrl) + @($AuthCrawlSeeds)) {
            if (-not $s) { continue }
            $n = Normalize-UrlForCrawl $s
            if (-not $n) { $seedWarn.Add("Ignored invalid seed: $s"); continue }
            try {
                if (([Uri]$n).Host -ne $domain) { $seedWarn.Add("Ignored off-host seed: $n"); continue }
            } catch { $seedWarn.Add("Ignored invalid seed: $s"); continue }
            [void]$seedSet.Add($n)
        }
        $seeds = @($seedSet | Sort-Object -Unique)
        if ($seedWarn.Count -gt 0) { $p8b += hWarn ("Seed warnings: " + (EH ($seedWarn -join " | "))) }
        $p8b += hInfo ("Auth crawl seeds: " + (($seeds | ForEach-Object { "<code>$(EH $_)</code>" }) -join " "))

        # Auth health check: ensure cookie is not just landing on a login page.
        $seedResp = Get-HttpResponseSummary -Url $TargetUrl -Method GET -ProbeTimeoutSec $TimeoutSec -Headers $authHeaders
        if ($seedResp.Status -lt 0) {
            $p8b += hWarn "Authenticated seed request failed. Check cookie validity and target reachability."
            Set-Coverage "Authenticated crawl" "Failed" "Seed request failed"
            Add-Section "8B. Logged-In Surface Check" $p8b
        } elseif (Test-IsLikelyLoginPage -Resp $seedResp) {
            $p8b += hFail "Authenticated seed looks like a login page. Cookie did not appear to authenticate successfully."
            $p8b += hInfo "Fix: refresh the session cookie, ensure it matches this host, and ensure it has not expired."
            Set-Coverage "Authenticated crawl" "Failed" "Cookie did not appear to authenticate (login-page signal)"
            Add-Section "8B. Logged-In Surface Check" $p8b
        } else {
            $p8b += hPass "Authenticated seed fetched: HTTP $($seedResp.Status) ($(EH $seedResp.Title))"

            $anonUrls = Invoke-MultiSeedCrawl -SeedUrls $seeds -MaxPages $AuthCrawlMaxPages -MaxDepth $AuthCrawlMaxDepth -Headers $null -ReqTimeoutSec $TimeoutSec
            $authUrls = Invoke-MultiSeedCrawl -SeedUrls $seeds -MaxPages $AuthCrawlMaxPages -MaxDepth $AuthCrawlMaxDepth -Headers $authHeaders -ReqTimeoutSec $TimeoutSec

            $script:AnonCrawlUrls = @($anonUrls)
            $script:AuthCrawlUrls = @($authUrls)

            $anonSet = @{}
            foreach ($u in $anonUrls) { $anonSet[[string]$u] = $true }
            $authOnly = @($authUrls | Where-Object { -not $anonSet.ContainsKey([string]$_) })
            $script:AuthOnlyUrls = @($authOnly)

            $p8b += hInfo ("Anon crawl URLs: <strong>{0}</strong> | Auth crawl URLs: <strong>{1}</strong> | Auth-only: <strong>{2}</strong>" -f $anonUrls.Count, $authUrls.Count, $authOnly.Count)
            if ($authOnly.Count -gt 0) {
                $p8b += hPass "Auth-only endpoints were discovered and will feed path discovery (scope enforced)."
            }

            # Compare a bounded set of URLs for anon-vs-auth status changes and similarity signal.
            $cmp = @($authUrls | Select-Object -First ([Math]::Min($authUrls.Count, 60)))
            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($u in $cmp) {
                $respAuth = Get-HttpResponseSummary -Url $u -Method GET -ProbeTimeoutSec $TimeoutSec -Headers $authHeaders
                $respAnon = Get-HttpResponseSummary -Url $u -Method GET -ProbeTimeoutSec $TimeoutSec
                $isLoginLikeAnon = Test-IsLikelyLoginPage -Resp $respAnon
                $isAccessibleAnon = $false
                if (-not $isLoginLikeAnon) {
                    $isAccessibleAnon = Test-ProbeLooksLikeBaseline -Probe $respAnon -Baseline $respAuth
                }
                $results.Add([PSCustomObject]@{
                    Url = $u
                    AuthStatus = $respAuth.Status
                    AuthTitle = $respAuth.Title
                    AnonStatus = $respAnon.Status
                    AnonAccessibleSignal = [bool]$isAccessibleAnon
                })
            }

            $p8b += hInfo "Validated $($results.Count) URL(s) with anon-vs-auth comparisons (bounded sample)."
            $authRows = $results | ForEach-Object {
                $delta = if ($_.AnonStatus -eq $_.AuthStatus) { hBadge "SAME" "info" } else { hBadge "$($_.AnonStatus)->$($_.AuthStatus)" "warn" }
                $anonBadge = if ($_.AnonAccessibleSignal) { hBadge "POSSIBLY PUBLIC" "warn" } else { hBadge "AUTH-ONLY" "pass" }
                $t = [string]$_.AuthTitle
                ,@(
                    "<code>$(EH $_.Url)</code>",
                    "<code>$($_.AnonStatus)</code>",
                    "<code>$($_.AuthStatus)</code>",
                    $delta,
                    $anonBadge,
                    "<span style='color:#64748b'>$(EH ($t.Substring(0,[Math]::Min(60,$t.Length))))</span>"
                )
            }
            $p8b += hTable @("URL","Anon HTTP","Auth HTTP","Status Delta","Access Signal","Title") $authRows

            $possiblePublic = @($results | Where-Object { $_.AnonAccessibleSignal -and $_.AuthStatus -ge 200 -and $_.AuthStatus -lt 400 })
            if ($possiblePublic.Count -gt 0) {
                $p8b += hWarn "$($possiblePublic.Count) URL(s) produced highly similar responses with and without the cookie. This can indicate missing auth enforcement or identical public content. Validate manually."
                Add-Finding "Medium" "Potential Auth Enforcement Gaps" "Manually verify whether these pages require authentication and whether access control is enforced (similarity signal, not proof)." "$($possiblePublic.Count) page(s) flagged"
            } else {
                $p8b += hPass "No obvious auth enforcement gaps detected via anon-vs-auth similarity signal."
            }

            Set-Coverage "Authenticated crawl" "Completed" "$($authUrls.Count) auth URL(s); $($anonUrls.Count) anon URL(s); $($authOnly.Count) auth-only URL(s)"
            if ($script:SaveArtifactsEnabled) {
                Write-ArtifactText -FileName "auth_crawl_urls.txt" -Content (($authUrls | ForEach-Object { [string]$_ }) -join "`r`n")
                Write-ArtifactText -FileName "anon_crawl_urls.txt" -Content (($anonUrls | ForEach-Object { [string]$_ }) -join "`r`n")
                $diff = [ordered]@{
                    anon_count = $anonUrls.Count
                    auth_count = $authUrls.Count
                    auth_only_count = $authOnly.Count
                    auth_only_sample = @($authOnly | Select-Object -First 200)
                }
                Write-ArtifactJson -FileName "crawl_diff.json" -Object $diff -Depth 6
                Write-ArtifactJson -FileName "auth_crawl_results.json" -Object $results -Depth 6
            }

            Add-Section "8B. Logged-In Surface Check" $p8b
        }
    }
} else {
    Set-Coverage "Authenticated crawl" "Not enabled" "Provide -CookieHeader to enable"
}

# ════════════════════════════════════════════════════════════
# PHASE 9  Sensitive File Probe
# ════════════════════════════════════════════════════════════
if (-not $SkipFileProbe) {
    Set-Phase "Phase 9 - Sensitive File Probe"
    Log-Info "Phase 9: Sensitive file probe..."
    $staticFiles = @(
        ".env",".env.local",".env.production",".env.staging",".env.backup",
        ".git/HEAD",".git/config",".git/COMMIT_EDITMSG",
        ".svn/entries",".svn/wc.db",".hg/hgrc",
        ".DS_Store","Thumbs.db",
        "web.config","web.config.bak",".htaccess",".htpasswd",
        "phpinfo.php","info.php","test.php","php.ini",
        "wp-config.php","wp-config.php.bak",
        "config.php","config.yml","config.yaml","config.json","config.xml",
        "settings.py","local_settings.py","application.properties","appsettings.json",
        "id_rsa","id_rsa.pub","id_ed25519","server.key","private.key",
        ".ssh/known_hosts",".ssh/authorized_keys",
        "backup.sql","dump.sql","database.sql","db.sql","users.sql",
        "backup.zip","backup.tar.gz","backup.tar","site.zip","www.zip",
        "docker-compose.yml","docker-compose.yaml","Dockerfile",".dockerenv",
        "package.json","package-lock.json","composer.json","composer.lock","requirements.txt",
        "administrator/","phpmyadmin/","cpanel/","webmail/",
        "logs/","error_log","error.log","debug.log","storage/logs/laravel.log",
        ".idea/workspace.xml",".vscode/settings.json",
        "README.md","CHANGELOG.md","TODO.md",
        "server-status","server-info","_profiler/","_debugbar/"
    )
    $yr=$scanTime.Year; $yrS=$scanTime.ToString("yy"); $db=$domain -replace "\..+$",""
    $dynFiles = @()
    foreach ($bn in @("backup","db","database","dump","export",$db)) {
        foreach ($ext in @(".zip",".tar.gz",".sql",".bak",".old",".gz")) {
            $dynFiles += "${bn}${ext}","${bn}_${yr}${ext}","${bn}${yr}${ext}","${bn}_${yrS}${ext}"
        }
    }
    $baseFiles = ($staticFiles + $dynFiles) | Sort-Object -Unique
    $derivedPaths = @()
    $derivedNote = ""

    if (-not $DisableCrawlDerivedProbe) {
        Set-Phase "Phase 9A - Crawl-Derived Probe"
        Log-Info "Phase 9A: Crawl-derived probe derivation..."

        $crawlUrlSet = [System.Collections.Generic.List[string]]::new()

        if ($CrawlDerivedProbeScope -in @("Anon","Both")) {
            $anonUrls = @()
            if ($script:AnonCrawlUrls -and $script:AnonCrawlUrls.Count -gt 0) {
                $anonUrls = @($script:AnonCrawlUrls | Select-Object -First $CrawlMaxPages)
            } else {
                $anonUrls = Invoke-SimpleCrawl -SeedUrl $TargetUrl -MaxPages $CrawlMaxPages -MaxDepth $CrawlMaxDepth -Headers $null -ReqTimeoutSec $TimeoutSec
            }
            if (-not $script:AnonCrawlUrls -or $script:AnonCrawlUrls.Count -eq 0) { $script:AnonCrawlUrls = @($anonUrls) }
            foreach ($u in $anonUrls) { $crawlUrlSet.Add($u) }
        }

        if ($CrawlDerivedProbeScope -in @("Auth","Both")) {
            if ($CookieHeader) {
                $authUrls = @()
                if ($script:AuthCrawlUrls -and $script:AuthCrawlUrls.Count -gt 0) {
                    $authUrls = @($script:AuthCrawlUrls | Select-Object -First $CrawlMaxPages)
                } else {
                    $cv = Normalize-CookieHeader $CookieHeader
                    if ($cv) {
                        $authUrls = Invoke-SimpleCrawl -SeedUrl $TargetUrl -MaxPages $CrawlMaxPages -MaxDepth $CrawlMaxDepth -Headers @{ "Cookie" = $cv } -ReqTimeoutSec $TimeoutSec
                    }
                }
                foreach ($u in $authUrls) { $crawlUrlSet.Add($u) }
                if (-not $script:AuthCrawlUrls -or $script:AuthCrawlUrls.Count -eq 0) { $script:AuthCrawlUrls = @($authUrls) }
            } else {
                Add-ScanIssue -Operation "Crawl-derived probe" -Message "CrawlDerivedProbeScope=$CrawlDerivedProbeScope but no -CookieHeader was provided; running anon crawl only."
            }
        }

        $crawlUrls = ($crawlUrlSet | Sort-Object -Unique)
        if ($script:SaveArtifactsEnabled) {
            Write-ArtifactText -FileName "crawl_urls.txt" -Content (($crawlUrls | ForEach-Object { [string]$_ }) -join "`r`n")
        }

        $dirSet = @{}
        foreach ($u in $crawlUrls) {
            foreach ($d in (Get-DirectoryPathsFromUrl -Url $u)) { $dirSet[$d] = $true }
        }
        $dirs = @($dirSet.Keys | Sort-Object)

        # Keep this high-signal to avoid brute-force noise.
        $highSignal = @(
            ".env",".env.local",".env.production",
            ".git/HEAD",".git/config",
            "web.config","web.config.bak",".htaccess",".htpasswd",
            "wp-config.php","config.php","config.yml","config.yaml","config.json","appsettings.json",
            "backup.zip","backup.tar.gz","backup.sql","dump.sql","database.sql",
            "debug.log","error.log"
        )

        $gen = [System.Collections.Generic.List[string]]::new()
        foreach ($dir in $dirs) {
            $baseDir = [string]$dir
            if (-not $baseDir.StartsWith("/")) { $baseDir = "/" + $baseDir }
            if (-not $baseDir.EndsWith("/")) { $baseDir = $baseDir + "/" }
            foreach ($f in $highSignal) {
                if ($gen.Count -ge $CrawlDerivedMaxProbes) { break }
                $p = ($baseDir + $f).TrimStart("/")
                $gen.Add($p)
            }
            if ($gen.Count -ge $CrawlDerivedMaxProbes) { break }
        }
        $derivedPaths = ($gen | Sort-Object -Unique)
        $derivedNote = "Crawled $($crawlUrls.Count) URL(s), derived from $($dirs.Count) directory(ies), generated $($derivedPaths.Count) additional probe(s)."
        Log-Info $derivedNote
        Set-Coverage "Crawl-derived probe" "Completed" $derivedNote
        if ($script:SaveArtifactsEnabled) {
            Write-ArtifactText -FileName "crawl_derived_probe_paths.txt" -Content (($derivedPaths | ForEach-Object { [string]$_ }) -join "`r`n")
        }
    } else {
        Set-Coverage "Crawl-derived probe" "Disabled" "Disabled explicitly via -DisableCrawlDerivedProbe"
    }

    $allFiles = ($baseFiles + $derivedPaths) | Sort-Object -Unique
    Log-Info "Probing $($allFiles.Count) paths (base=$($baseFiles.Count), derived=$($derivedPaths.Count))..."

    $baselineUrl = "$TargetUrl/__bf_probe_$([Guid]::NewGuid().ToString('N'))__"
    $baseline = Get-HttpProbeResult -Url $baselineUrl -Method GET -ProbeTimeoutSec 8
    $probeHits = [System.Collections.Generic.List[PSCustomObject]]::new()
    $indeterminate = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($f in $allFiles) {
        $pathUrl = "$TargetUrl/$f"
        $headResult = Get-HttpProbeResult -Url $pathUrl -Method HEAD -ProbeTimeoutSec 8
        if ($headResult.Status -notin @(200,301,302,403)) { continue }

        $getResult = Get-HttpProbeResult -Url $pathUrl -Method GET -ProbeTimeoutSec 8
        if ($getResult.Status -lt 0) { continue }

        $looksLikeBaseline = Test-ProbeLooksLikeBaseline -Probe $getResult -Baseline $baseline
        $note = "HEAD $($headResult.Status), GET $($getResult.Status)"
        if ($getResult.Length -gt 0) { $note += ", len=$($getResult.Length)" }
        if ($getResult.Title) { $note += ", title='$($getResult.Title)'" }

        switch ($getResult.Status) {
            200 {
                if (-not $looksLikeBaseline) {
                    $probeHits.Add([PSCustomObject]@{File=$f;Code=$getResult.Status;HeadCode=$headResult.Status;Note=$note;Risk="Critical"})
                }
            }
            403 {
                if (-not $looksLikeBaseline) {
                    $probeHits.Add([PSCustomObject]@{File=$f;Code=$getResult.Status;HeadCode=$headResult.Status;Note=$note;Risk="Medium"})
                }
            }
            301 {
                if (-not $looksLikeBaseline) {
                    $indeterminate.Add([PSCustomObject]@{File=$f;Code=$getResult.Status;HeadCode=$headResult.Status;Note="Redirect response differs from baseline"})
                }
            }
            302 {
                if (-not $looksLikeBaseline) {
                    $indeterminate.Add([PSCustomObject]@{File=$f;Code=$getResult.Status;HeadCode=$headResult.Status;Note="Redirect response differs from baseline"})
                }
            }
        }
    }

    $p9 = ""
    $p9 += hInfo "Baseline response for random nonexistent path: HTTP $($baseline.Status), length $($baseline.Length)."
    if ($derivedNote) { $p9 += hInfo "Crawl-derived probe: $(EH $derivedNote)" }
    if ($probeHits.Count -gt 0) {
        $sorted = $probeHits | Sort-Object @{Expression={switch($_.Code){200{0}403{1}301{2}302{3}default{4}}}}
        $fRows = $sorted | ForEach-Object {
            $icon = switch($_.Code){200{hBadge "200 PUBLIC" "critical"}403{hBadge "403 DISTINCT" "warn"}default{hBadge $_.Code "info"}}
            $note = switch($_.Code){
                200{"Directly readable and distinct from baseline 404/redirect behavior."}
                403{"Forbidden response appears path-specific (not generic baseline behavior)."}
                default{$_.Note}
            }
            $risk = $_.Risk
            Add-Finding $risk "Exposed: $($_.File) (HTTP $($_.Code))" "Remove or restrict access to this file." "$TargetUrl/$($_.File)"
            if ($_.File -eq ".git/config" -and $_.Code -eq 200) {
                Add-Finding "Critical" "Full Git Repo Exposed" "Source code, history, and secrets downloadable via /.git/" "$TargetUrl/.git/"
            }
            ,@($icon, "<code>$($_.File)</code>", $note)
        }
        $p9 += hAlert "&#9888; $($probeHits.Count) sensitive path(s) found!" "danger"
        $p9 += hTable @("Status","Path","Notes") $fRows
    } else {
        $p9 += hPass "Scanned $($allFiles.Count) paths - no confirmed sensitive-file exposures detected."
    }
    if ($indeterminate.Count -gt 0) {
        $p9 += hInfo "$($indeterminate.Count) redirect-only path(s) looked different from baseline. Review manually if needed."
        $iRows = $indeterminate | Select-Object -First 20 | ForEach-Object {
            ,@("<code>$($_.File)</code>", "<code>HEAD $($_.HeadCode) / GET $($_.Code)</code>", "$($_.Note)")
        }
        $p9 += hTable @("Path","Status","Interpretation") $iRows
    }
    if ($script:SaveArtifactsEnabled) {
        Write-ArtifactJson -FileName "sensitive_file_probe_hits.json" -Object $probeHits -Depth 6
        Write-ArtifactJson -FileName "sensitive_file_probe_indeterminate.json" -Object $indeterminate -Depth 6
    }
    Set-Coverage "Sensitive file probe" "Completed" "$($allFiles.Count) paths tested, $($probeHits.Count) confirmed exposure(s), $($indeterminate.Count) redirect-only anomalies"
    Add-Section "9. Sensitive File Exposure Check" $p9
} else {
    Set-Coverage "Sensitive file probe" "Skipped" "-SkipFileProbe enabled"
}

# ════════════════════════════════════════════════════════════
# PHASE 9B  Path Discovery Expansion (robots/sitemap/crawl/JS hints)
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 9B - Path Discovery Expansion"
Log-Info "Phase 9B: Path discovery expansion..."
$p9b = ""

if ($script:RunPathDiscoveryExpansion) {
    try {
        $origin = ("{0}://{1}" -f $uri.Scheme, $domain)
        $baselineUrl2 = "$origin/__bf_pathdisc_$([Guid]::NewGuid().ToString('N'))__"
        $baseline2 = Get-HttpProbeResult -Url $baselineUrl2 -Method GET -ProbeTimeoutSec 8

        $srcCounts = [ordered]@{}
        $pathsOrdered = [System.Collections.Generic.List[string]]::new()
        $seenPath = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        function Add-PathsWithCap {
            param([string]$Source,[string[]]$Candidates)
            if (-not $Candidates) { $srcCounts[$Source] = 0; return }
            $added = 0
            foreach ($c in $Candidates) {
                if ($seenPath.Count -ge $MaxDerivedPaths) { break }
                $p = Normalize-PathCandidate -Value $c -ExpectedHost $domain
                if (-not $p) { continue }
                if (-not $seenPath.Contains($p)) {
                    [void]$seenPath.Add($p)
                    $pathsOrdered.Add($p)
                    $added++
                }
            }
            $srcCounts[$Source] = $added
        }

        # Source priority: auth-only, robots, sitemap, crawl, JS hints, then static "common" probes.
        Add-PathsWithCap -Source "Auth-only URLs" -Candidates @($script:AuthOnlyUrls)
        Add-PathsWithCap -Source "robots.txt Disallow" -Candidates @($script:RobotsDisallowPaths)
        Add-PathsWithCap -Source "sitemap.xml URLs" -Candidates @($script:SitemapUrls)
        if ($PathDiscoveryMode -ne "Basic") {
            Add-PathsWithCap -Source "Anon crawl URLs" -Candidates @($script:AnonCrawlUrls)
            Add-PathsWithCap -Source "Auth crawl URLs" -Candidates @($script:AuthCrawlUrls)
        } else {
            $srcCounts["Anon crawl URLs"] = 0
            $srcCounts["Auth crawl URLs"] = 0
        }

        if ($PathDiscoveryMode -eq "Deep") {
            $jsSeeds = @($TargetUrl) + @($AuthCrawlSeeds)
            $jsHints = Get-JsHintPathsFromSeeds -SeedUrls $jsSeeds -ExpectedHost $domain -MaxJsFiles 10 -MaxHints 250 -ReqTimeoutSec ([Math]::Max(10, [int]$TimeoutSec)) -Headers $null
            Add-PathsWithCap -Source "JavaScript hints" -Candidates @($jsHints)
        } else {
            $srcCounts["JavaScript hints"] = 0
        }

        $commonSurface = @(
            "/admin/","/login","/signin","/sign-in","/account","/dashboard",
            "/api/","/api/v1/","/graphql","/swagger.json","/openapi.json","/api-docs/",
            "/robots.txt","/sitemap.xml","/.well-known/security.txt","/security.txt",
            "/.git/HEAD","/.env","/server-status","/_profiler/","/_debugbar/"
        )
        Add-PathsWithCap -Source "Common surface probes" -Candidates @($commonSurface)

        $p9b += hInfo ("Mode: <code>{0}</code>. Derived paths capped at <code>{1}</code>. Baseline: HTTP {2} (len {3})." -f (EH $PathDiscoveryMode), $MaxDerivedPaths, $baseline2.Status, $baseline2.Length)

        $srcRows = foreach ($k in $srcCounts.Keys) { ,@("<code>$(EH $k)</code>", "<code>$($srcCounts[$k])</code>") }
        $p9b += "<h3>Derived Sources</h3>"
        $p9b += hTable @("Source","Paths Added") $srcRows

        if ($pathsOrdered.Count -eq 0) {
            $p9b += hWarn "No derived paths were available to probe (check crawl/robots/sitemap availability or increase mode)."
            Set-Coverage "Path discovery expansion" "Failed" "No derived paths"
        } else {
	            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
	            foreach ($p in $pathsOrdered) {
                $u = "$origin$p"
                $r = Get-HttpProbeResult -Url $u -Method GET -ProbeTimeoutSec ([Math]::Max(8,[int]$TimeoutSec))
                if ($r.Status -lt 0) { continue }
                $looksBase = Test-ProbeLooksLikeBaseline -Probe $r -Baseline $baseline2
                $results.Add([PSCustomObject]@{
                    Path = $p
                    Url = $u
                    Status = $r.Status
                    Length = $r.Length
                    Title = $r.Title
                    LooksLikeBaseline = [bool]$looksBase
                })
            }

            $interesting = @($results | Where-Object { -not $_.LooksLikeBaseline -and $_.Status -in @(200,401,403,301,302,307,308) } | Select-Object -First 20)
            if ($interesting.Count -gt 0) {
                $rows = $interesting | ForEach-Object {
                    $b = switch ($_.Status) {
                        200 { hBadge "200" "critical" }
                        401 { hBadge "401" "warn" }
                        403 { hBadge "403" "warn" }
                        default { hBadge "$($_.Status)" "info" }
                    }
                    $tt = To-OneLine -Value $_.Title -MaxLen 60
                    ,@($b, "<code>$(EH $_.Path)</code>", "<code>$($_.Length)</code>", "$(EH $tt)")
                }
                $p9b += "<h3>Top Interesting Paths (bounded)</h3>"
                $p9b += hTable @("HTTP","Path","Len","Title") $rows
            } else {
                $p9b += hInfo "No high-signal non-baseline path responses were observed (bounded sample)."
            }

            # High-signal findings only (conservative).
            $robotsHits = @($results | Where-Object { $_.Status -in @(200,403) -and -not $_.LooksLikeBaseline -and $script:RobotsDisallowPaths -contains $_.Path } | Select-Object -First 10)
            if ($robotsHits.Count -gt 0) {
                Add-Finding "Low" "robots.txt Disallow Paths Were Accessible" "Ensure sensitive endpoints are protected server-side; do not rely on robots.txt for security." (($robotsHits | Select-Object -ExpandProperty Path) -join ", ")
            }

	            if ($script:SaveArtifactsEnabled) {
	                Write-ArtifactJson -FileName "path_discovery_sources.json" -Object $srcCounts -Depth 4
	                Write-ArtifactJson -FileName "path_discovery_results.json" -Object $results -Depth 6
	            }
	            $script:PathDiscoveryResults = $results

	            Set-Coverage "Path discovery expansion" "Completed" ("Probed {0} derived path(s); interesting={1}" -f $results.Count, $interesting.Count)
	        }
    } catch {
        Add-ScanIssue -Operation "Path discovery expansion" -Message $_.Exception.Message
        $p9b += hWarn "Path discovery expansion failed: $(EH $_.Exception.Message)"
        Set-Coverage "Path discovery expansion" "Failed" $_.Exception.Message
    }
} else {
    $p9b += hInfo "Path discovery expansion skipped in Passive mode."
    Set-Coverage "Path discovery expansion" "Skipped" "Skipped in Passive mode"
}

Add-Section "9B. Additional Path Discovery" $p9b

# ════════════════════════════════════════════════════════════
# PHASE 10  Nmap Full Port Scan
# ════════════════════════════════════════════════════════════
if (-not $SkipNmap) {
    Set-Phase "Phase 10 - Nmap TCP Scan"
    Log-Info "Phase 10: Nmap full port scan (1-65535)..."
    $nmapScripts = "ssl-enum-ciphers,ssh2-enum-algos,http-enum,http-headers,http-methods,http-cors,http-title,ssl-heartbleed,ssl-poodle,ssl-dh-params"

    $tcpPortSpec = @()
    switch ($NmapTcpProfile) {
        "Top100"  { $tcpPortSpec += @("--top-ports","100") }
        "Top1000" { $tcpPortSpec += @("--top-ports","1000") }
        default   { $tcpPortSpec += @("-p-") }
    }

	    # Stage 1: fast discovery (no -sV, no scripts)
	    Set-Phase "Phase 10 - Nmap TCP Discovery"
	    Log-Info "Phase 10A: Nmap TCP discovery (fast pass)..."
	    $discArgs = @()
	    $discArgs += $tcpPortSpec
    $discArgs += @(
        ("-T{0}" -f $NmapTimingTemplate),
        "--max-retries", "$NmapMaxRetries",
        "--host-timeout", ("{0}m" -f $NmapHostTimeoutMin),
        "--open",
        $domain
    )
    if ($NmapDnsServers) {
        $dnsArg = ($NmapDnsServers -replace '\s+','').Trim(',')
        if ($dnsArg) {
            $targetTok = $discArgs[$discArgs.Count-1]
            $prefix = @()
            if ($discArgs.Count -gt 1) { $prefix = $discArgs[0..($discArgs.Count-2)] }
            $discArgs = @($prefix + @("--dns-servers",$dnsArg) + @($targetTok))
        }
    }

		    $discOut = ""
		    $discIp = ""
		    $detailOut = ""
		    $detailStderr = ""
		    $detailOk = $false
		    $discTargetFail = $false
		    try {
		        $dnm = Invoke-NmapWithProgress -NmapArgs $discArgs -Label ("Nmap TCP Discovery ({0})" -f $NmapTcpProfile) -ProgressEverySec $NmapProgressEverySec -MaxRuntimeSec ([int]($NmapDiscoveryMaxMinutes * 60))
		        $discOut = [string]$dnm.Output
		        $discIp = Get-IPv4FromNmapReport -NmapOutput $discOut
		        if ($dnm.ExitCode -ne 0) { Add-ScanIssue -Operation "Nmap TCP discovery" -Message "ExitCode=$($dnm.ExitCode)" }
                if ($dnm.TimedOut) {
                    Add-ScanIssue -Operation "Nmap TCP discovery" -Message ("Timed out after {0} minute(s)." -f $NmapDiscoveryMaxMinutes)
                    Set-Coverage "Nmap TCP Scan" "Failed" ("Timed out after {0} minute(s) during discovery." -f $NmapDiscoveryMaxMinutes)
                }
        $script:nmapRunLog.Add([PSCustomObject]@{
            Label = "TCP Discovery"
            Target = $domain
            ExitCode = $dnm.ExitCode
            ElapsedSec = [int]$dnm.Elapsed.TotalSeconds
            OutputChars = $discOut.Length
            Args = ($dnm.Args -join " ")
            StderrPreview = (To-OneLine -Value $dnm.Stderr -MaxLen 160)
        })
        if ([string]$dnm.Stderr -match 'No targets were specified') {
            Add-ScanIssue -Operation "Nmap TCP discovery" -Message "Nmap reported: No targets were specified (argument passing issue)."
        }
        if (Test-NmapNoTargets -Output $discOut -Stderr $dnm.Stderr) {
            $discTargetFail = $true
            Add-ScanIssue -Operation "Nmap TCP discovery" -Message "Discovery scan could not resolve/target the host (No targets / Failed to resolve)."
        }
    } catch {
        Add-ScanIssue -Operation "Nmap TCP discovery" -Message $_.Exception.Message
        $discOut = ""
        $discTargetFail = $true
    }
	    $script:NmapTargetingFailed = [bool]$discTargetFail

			    $nmapOutput = ""
			    $openTcpPorts = Get-OpenTcpPortsFromNmapOutput -NmapOutput $discOut
			    $script:NmapOpenTcpPorts = @($openTcpPorts)
			    $script:NmapDiscoveryIPv4 = [string]$discIp
			    if ($discTargetFail) {
			        $nmapOutput = $discOut
			        Add-ScanIssue -Operation "Nmap TCP discovery" -Message "Targeting failed; skipping detail scan."
			    } elseif ($openTcpPorts.Count -eq 0) {
		        $nmapOutput = $discOut
		        Add-ScanIssue -Operation "Nmap TCP discovery" -Message "No open TCP ports discovered."
		    } else {
	        # Stage 2: targeted detail scan on discovered ports
	        Set-Phase "Phase 10 - Nmap TCP Detail"
	        Log-Info ("Phase 10B: Nmap TCP detail scan on {0} open port(s)..." -f $openTcpPorts.Count)
	        $portList = ($openTcpPorts | Sort-Object) -join ","
	        $detailTarget = $domain
	        $detailPrefix = @()
	        if ($discIp) {
	            # Avoid transient DNS issues; keep Host/SNI via script-args for http-/ssl- scripts.
	            $detailTarget = $discIp
	            $detailPrefix += @(
	                "-n",
	                "--script-args", ("http.host={0},tls.servername={0},ssl.servername={0}" -f $domain)
	            )
	        }

	        $tcpArgs = @()
	        $tcpArgs += $detailPrefix
	        $tcpArgs += @(
	            "-p", $portList,
	            "-sV",
	            "--version-intensity", "$NmapVersionIntensity",
	            "--script", $nmapScripts,
	            "--script-timeout", ("{0}s" -f $NmapScriptTimeoutSec),
	            ("-T{0}" -f $NmapTimingTemplate),
	            "--max-retries", "$NmapMaxRetries",
	            "--host-timeout", ("{0}m" -f $NmapHostTimeoutMin),
	            $detailTarget
	        )
	        if ($NmapDnsServers) {
	            $dnsArg2 = ($NmapDnsServers -replace '\s+','').Trim(',')
	            if ($dnsArg2) {
	                $targetTok2 = $tcpArgs[$tcpArgs.Count-1]
	                $prefix2 = @()
	                if ($tcpArgs.Count -gt 1) { $prefix2 = $tcpArgs[0..($tcpArgs.Count-2)] }
	                $tcpArgs = @($prefix2 + @("--dns-servers",$dnsArg2) + @($targetTok2))
	            }
	        }

		        try {
		            $nm = Invoke-NmapWithProgress -NmapArgs $tcpArgs -Label ("Nmap TCP Detail ({0} ports)" -f $openTcpPorts.Count) -ProgressEverySec $NmapProgressEverySec -MaxRuntimeSec ([int]($NmapDetailMaxMinutes * 60))
		            $detailOut = [string]$nm.Output
		            $detailStderr = [string]$nm.Stderr
		            $detailOk = Test-NmapHasHostScan -Output $detailOut -Stderr $detailStderr
		            $script:NmapDetailOk = [bool]$detailOk
		            $nmapOutput = $(if ($detailOk) { $detailOut } else { $discOut })
		            if ($nm.ExitCode -ne 0) { Add-ScanIssue -Operation "Nmap TCP detail" -Message "ExitCode=$($nm.ExitCode)" }
                    if ($nm.TimedOut) {
                        Add-ScanIssue -Operation "Nmap TCP detail" -Message ("Timed out after {0} minute(s)." -f $NmapDetailMaxMinutes)
                        Set-Coverage "Nmap TCP Scan" "Failed" ("Timed out after {0} minute(s) during detail scan." -f $NmapDetailMaxMinutes)
                    }
		            if (-not $detailOk) {
		                Add-ScanIssue -Operation "Nmap TCP detail" -Message "Detail scan did not produce a valid host scan output; falling back to discovery-only results."
		            }
		            $script:nmapRunLog.Add([PSCustomObject]@{
		                Label = "TCP Detail"
		                Target = $detailTarget
		                ExitCode = $nm.ExitCode
		                ElapsedSec = [int]$nm.Elapsed.TotalSeconds
		                OutputChars = $detailOut.Length
		                Args = ($nm.Args -join " ")
		                StderrPreview = (To-OneLine -Value $nm.Stderr -MaxLen 160)
		            })
		        } catch {
		            Add-ScanIssue -Operation "Nmap TCP detail" -Message $_.Exception.Message
		            $detailOut = ""
		            $detailStderr = ""
		            $detailOk = $false
		            $nmapOutput = $discOut
		        }
		    }

    if (-not $nmapOutput) { Add-ScanIssue -Operation "Nmap TCP scan" -Message "No Nmap output captured." }

	    # Parse port table (prefer detail output; fall back to discovery list if detail failed)
	    $openPorts = [System.Collections.Generic.List[PSCustomObject]]::new()
	    foreach ($line in ($nmapOutput -split "`n")) {
	        if ($line.Trim() -match '^(\d+)/(tcp|udp)\s+(open|filtered)\s+(\S+)\s*(.*)?$') {
	            $openPorts.Add([PSCustomObject]@{Port=$Matches[1];Proto=$Matches[2];Service=$Matches[4];Version=$Matches[5].Trim()})
	        }
	    }
		    $detailOk = $detailOk -and (Test-NmapHasHostScan -Output $detailOut -Stderr $detailStderr)
		    if (-not $detailOk -and $openPorts.Count -eq 0 -and $openTcpPorts.Count -gt 0) {
		        foreach ($p in ($openTcpPorts | Sort-Object)) {
		            $openPorts.Add([PSCustomObject]@{Port="$p";Proto="tcp";Service="(discovery)";Version=""})
		        }
	    }
    $dangerPorts = @{
        "21"=@("Critical","FTP Open","Disable FTP - use SFTP/FTPS.")
        "22"=@("High","SSH Exposed","Restrict to VPN/known IPs.")
        "23"=@("Critical","Telnet Open","Disable Telnet - use SSH.")
        "25"=@("Medium","SMTP Open","Verify open relay is disabled.")
        "53"=@("Medium","DNS Service Exposed (TCP)","If this host is not intended to serve DNS publicly, close port 53. If it is, restrict recursion and harden the DNS stack.")
        "445"=@("Critical","SMB Exposed","Block port 445 at the firewall.")
        "3306"=@("Critical","MySQL Exposed","Bind to localhost only.")
        "3389"=@("High","RDP Exposed","Restrict behind VPN + NLA.")
        "5432"=@("Critical","PostgreSQL Exposed","Restrict to localhost.")
        "5900"=@("High","VNC Exposed","Place behind VPN.")
        "6379"=@("Critical","Redis Exposed","Bind to localhost; set requirepass.")
        "9200"=@("Critical","Elasticsearch Exposed","Enable X-Pack; bind to localhost.")
        "27017"=@("Critical","MongoDB Exposed","Enable auth; bind to localhost.")
        "2375"=@("Critical","Docker API (no TLS)","Never expose Docker API without TLS.")
        "11211"=@("Critical","Memcached Exposed","Bind to localhost only.")
    }
	    $p10 = ""
	    if ($openPorts.Count -gt 0) {
	        if (-not $detailOk) { $p10 += hWarn "Port list is based on discovery scan only; Nmap detail scan did not return a valid host result." }
	        $portRows = $openPorts | ForEach-Object {
	            $p=$_; $rn = "INFO"
	            if ($dangerPorts.ContainsKey($p.Port)) {
	                $d=$dangerPorts[$p.Port]; Add-Finding $d[0] $d[1] $d[2] "$($p.Port)/$($p.Proto) $($p.Version)"
	                $rn = "$(hBadge $d[0] $(RiskClass $d[0])) $($d[1])"
	            }
	            ,@("<code>$($p.Port)/$($p.Proto)</code>", $p.Service, "$(EH $p.Version)", $rn)
	        }
	        $p10 += hTable @("Port","Service","Version","Risk") $portRows
	    } else {
	        if ($discTargetFail) {
	            $p10 += hWarn "Nmap could not resolve/target the host; port results are unavailable (this is not a 'clean' result)."
	            Set-Coverage "Nmap TCP Scan" "Failed" "Targeting failed (No targets / Failed to resolve)"
	        } else {
	            $p10 += hInfo "No open ports detected (may be filtered)."
	        }
	    }
		    $tcpCovNote = "Profile=$NmapTcpProfile; $($openTcpPorts.Count) open TCP port(s) detected"
		    if ($openTcpPorts.Count -gt 0 -and -not $detailOk) { $tcpCovNote += " (detail scan failed; discovery-only)" }
		    $tc = $coverageMap["Nmap TCP Scan"]
		    if (-not ($tc -and $tc.Status -eq "Failed")) {
		        Set-Coverage "Nmap TCP Scan" "Completed" $tcpCovNote
		    }
		    if ($script:SaveArtifactsEnabled) {
		        Write-ArtifactText -FileName "nmap_tcp_discovery.txt" -Content $discOut
		        Write-ArtifactText -FileName "nmap_tcp_detail.txt" -Content $detailOut
		    }

		    if ($EnableUdpScan) {
		        Set-Phase "Phase 10 - Nmap UDP Scan"
		        $p10 += "<h3>UDP Scan (Top $UdpTopPorts Ports)</h3>"
		        try {
	            $udpTarget = $domain
	            $udpPrefix = @()
	            if ($discIp) { $udpTarget = $discIp; $udpPrefix += @("-n") }
	            elseif ($targetIPv4) { $udpTarget = $targetIPv4; $udpPrefix += @("-n") }

	            $udpArgs = @()
	            $udpArgs += $udpPrefix
	            $udpArgs += @(
	                "-sU",
	                "--top-ports", "$UdpTopPorts",
	                "-sV",
	                ("-T{0}" -f ([Math]::Min($NmapTimingTemplate,3))),
	                "--max-retries", "$NmapMaxRetries",
	                "--host-timeout", ("{0}m" -f $NmapHostTimeoutMin),
	                "--open",
	                $udpTarget
	            )
	            if ($NmapDnsServers) {
	                $dnsArgU = ($NmapDnsServers -replace '\s+','').Trim(',')
	                if ($dnsArgU) {
	                    $targetTokU = $udpArgs[$udpArgs.Count-1]
	                    $prefixU = @()
	                    if ($udpArgs.Count -gt 1) { $prefixU = $udpArgs[0..($udpArgs.Count-2)] }
	                    $udpArgs = @($prefixU + @("--dns-servers",$dnsArgU) + @($targetTokU))
	                }
	            }
			            $unm = Invoke-NmapWithProgress -NmapArgs $udpArgs -Label ("Nmap UDP (Top {0})" -f $UdpTopPorts) -ProgressEverySec $NmapProgressEverySec -MaxRuntimeSec ([int]($NmapUdpMaxMinutes * 60))
			            $udpNmapOutput = [string]$unm.Output
		            if ($unm.ExitCode -ne 0) { Add-ScanIssue -Operation "Nmap UDP scan" -Message "ExitCode=$($unm.ExitCode)" }
                    if ($unm.TimedOut) {
                        Add-ScanIssue -Operation "Nmap UDP top-ports scan" -Message ("Timed out after {0} minute(s)." -f $NmapUdpMaxMinutes)
                        Set-Coverage "Nmap UDP top ports" "Failed" ("Timed out after {0} minute(s)." -f $NmapUdpMaxMinutes)
                    }
	            $script:nmapRunLog.Add([PSCustomObject]@{
	                Label = "UDP Top Ports"
	                Target = $udpTarget
	                ExitCode = $unm.ExitCode
                ElapsedSec = [int]$unm.Elapsed.TotalSeconds
                OutputChars = $udpNmapOutput.Length
                Args = ($unm.Args -join " ")
                StderrPreview = (To-OneLine -Value $unm.Stderr -MaxLen 160)
            })
	            $udpOk = Test-NmapHasHostScan -Output $udpNmapOutput -Stderr $unm.Stderr
	            if (-not $udpOk) {
	                Add-ScanIssue -Operation "Nmap UDP top-ports scan" -Message "UDP scan did not produce a valid host scan output (likely DNS resolution failure); results ignored."
	                $p10 += hWarn "UDP scan did not return a valid host result; results ignored. See Tool / Runtime Issues."
	                Set-Coverage "Nmap UDP top ports" "Failed" "No valid host scan output (resolution/target issue)"
	            } else {
	                $udpPorts = [System.Collections.Generic.List[PSCustomObject]]::new()
	                foreach ($line in ($udpNmapOutput -split "`n")) {
	                    if ($line.Trim() -match '^(\d+)/udp\s+(open|open\|filtered)\s+(\S+)\s*(.*)?$') {
	                        $udpPorts.Add([PSCustomObject]@{Port=$Matches[1];Service=$Matches[3];Version=$Matches[4].Trim()})
	                    }
	                }
	                if ($udpPorts.Count -gt 0) {
	                $dangerUdp = @{
	                    "69"=@("High","TFTP (UDP) Exposed","Disable TFTP on internet-facing hosts.")
	                    "161"=@("High","SNMP (UDP) Exposed","Restrict SNMP to management networks and enforce SNMPv3.")
	                    "1900"=@("Medium","SSDP/UPnP (UDP) Exposed","Disable UPnP/SSDP on external interfaces.")
	                    "11211"=@("Critical","Memcached UDP Exposed","Disable UDP on Memcached and restrict access to localhost.")
	                }
	                $udpRows = $udpPorts | ForEach-Object {
                    $u = $_
                    $note = "INFO"
                    if ($dangerUdp.ContainsKey($u.Port)) {
                        $d = $dangerUdp[$u.Port]
                        Add-Finding $d[0] $d[1] $d[2] "$($u.Port)/udp $($u.Version)"
                        $note = "$(hBadge $d[0] $(RiskClass $d[0])) $($d[1])"
                    }
                    ,@("<code>$($u.Port)/udp</code>", $u.Service, "$(EH $u.Version)", $note)
                }
	                $p10 += hTable @("Port","Service","Version","Risk") $udpRows
	                } else {
	                    $p10 += hInfo "No open UDP ports detected in top-$UdpTopPorts scan."
	                }
	                Set-Coverage "Nmap UDP top ports" "Completed" "Top-$UdpTopPorts UDP scan finished; $($udpPorts.Count) open/filtered UDP port(s)"
	                if ($script:SaveArtifactsEnabled) {
	                    Write-ArtifactText -FileName "nmap_udp_topports.txt" -Content $udpNmapOutput
	                }
	            }
		        } catch {
	            Add-ScanIssue -Operation "Nmap UDP top-ports scan" -Message $_.Exception.Message
	            $p10 += hWarn "UDP scan failed: $(EH $_.Exception.Message)"
	            Set-Coverage "Nmap UDP top ports" "Failed" $_.Exception.Message
        }
    }

    if ($EnableIPv6Scan) {
        Set-Phase "Phase 10 - Nmap IPv6 Scan"
        $p10 += "<h3>IPv6 Surface Check</h3>"
        if ($targetIPv6) {
            try {
                $v6Args = @(
                    "-6",
                    "-p","80,443",
                    "-sV",
                    ("-T{0}" -f ([Math]::Min($NmapTimingTemplate,4))),
                    "--max-retries", "$NmapMaxRetries",
                    "--host-timeout", ("{0}m" -f $NmapHostTimeoutMin),
                    "--open",
                    $domain
                )
                if ($NmapDnsServers) {
                    $dnsArgV6 = ($NmapDnsServers -replace '\s+','').Trim(',')
                    if ($dnsArgV6) {
                        $targetTokV6 = $v6Args[$v6Args.Count-1]
                        $prefixV6 = @()
                        if ($v6Args.Count -gt 1) { $prefixV6 = $v6Args[0..($v6Args.Count-2)] }
                        $v6Args = @($prefixV6 + @("--dns-servers",$dnsArgV6) + @($targetTokV6))
                    }
                }
                $vnm = Invoke-NmapWithProgress -NmapArgs $v6Args -Label "Nmap IPv6 (80/443)" -ProgressEverySec $NmapProgressEverySec -MaxRuntimeSec ([int]($NmapIPv6MaxMinutes * 60))
                $ipv6NmapOutput = [string]$vnm.Output
                if ($vnm.ExitCode -ne 0) { Add-ScanIssue -Operation "Nmap IPv6 scan" -Message "ExitCode=$($vnm.ExitCode)" }
                if ($vnm.TimedOut) {
                    Add-ScanIssue -Operation "Nmap IPv6 scan" -Message ("Timed out after {0} minute(s)." -f $NmapIPv6MaxMinutes)
                    Set-Coverage "Nmap IPv6 spot check" "Failed" ("Timed out after {0} minute(s)." -f $NmapIPv6MaxMinutes)
                }
                $script:nmapRunLog.Add([PSCustomObject]@{
                    Label = "IPv6 80/443"
                    Target = $domain
                    ExitCode = $vnm.ExitCode
                    ElapsedSec = [int]$vnm.Elapsed.TotalSeconds
                    OutputChars = $ipv6NmapOutput.Length
                    Args = ($vnm.Args -join " ")
                    StderrPreview = (To-OneLine -Value $vnm.Stderr -MaxLen 160)
                })
                $ipv6Ports = [System.Collections.Generic.List[PSCustomObject]]::new()
                foreach ($line in ($ipv6NmapOutput -split "`n")) {
                    if ($line.Trim() -match '^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)?$') {
                        $ipv6Ports.Add([PSCustomObject]@{Port=$Matches[1];Proto=$Matches[2];Service=$Matches[3];Version=$Matches[4].Trim()})
                    }
                }
                if ($ipv6Ports.Count -gt 0) {
                    $ipv6Rows = $ipv6Ports | ForEach-Object {
                        ,@("<code>$($_.Port)/$($_.Proto)</code>", $_.Service, "$(EH $_.Version)")
                    }
                    $p10 += hWarn "IPv6-exposed services detected. Validate parity with IPv4 firewall controls."
                    $p10 += hTable @("Port","Service","Version") $ipv6Rows
                    Add-Finding "Medium" "IPv6 Services Exposed" "Apply equivalent hardening/firewall controls to IPv6 paths." "$($ipv6Ports.Count) open IPv6 service(s)"
                } else {
                    $p10 += hPass "No open IPv6 ports detected on 80/443."
                }
                Set-Coverage "Nmap IPv6 spot check" "Completed" "IPv6 scan completed for ports 80/443"
                if ($script:SaveArtifactsEnabled) {
                    Write-ArtifactText -FileName "nmap_ipv6_80_443.txt" -Content $ipv6NmapOutput
                }
            } catch {
                Add-ScanIssue -Operation "Nmap IPv6 scan" -Message $_.Exception.Message
                $p10 += hWarn "IPv6 scan failed: $(EH $_.Exception.Message)"
                Set-Coverage "Nmap IPv6 spot check" "Failed" $_.Exception.Message
            }
        } else {
            $p10 += hInfo "IPv6 scan requested, but no AAAA record resolved for target."
            Set-Coverage "Nmap IPv6 spot check" "Not available" "No AAAA record resolved"
        }
    }

    Add-Section "10. Exposed Network Services" $p10

	    # TLS Analysis
	    Set-Phase "Phase 10 - TLS and Infrastructure Analysis"
	    $p11 = ""; $tlsIssues = $false
	    $canInfraAnalyze = ($detailOk -and -not [string]::IsNullOrWhiteSpace($detailOut))
	    if (-not $canInfraAnalyze) {
	        $p11 += hWarn "TLS/SSH/infrastructure analysis requires Nmap detail scan output with scripts. Detail scan did not produce a valid host result (see Tool / Runtime Issues)."
	        $rawDisc = ($discOut -split "`n") | Where-Object {$_ -match "open|PORT|^Nmap scan report|Host is|Service Info"}
	        if ($rawDisc.Count -gt 0) {
	            $p11 += "<h3>Raw Output (discovery)</h3>" + (hPre ($rawDisc -join "`n"))
	        }
	    } else {
	        $infraOut = $detailOut
		        $hasTlsEvidence = ($infraOut -match "(?i)ssl-enum-ciphers|TLSv1\.|ciphers:|heartbleed|poodle|dh-params")
	        $hasSshEvidence = ($infraOut -match "(?i)ssh2-enum-algos")
	        if (-not ($hasTlsEvidence -or $hasSshEvidence)) {
	            $p11 += hWarn "Nmap detail output did not include expected ssl/ssh script output. TLS/SSH checks may be incomplete."
	        }

	        $p11 += "<h3>Protocol Support</h3>"
	        foreach ($pc in @(
	            @{P="SSLv2";   R="Critical"; N="SSLv2 (Broken)"}
	            @{P="SSLv3";   R="Critical"; N="SSLv3 / POODLE"}
	            @{P="TLSv1\.0";R="High";     N="TLS 1.0 (Deprecated)"}
	            @{P="TLSv1\.1";R="High";     N="TLS 1.1 (Deprecated)"}
	        )) {
	            if ($infraOut -match $pc.P) {
	                $p11 += hFail "$(hBadge $pc.R $(RiskClass $pc.R)) $($pc.N) is supported."
	                Add-Finding $pc.R "Weak TLS: $($pc.N)" "Disable $($pc.N). Only offer TLS 1.2 and TLS 1.3."
	                $tlsIssues=$true
	            }
	        }
	        if (-not $tlsIssues) { $p11 += hPass "No deprecated TLS protocols detected." }

	        $cipherSource = (($infraOut -split "`n") | Where-Object {
	            $_ -match "ssl-enum-ciphers" -or $_ -match "^\|"
	        }) -join "`n"
	        if (-not $cipherSource) { $cipherSource = $infraOut }

        $p11 += "<h3>Weak Ciphers</h3>"; $cipherIssues=$false
        foreach ($cc in @(
            @{P="(?i)\b(?:[A-Z0-9]+[-_])*NULL(?:[-_][A-Z0-9]+)+\b"; R="Critical"; N="NULL Cipher (no encryption)"}
            @{P="(?i)\bEXPORT\b";                                  R="Critical"; N="EXPORT Cipher (breakable)"}
            @{P="(?i)\bRC4\b";                                     R="High";     N="RC4 (broken)"}
            @{P="(?i)\bDES\b";                                     R="High";     N="DES (56-bit, broken)"}
            @{P="(?i)\b(3DES|IDEA|RC2)\b";                         R="Medium";   N="3DES/IDEA/RC2 (deprecated)"}
            @{P="(?i)\bMD5\b";                                     R="Medium";   N="MD5 MAC (weak integrity)"}
            @{P="(?i)\b(ADH|AECDH|ANON)\b";                        R="Critical"; N="Anonymous Cipher (no auth)"}
        )) {
            if ($cipherSource -match $cc.P) {
                $p11 += hFail "$(hBadge $cc.R $(RiskClass $cc.R)) $($cc.N)"
                Add-Finding $cc.R "Weak Cipher: $($cc.N)" "Disable this cipher. Use AES-256-GCM or ChaCha20-Poly1305 only."
                $cipherIssues=$true; $tlsIssues=$true
            }
        }
        if (-not $cipherIssues) { $p11 += hPass "No common weak ciphers detected." }

	        $p11 += "<h3>Known TLS Vulnerabilities</h3>"; $tlsVulnFound=$false
	        foreach ($vc in @(
	            @{P="VULNERABLE.*heartbleed|heartbleed.*VULNERABLE"; R="Critical"; N="Heartbleed (CVE-2014-0160)"}
	            @{P="VULNERABLE.*poodle|poodle.*VULNERABLE";         R="Critical"; N="POODLE (CVE-2014-3566)"}
	            @{P="VULNERABLE.*dh-params|Logjam|weak DH";          R="High";     N="Logjam / Weak DH"}
	        )) {
	            if ($infraOut -match $vc.P) {
	                $p11 += hFail "$(hBadge 'VULNERABLE' 'critical') $($vc.N)"
	                Add-Finding $vc.R $vc.N "Patch immediately - update OpenSSL and web server."
	                $tlsVulnFound=$true
	            }
	        }
	        if (-not $tlsVulnFound) { $p11 += hPass "Heartbleed, POODLE, Logjam: not detected." }

	        if ($infraOut -match "ssh2-enum-algos") {
	            $p11 += "<h3>SSH Algorithms</h3>"
	            if ($infraOut -match "hmac-sha1\b") {
	                $p11 += hWarn "Weak SSH MAC <code>hmac-sha1</code> offered."
	                Add-Finding "Low" "Weak SSH MAC: hmac-sha1" "Add: MACs hmac-sha2-256,hmac-sha2-512 to sshd_config."
	            }
	            if ($infraOut -match "diffie-hellman-group1-sha1|diffie-hellman-group14-sha1") {
	                $p11 += hWarn "Weak SSH KEX (group1/group14) detected."
	                Add-Finding "Medium" "Weak SSH Key Exchange" "Use curve25519-sha256. Disable group1/group14-sha1."
	            }
	            if ($infraOut -match "arcfour|blowfish-cbc|3des-cbc") {
	                $p11 += hFail "Weak SSH ciphers (arcfour/blowfish/3des) detected."
	                Add-Finding "High" "Weak SSH Ciphers" "Restrict to aes256-gcm@openssh.com, chacha20-poly1305@openssh.com."
	            }
	        }

	        if ($infraOut -match "Access-Control-Allow-Origin: \*") {
	            $p11 += "<h3>CORS</h3>" + (hFail "Wildcard CORS (<code>*</code>) detected - any origin can access this API.")
	            Add-Finding "High" "CORS Wildcard (*)" "Restrict Access-Control-Allow-Origin to specific trusted domains."
	        }

	        if ($infraOut -match "http-enum:\s*\n\s+/") {
	            $enumLines = ($infraOut -split "`n") | Where-Object {$_ -match "^\|.*/"}
	            $p11 += "<h3>http-enum Paths Found</h3>" + (hPre ($enumLines -join "`n"))
	            Add-Finding "Medium" "http-enum Found Web Paths" "Review each discovered path - remove dev/admin/backup endpoints from production."
	        }

	        # Raw nmap (filtered)
	        $raw = ($infraOut -split "`n") | Where-Object {$_ -match "open|PORT|^\||^\|_|Nmap scan report|Host is|Service Info"}
	        $p11 += "<h3>Raw Output (filtered)</h3>" + (hPre ($raw -join "`n"))
	    }
	    Add-Section "11. Encryption & Remote Access Hardening" $p11
} else {
    Set-Coverage "Nmap TCP Scan" "Skipped" "-SkipNmap enabled"
    Set-Coverage "Nmap UDP top ports" "Skipped" "-SkipNmap enabled"
    Set-Coverage "Nmap IPv6 spot check" "Skipped" "-SkipNmap enabled"
}

# ════════════════════════════════════════════════════════════
# PHASE 11  CISA KEV Catalog
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 11 - CISA KEV Cross-Reference"
Log-Info "Phase 11: CISA KEV catalog cross-reference..."
$p12 = ""
try {
    $kev = Invoke-RestMethodSafe -Uri "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" -TimeoutSec 30 -Headers @{ }
    $kevList = $kev.vulnerabilities
    Log-Info "KEV catalog loaded: $($kevList.Count) entries"

    $kevByCve = @{}
    $kevByProduct = @{}
    foreach ($kv in $kevList) {
        $cveKey = ([string]$kv.cveID).ToUpperInvariant()
        if ($cveKey) { $kevByCve[$cveKey] = $kv }

        $vpKey = ("{0}|{1}" -f ([string]$kv.vendorProject).ToLowerInvariant(), ([string]$kv.product).ToLowerInvariant())
        if (-not $kevByProduct.ContainsKey($vpKey)) {
            $kevByProduct[$vpKey] = [System.Collections.Generic.List[object]]::new()
        }
        $kevByProduct[$vpKey].Add($kv)
    }

    $detectedCves = @()
    if ($nmapOutput) {
        $detectedCves = [regex]::Matches($nmapOutput, '(?i)\bCVE-\d{4}-\d{4,7}\b') |
            ForEach-Object { $_.Value.ToUpperInvariant() } |
            Sort-Object -Unique
    }

    $confirmedKevHits = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($dc in $detectedCves) {
        if ($kevByCve.ContainsKey($dc)) {
            $m = $kevByCve[$dc]
            $confirmedKevHits.Add([PSCustomObject]@{
                CVE = $m.cveID
                Vendor = $m.vendorProject
                Product = $m.product
                Name = $m.vulnerabilityName
                Due = $m.dueDate
            })
            Add-Finding "Critical" "CISA KEV Confirmed: $($m.cveID)" "Actively exploited vulnerability confirmed by scanner evidence. Patch/mitigate immediately per CISA guidance." "$($m.vendorProject) $($m.product): $($m.vulnerabilityName)"
        }
    }

    if ($confirmedKevHits.Count -gt 0) {
        $p12 += hAlert "&#9888; $($confirmedKevHits.Count) KEV entry(ies) confirmed via explicit CVE evidence in scan output." "danger"
        $kRows = $confirmedKevHits | ForEach-Object {
            ,@("<a href='https://nvd.nist.gov/vuln/detail/$($_.CVE)' target='_blank'>$($_.CVE)</a>",
               $_.Vendor, $_.Product, "$(EH $_.Name)", $_.Due)
        }
        $p12 += hTable @("CVE","Vendor","Product","Vulnerability","CISA Due Date") $kRows
    } else {
        if ($detectedCves.Count -gt 0) {
            $p12 += hPass "No detected CVE identifiers intersected with the CISA KEV catalog."
        } else {
            $p12 += hInfo "No explicit CVE identifiers were present in current scan output to validate against KEV."
        }
    }

    $possibleMatches = [System.Collections.Generic.List[PSCustomObject]]::new()
    $seenPossible = @{}
    if ($nmapOutput) {
        $cpePairs = [regex]::Matches($nmapOutput, 'cpe:/[aho]:([^:\s]+):([^:\s]+):?([^\s:]*)') | ForEach-Object {
            [PSCustomObject]@{
                Vendor = $_.Groups[1].Value.ToLowerInvariant()
                Product = $_.Groups[2].Value.ToLowerInvariant()
                Version = $_.Groups[3].Value
            }
        }
        foreach ($cp in $cpePairs) {
            $kp = ("{0}|{1}" -f $cp.Vendor, $cp.Product)
            if (-not $kevByProduct.ContainsKey($kp)) { continue }
            foreach ($km in $kevByProduct[$kp]) {
                $pKey = ("{0}|{1}|{2}" -f $cp.Vendor, $cp.Product, $km.cveID)
                if ($seenPossible[$pKey]) { continue }
                $seenPossible[$pKey] = $true
                $possibleMatches.Add([PSCustomObject]@{
                    Vendor = $km.vendorProject
                    Product = $km.product
                    CVE = $km.cveID
                    Name = $km.vulnerabilityName
                    Evidence = "Detected CPE: $($cp.Vendor):$($cp.Product):$($cp.Version)"
                })
            }
        }
    }
    if ($possibleMatches.Count -gt 0) {
        $p12 += "<h3>Potential KEV Product Relevance (Not Confirmed)</h3>"
        $p12 += hInfo "These entries are based on exact CPE vendor/product alignment only. They are not treated as confirmed vulnerabilities without explicit CVE evidence."
        $pmRows = $possibleMatches | Select-Object -First 30 | ForEach-Object {
            ,@("<a href='https://nvd.nist.gov/vuln/detail/$($_.CVE)' target='_blank'>$($_.CVE)</a>",
               $_.Vendor, $_.Product, "$(EH $_.Name)", "<code>$(EH $_.Evidence)</code>")
        }
        $p12 += hTable @("CVE","Vendor","Product","Vulnerability","Evidence") $pmRows
        if ($possibleMatches.Count -gt 30) {
            $p12 += hInfo "Showing first 30 of $($possibleMatches.Count) potential product-level KEV references."
        }
    } else {
        $p12 += hInfo "No exact CPE vendor/product pairs mapped to KEV products from available scan output."
    }

    $p12 += hInfo "Source: <a href='https://www.cisa.gov/known-exploited-vulnerabilities-catalog' target='_blank'>CISA KEV Catalog</a> ($($kevList.Count) entries)"
} catch {
    Add-ScanIssue -Operation "CISA KEV lookup" -Message $_.Exception.Message
    $p12 = hAlert "CISA KEV lookup failed: $(EH $_.Exception.Message)" "warn"
    Log-Warn "KEV lookup failed"
}
Add-Section "12. Actively Exploited Vulnerability Check (CISA KEV)" $p12

# ════════════════════════════════════════════════════════════
# PHASE 12  CVE Intelligence (Shodan)
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 12 - CVE Intelligence"
Log-Info "Phase 12: CVE intelligence (Shodan InternetDB)..."
$p13 = ""
if ($targetIP) {
    try {
        $sh = Invoke-RestMethodSafe -Uri "https://internetdb.shodan.io/$targetIP" -TimeoutSec 15 -Headers @{ }
        if ($sh.vulns -and $sh.vulns.Count -gt 0) {
            $p13 += hAlert "Shodan reports $($sh.vulns.Count) known CVE(s) for IP <code>$targetIP</code>." "danger"
            $sRows = $sh.vulns | ForEach-Object {
                ,@("<a href='https://nvd.nist.gov/vuln/detail/$_' target='_blank'>$_</a>",
                   "<a href='https://www.shodan.io/vuln/$_' target='_blank'>Shodan</a>")
            }
            $p13 += hTable @("CVE","Reference") $sRows
            $sh.vulns | ForEach-Object { Add-Finding "High" "CVE: $_" "Patch this known vulnerability. See NVD for details." $targetIP }
            Log-Warn "Shodan: $($sh.vulns.Count) CVEs"
        } else {
            $p13 += hPass "Shodan InternetDB: no known CVEs for <code>$targetIP</code>."
        }
        if ($sh.ports)     { $p13 += hInfo "Shodan open ports: <code>$($sh.ports -join ', ')</code>" }
        if ($sh.hostnames) { $p13 += hInfo "Shodan hostnames: <code>$($sh.hostnames -join ', ')</code>" }
        if ($sh.tags)      { $p13 += hInfo "Shodan tags: <code>$($sh.tags -join ', ')</code>" }
        if ($sh.cpes)      { $p13 += hInfo "Shodan CPEs: <code>$($sh.cpes -join ', ')</code>" }
    } catch {
        Add-ScanIssue -Operation "Shodan InternetDB lookup" -Message $_.Exception.Message
        $p13 = hAlert "Shodan lookup failed: $(EH $_.Exception.Message)" "warn"
    }
    if ($nmapOutput) {
        $p13 += "<h3>Service Version CVE Links</h3><ul>"
        $seen = @{}
        ($nmapOutput -split "`n") | ForEach-Object {
            if ($_ -match '^\d+/tcp\s+open\s+(\S+)\s+(.+)$') {
                $svc=$Matches[1]; $ver=$Matches[2] -replace "[()]",""
                $key="$svc $ver"
                if (-not $seen[$key] -and $ver -match "\d+\.\d+") {
                    $seen[$key]=$true
                    $q=[Uri]::EscapeDataString($key)
                    $p13 += "<li><strong>$(EH $key)</strong>: <a href='https://nvd.nist.gov/vuln/search/results?query=$q' target='_blank'>NVD</a> &nbsp;|&nbsp; <a href='https://vulners.com/search?query=$q' target='_blank'>Vulners</a></li>"
                }
            }
        }
        $p13 += "</ul>"
    }
} else { $p13 = hInfo "Could not resolve IP for Shodan lookup." }
Add-Section "13. Public CVE Intelligence" $p13

# ════════════════════════════════════════════════════════════
# PHASE 13  Web App Testing (Nikto) — only if -WebAppTest
# ════════════════════════════════════════════════════════════
if ($WebAppTest) {
    Set-Phase "Phase 13 - Web App Testing (Nikto)"
    Log-Info "Phase 13: Web application testing (Nikto)..."
    $p14 = hAlert "&#9888; Active scanning mode - Nikto is making real requests to the target." "warn"
    try {
        # Auto-prefer WSL Nikto when available (avoids Windows Perl TLS/module issues), unless user explicitly chose otherwise.
        if (-not $PSBoundParameters.ContainsKey("PreferWslNikto")) {
            try {
                $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
                if ($wsl) {
                    $wslArgs = @()
                    if ($WslDistro) { $wslArgs += @("-d", $WslDistro) }
                    $wslArgs += @("-e","bash","-lc","command -v nikto >/dev/null 2>&1 && echo OK")
                    $ok = & $wsl.Source @wslArgs 2>$null
                    if ([string]$ok -match "OK") { $PreferWslNikto = $true }
                }
            } catch { }
        }

        $nk = Get-NiktoCommand
        if (-not $nk) {
            $p14 += hFail "Nikto command not available. Web app testing could not be executed."
            if ($script:WslPreflight) {
                $p14 += hInfo ("WSL preflight: wsl={0}, nikto={1}, dns={2}, https={3}" -f $script:WslPreflight.WslPresent, $script:WslPreflight.NiktoPresent, $script:WslPreflight.DnsResolveOk, $script:WslPreflight.HttpsFetchOk)
                if ($script:WslPreflight.Fix -and $script:WslPreflight.Fix.Count -gt 0) {
                    $p14 += hInfo "Setup assistant (copy/paste):"
                    $p14 += hPre (($script:WslPreflight.Fix | ForEach-Object { [string]$_ }) -join "`r`n")
                }
            } else {
                $p14 += hInfo "Fix: install Nikto (WSL recommended) and rerun with <code>-WebAppTest</code>."
            }
            Add-ScanIssue -Operation "Nikto availability" -Message "Get-NiktoCommand returned null"
            Set-Coverage "Nikto web app test" "Failed" "Nikto not available"
	        } else {
		        $niktoExit = 0
		        $niktoVersion = ""
		        $niktoElapsedSec = 0
		        $niktoStartOk = $false
		        $niktoCmdSummary = ""
		        $niktoFirstAttemptOut = ""
		        $niktoFirstAttemptExit = $null
		        $niktoRetriedViaWsl = $false
		        $niktoRetryReason = ""
		        if ($nk.Mode -eq "wsl") {
		            $dn = if ($nk.Distro) { $nk.Distro } elseif ($WslDistro) { $WslDistro } else { "" }
		            if ($dn) { $p14 += hInfo "Nikto executed via WSL (distro: <code>$(EH $dn)</code>)." }
		            else { $p14 += hInfo "Nikto executed via WSL." }
	        }

	        # Best-effort: record Nikto version (for "did we actually invoke nikto" verification).
	        try {
	            if ($nk.Mode -eq "nikto") {
	                $niktoVersion = (& $nk.Command -Version 2>&1 | Out-String).Trim()
	                $niktoCmdSummary = ("{0} -h {1} -Format txt -nointeractive" -f $nk.Command, $TargetUrl)
	            } elseif ($nk.Mode -eq "wsl") {
	                $wslArgsV = @()
	                if ($nk.Distro) { $wslArgsV += @("-d", $nk.Distro) }
	                $wslArgsV += @("-e","nikto","-Version")
	                $niktoVersion = (& $nk.Command @wslArgsV 2>&1 | Out-String).Trim()
	                $niktoCmdSummary = ("wsl nikto -h {0} -Format txt -nointeractive" -f $TargetUrl)
	            } else {
	                $niktoVersion = (& $nk.Perl $nk.Script -Version 2>&1 | Out-String).Trim()
	                $niktoCmdSummary = ("perl nikto.pl -h {0} -Format txt -nointeractive" -f $TargetUrl)
	            }
		            if ($niktoVersion.Length -gt 180) { $niktoVersion = $niktoVersion.Substring(0,180) + "..." }
		        } catch { }

				        function Invoke-NiktoOnce {
				            param(
				                $CmdObj,
				                [int]$MaxRuntimeSec = 0
				            )
				            $sw = [System.Diagnostics.Stopwatch]::StartNew()
				            $out = ""
				            $ec = 0
                            $timedOut = $false

			            $tmpOut = Join-Path $env:TEMP ("bf_nikto_{0}_out.txt" -f ([Guid]::NewGuid().ToString("N")))
			            $tmpErr = Join-Path $env:TEMP ("bf_nikto_{0}_err.txt" -f ([Guid]::NewGuid().ToString("N")))

			            $exe = ""
			            $args = @()
			            if ($CmdObj.Mode -eq "nikto") {
			                $exe = [string]$CmdObj.Command
			                $args = @("-h",$TargetUrl,"-Format","txt","-nointeractive")
			            } elseif ($CmdObj.Mode -eq "wsl") {
			                $exe = [string]$CmdObj.Command
			                if ($CmdObj.Distro) { $args += @("-d", $CmdObj.Distro) }
			                $args += @("-e","nikto","-h",$TargetUrl,"-Format","txt","-nointeractive")
			            } else {
			                $exe = [string]$CmdObj.Perl
			                $args = @([string]$CmdObj.Script,"-h",$TargetUrl,"-Format","txt","-nointeractive")
			            }

				            $p = Start-Process -FilePath $exe -ArgumentList $args -NoNewWindow -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
				            while (-not $p.HasExited) {
				                Start-Sleep -Seconds 30
                                if ($MaxRuntimeSec -gt 0 -and $sw.Elapsed.TotalSeconds -ge $MaxRuntimeSec) {
                                    $timedOut = $true
                                    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
                                    Log-Warn ("Nikto exceeded watchdog timeout ({0} min). Process was terminated." -f [Math]::Round(($MaxRuntimeSec/60.0),1))
                                    break
                                }
				                if ($p.HasExited) { break }
				                $kbOut = 0
				                $kbErr = 0
			                $cpu = $null
			                try { if (Test-Path $tmpOut) { $kbOut = [Math]::Round(((Get-Item $tmpOut).Length / 1KB), 0) } } catch {}
			                try { if (Test-Path $tmpErr) { $kbErr = [Math]::Round(((Get-Item $tmpErr).Length / 1KB), 0) } } catch {}
			                try {
			                    $gp = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
			                    if ($gp) { $cpu = [double]$gp.CPU }
			                } catch {}
			                $cpuStr = ""
			                if ($null -ne $cpu) { $cpuStr = (" cpu={0}s" -f ([Math]::Round($cpu,1))) }
				                Log-Info ("Nikto still running... elapsed {0} min (stdout {1}KB, stderr {2}KB{3})" -f ([Math]::Round($sw.Elapsed.TotalMinutes,1)), $kbOut, $kbErr, $cpuStr)
				            }
                            try { if (-not $p.HasExited) { $null = $p.WaitForExit(5000) } else { $p.WaitForExit() } } catch { }
				            $sw.Stop()

			            try { if (Test-Path $tmpOut) { $out += (Get-Content -Path $tmpOut -Raw) } } catch {}
			            try { if (Test-Path $tmpErr) { $out += "`r`n" + (Get-Content -Path $tmpErr -Raw) } } catch {}
			            try { $ec = [int]$p.ExitCode } catch { $ec = 0 }
			            try { Remove-Item -Path $tmpOut -Force -ErrorAction SilentlyContinue } catch {}
			            try { Remove-Item -Path $tmpErr -Force -ErrorAction SilentlyContinue } catch {}

				            return [PSCustomObject]@{ Out=$out; ExitCode=[int]$ec; ElapsedSec=[int]$sw.Elapsed.TotalSeconds; TimedOut=[bool]$timedOut }
				        }

			        $run1 = Invoke-NiktoOnce -CmdObj $nk -MaxRuntimeSec ([int]($NiktoMaxMinutes * 60))
			        $niktoOut = [string]$run1.Out
			        $niktoExit = [int]$run1.ExitCode
			        $niktoElapsedSec = [int]$run1.ElapsedSec
                    $niktoTimedOut = [bool]$run1.TimedOut

			        # Antifragile behavior: if Windows Nikto can't do HTTPS due to missing TLS/modules, retry via WSL Nikto if available.
		        $needsWslRetry = $false
		        if ($nk.Mode -ne "wsl") {
		            if ($niktoOut -match "TLS/SSL support not available" -or $niktoOut -match "(?im)Required module not found:") {
		                $needsWslRetry = $true
		            }
		        }
		        if ($needsWslRetry) {
		            $wslNk = Get-WslNiktoCommand -Distro $WslDistro
		            if ($wslNk) {
		                $niktoFirstAttemptOut = $niktoOut
		                $niktoFirstAttemptExit = $niktoExit
		                $niktoRetryReason = $(if ($niktoOut -match "TLS/SSL support not available") { "missing TLS/SSL Perl modules for HTTPS" } else { "missing required Perl module(s)" })
		                $p14 += hWarn "Nikto initial attempt could not fully test HTTPS ($niktoRetryReason). Retrying via WSL Nikto."

			                $run2 = Invoke-NiktoOnce -CmdObj $wslNk -MaxRuntimeSec ([int]($NiktoMaxMinutes * 60))
			                $niktoOut = [string]$run2.Out
			                $niktoExit = [int]$run2.ExitCode
			                $niktoElapsedSec = [int]$run2.ElapsedSec
                            $niktoTimedOut = [bool]$run2.TimedOut
			                $niktoRetriedViaWsl = $true

		                $nk = $wslNk
		                $niktoCmdSummary = ("wsl nikto -h {0} -Format txt -nointeractive" -f $TargetUrl)
		            }
		        }

	        # Heuristic: did Nikto appear to actually start a scan (vs immediate failure)?
	        if ($niktoOut -match '(?im)^\s*-\s*Nikto\s+v|^\s*\+\s*Target\s+IP|^\s*\+\s*Target\s+Hostname|^\s*\+\s*Start\s+Time') {
	            $niktoStartOk = $true
	        }
	        $versionLine = ""
	        try {
	            $mver = [regex]::Match($niktoOut, '(?im)^\s*-\s*Nikto\s+v.*$')
	            if ($mver.Success) { $versionLine = $mver.Value.Trim() }
	        } catch { }

		        if ($niktoExit -ne 0) {
		            Add-ScanIssue -Operation "Nikto exit code" -Message "Nikto exited with code $niktoExit"
		        }
                if ($niktoTimedOut) {
                    Add-ScanIssue -Operation "Nikto scan timeout" -Message ("Timed out after {0} minute(s)." -f $NiktoMaxMinutes)
                    $p14 += hWarn ("Nikto timed out after {0} minute(s). Output may be partial." -f $NiktoMaxMinutes)
                }

		        $p14 += "<h3>Nikto Verification</h3>"
		        $p14 += hTable @("Signal","Value") @(
		            ,@("<strong>Mode</strong>", "<code>$(EH $nk.Mode)</code>")
		            ,@("<strong>Version</strong>", "<code>$(EH ($(if ($versionLine) { $versionLine } else { $niktoVersion })))</code>")
		            ,@("<strong>Exit</strong>", "$(if ($niktoExit -eq 0) { hBadge "0" "pass" } else { hBadge "$niktoExit" "fail" })")
		            ,@("<strong>Elapsed</strong>", "<code>${niktoElapsedSec}s</code>")
		            ,@("<strong>Started scan</strong>", "$(if ($niktoStartOk) { hBadge "YES" "pass" } else { hBadge "NO" "fail" })")
		            ,@("<strong>Command (summary)</strong>", "<code>$(EH $niktoCmdSummary)</code>")
		        )
		        if ($niktoRetriedViaWsl) {
		            $p14 += hInfo "Nikto was retried via WSL to restore HTTPS/TLS coverage (first attempt output is saved as an artifact when -SaveArtifacts is enabled)."
		        }
	        if (-not $niktoStartOk) {
	            $p14 += hWarn "Nikto output did not include expected scan-start markers. Review 'Full Nikto Output' and 'Tool / Runtime Issues'."
	        }

	        $missingMods = [System.Collections.Generic.List[string]]::new()
		        foreach ($m in [regex]::Matches($niktoOut, '(?im)Required module not found:\s*([A-Za-z0-9_:]+)')) {
		            $missingMods.Add($m.Groups[1].Value)
		        }
	        if ($missingMods.Count -gt 0) {
	            $uniq = $missingMods | Sort-Object -Unique
	            $p14 += hWarn ("Nikto is missing required Perl module(s): <code>{0}</code>." -f (($uniq -join ", ") -replace "<","&lt;"))
	            $p14 += hInfo "Fix options:"
	            $p14 += hPre @"
Windows (Strawberry Perl):
  C:\\Strawberry\\perl\\bin\\cpanm.bat --notest $($uniq -join ' ')
  C:\\Strawberry\\perl\\bin\\perl.exe -e "use $($uniq -join '; use '); print qq(modules_ok\\n);"

WSL (recommended fallback):
  wsl -e bash -lc \"sudo apt-get update && sudo apt-get install -y nikto\"
  Then rerun this tool with: -PreferWslNikto
"@
	            Add-ScanIssue -Operation "Nikto missing Perl modules" -Message ("Missing: {0}" -f ($uniq -join ", "))
	            Set-Coverage "Nikto web app test" "Failed" ("Missing Perl modules: {0}" -f ($uniq -join ", "))
	        }

		        # Keep only high-signal Nikto lines (numbered items). Avoid turning scan metadata into findings.
			        $niktoLines = ($niktoOut -split "`n") | Where-Object { $_ -match '^\+\s*\[\d{6}\]' }
			        if ($niktoLines.Count -gt 0) {
			            $nRows = $niktoLines | ForEach-Object {
			                $line = $_.TrimStart("+ ")
			                # Use word boundaries to avoid false matches (e.g. 'foRCE' matching 'RCE').
			                $risk = if ($line -match "(?i)\b(OSVDB|CVE-\d{4}-\d{4,7}|XSS|SQL|RCE)\b|injection|traversal") {"high"} else {"medium"}
			                ,@($(hBadge "FINDING" $risk), "<code>$(EH $line)</code>")
			            }
		            $p14 += hTable @("Severity","Nikto Finding") $nRows
		            $niktoLines | ForEach-Object {
		                $line=$_.TrimStart("+ ")
		                # Don't duplicate header findings that are already validated by Phase 4 evidence.
		                $promote = $true
		                if ($line -match "(?i)Suggested security header missing:") { $promote = $false }
		                if ($line -match "(?i)X-Content-Type-Options header is not set") { $promote = $false }
			                if ($promote) {
			                    $r = if ($line -match "(?i)\b(OSVDB|CVE-\d{4}-\d{4,7}|XSS|SQL|RCE)\b|injection|traversal") {"High"} else {"Medium"}
			                    Add-Finding $r "Nikto: $($line.Substring(0,[Math]::Min(80,$line.Length)))" "Review and remediate this finding from Nikto." $line @("nikto_output.txt","nikto_findings.txt","nikto_invocation.json")
			                }
		            }
		        } else {
	            $p14 += hPass "Nikto completed - no significant findings."
	        }
		        if ($niktoOut -match "TLS/SSL support not available") {
	            $p14 += hWarn "Nikto could not test HTTPS because Perl TLS modules are missing. Install at least: IO::Socket::SSL and LWP::Protocol::https."
	            Add-ScanIssue -Operation "Nikto TLS" -Message "Nikto TLS/SSL support not available (Perl TLS modules missing)."
	            Set-Coverage "Nikto web app test" "Failed" "Nikto TLS support missing (install IO::Socket::SSL + LWP::Protocol::https)"
	            $p14 += hInfo "Windows fix (Strawberry Perl):"
$p14 += hPre @"
C:\\Strawberry\\perl\\bin\\cpanm.bat --notest IO::Socket::SSL LWP::Protocol::https Mozilla::CA Net::SSLeay
C:\\Strawberry\\perl\\bin\\perl.exe -MIO::Socket::SSL -MLWP::Protocol::https -MMozilla::CA -MNet::SSLeay -e "print qq(https_modules_ok\\n);"
"@
	            $p14 += hInfo "WSL fallback (avoids Windows Perl TLS modules):"
	            $p14 += hPre @"
wsl -e bash -lc \"sudo apt-get update && sudo apt-get install -y nikto\"
Then rerun this tool with: -PreferWslNikto
"@
	        }
	        $p14 += "<h3>Full Nikto Output</h3>" + (hPre $niktoOut)
		        $nkCov = $coverageMap["Nikto web app test"]
		        if (-not ($nkCov -and $nkCov.Status -eq "Failed")) {
                    if ($niktoTimedOut) {
                        Set-Coverage "Nikto web app test" "Failed" ("Timed out after {0} minute(s)." -f $NiktoMaxMinutes)
                    } elseif ($niktoExit -ne 0) {
		                Set-Coverage "Nikto web app test" "Failed" "Nikto exited with code $niktoExit"
		            } else {
		                Set-Coverage "Nikto web app test" "Completed" "$($niktoLines.Count) finding line(s) captured"
	            }
	        }
		        if ($script:SaveArtifactsEnabled) {
		            if ($niktoFirstAttemptOut) {
		                Write-ArtifactText -FileName "nikto_output_first_attempt.txt" -Content $niktoFirstAttemptOut
		            }
		            Write-ArtifactText -FileName "nikto_output.txt" -Content $niktoOut
		            Write-ArtifactText -FileName "nikto_findings.txt" -Content (($niktoLines | ForEach-Object { [string]$_ }) -join "`r`n")
		            $niktoMeta = [ordered]@{
		                Mode = $nk.Mode
		                WslDistro = $(if ($nk.Mode -eq "wsl") { $nk.Distro } else { "" })
		                Version = $(if ($versionLine) { $versionLine } else { $niktoVersion })
			                ExitCode = $niktoExit
			                ElapsedSec = $niktoElapsedSec
                            TimedOut = [bool]$niktoTimedOut
                            TimeoutMinutes = [int]$NiktoMaxMinutes
			                StartedScanSignal = [bool]$niktoStartOk
			                CommandSummary = $niktoCmdSummary
		                RetriedViaWsl = [bool]$niktoRetriedViaWsl
		                RetryReason = $niktoRetryReason
		            }
		            Write-ArtifactJson -FileName "nikto_invocation.json" -Object $niktoMeta -Depth 5
		        }
	        }
	    } catch {
        Add-ScanIssue -Operation "Nikto scan execution" -Message $_.Exception.Message
        $p14 += hWarn "Nikto execution failed: $(EH $_.Exception.Message)"
        Set-Coverage "Nikto web app test" "Failed" $_.Exception.Message
    }
    Add-Section "14. Web Application Testing (Nikto)" $p14
} else {
    Set-Coverage "Nikto web app test" "Not enabled" "Enable with -WebAppTest"
}

# ════════════════════════════════════════════════════════════
# PHASE 14  Coverage & Execution Telemetry
# ════════════════════════════════════════════════════════════
Set-Phase "Phase 14 - Coverage and Telemetry"

# If artifacts were enabled and we wrote any files, mark coverage completed before rendering coverage tables.
if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot) {
    try {
        $ac = (Get-ChildItem -File -Path $script:ArtifactsRoot -ErrorAction SilentlyContinue | Measure-Object).Count
        Set-Coverage "Artifacts bundle" "Completed" "Saved $ac file(s) to $script:ArtifactsRoot"
    } catch {
        Set-Coverage "Artifacts bundle" "Completed" "Saved to $script:ArtifactsRoot"
    }
}

$p15 = ""
if ($coverageMap.Count -gt 0) {
    $covRows = foreach ($cv in $coverageMap.Values) {
        $badge = switch -Regex ($cv.Status) {
            "Completed" { hBadge "COMPLETED" "pass" }
            "Planned" { hBadge "PLANNED" "info" }
            "Skipped|Not enabled|Not available" { hBadge ($cv.Status.ToUpperInvariant()) "warn" }
            "Failed" { hBadge "FAILED" "fail" }
            default { hBadge ($cv.Status.ToUpperInvariant()) "info" }
        }
        ,@($badge, "<strong>$(EH $cv.Area)</strong>", "$(EH $cv.Notes)")
    }
    $p15 += hTable @("Status","Coverage Area","Notes") $covRows
}
Add-Section "15. What Was Tested" $p15

$p16 = ""
if ($scanIssueMap.Count -gt 0) {
    $issueRows = $scanIssueMap.Values |
        Sort-Object Phase, Operation |
        ForEach-Object {
            ,@("<code>$(EH $_.Phase)</code>", "<code>$(EH $_.Operation)</code>", "$(EH $_.Message)", $_.Count)
        }
    $p16 += hWarn "$($scanIssueMap.Count) unique scan execution issue(s) were recorded. Findings were generated from available evidence only."
    $p16 += hTable @("Phase","Operation","Issue","Count") $issueRows
} else {
    $p16 += hPass "No scan execution issues were recorded."
}

	if ($nmapRunLog.Count -gt 0) {
	    $p16 += "<h3>Nmap Runs</h3>"
	    $nr = $nmapRunLog | ForEach-Object {
	        $ec = if ($_.ExitCode -eq 0) { hBadge "0" "pass" } else { hBadge "$($_.ExitCode)" "fail" }
	        $note = if ($_.StderrPreview) { "<code>$(EH $_.StderrPreview)</code>" } else { "" }
	        $argText = ""
	        if ($_.PSObject.Properties.Name -contains "Args") { $argText = [string]$_.Args }
	        if ($argText.Length -gt 180) { $argText = $argText.Substring(0,180) + "..." }
	        $argHtml = if ($argText) { "<code>$(EH $argText)</code>" } else { "" }
	        ,@("<strong>$(EH $_.Label)</strong>", "<code>$(EH $_.Target)</code>", $ec, "$($_.ElapsedSec)s", "$($_.OutputChars)", $argHtml, $note)
	    }
	    $p16 += hTable @("Run","Target","Exit","Elapsed","Output (chars)","Args (truncated)","Stderr (preview)") $nr
	}
Add-Section "16. Tool / Runtime Issues" $p16

# ════════════════════════════════════════════════════════════
# GENERATE HTML REPORT
# ════════════════════════════════════════════════════════════
$script:CurrentPhase = "Finalization"
try { Normalize-Findings -Findings $findings -Domain $domain -TargetUrl $TargetUrl } catch { }
try { Apply-PolicyRules -Findings $findings } catch { }

$riskOrder = @{Critical=0;High=1;Medium=2;Low=3;Info=4}
$allFindings = @($findings)
$sortedAll = @($allFindings | Sort-Object @{Expression={ if ($riskOrder.ContainsKey([string]$_.Risk)) { $riskOrder[[string]$_.Risk] } else { 99 } }}, @{Expression={[string]$_.Title}})
$suppressedFindings = @($sortedAll | Where-Object { $_.PSObject.Properties.Name -contains "Suppressed" -and [bool]$_.Suppressed })
$activeFindings = @($sortedAll | Where-Object { -not ($_.PSObject.Properties.Name -contains "Suppressed" -and [bool]$_.Suppressed) })
$sorted = @($activeFindings)
$nSuppressed = @($suppressedFindings).Count
$nCrit = @($sorted|Where-Object Risk -eq "Critical").Count
$nHigh = @($sorted|Where-Object Risk -eq "High").Count
$nMed  = @($sorted|Where-Object Risk -eq "Medium").Count
$nLow  = @($sorted|Where-Object Risk -eq "Low").Count
$nTot  = $sorted.Count
$overallRisk = if($nCrit-gt 0){"CRITICAL"}elseif($nHigh-gt 0){"HIGH"}elseif($nMed-gt 0){"MEDIUM"}elseif($nLow-gt 0){"LOW"}else{"CLEAN"}
$overallClass= $overallRisk.ToLower()
$riskScore    = [Math]::Min(100, ($nCrit * 10) + ($nHigh * 5) + ($nMed * 2) + ($nLow * 1))
$riskScoreCls = if ($riskScore -ge 70) {"critical"} elseif ($riskScore -ge 40) {"high"} elseif ($riskScore -ge 15) {"medium"} else {"low"}
$runIdDisplay = [string]$script:RunId
try {
    if ($runIdDisplay.Length -gt 16) { $runIdDisplay = $runIdDisplay.Substring(0,16) + "..." }
} catch { }

# Customer profile presentation controls (optional).
$customerDisplayName = Get-ProfileValue -Keys @("CompanyName","CustomerName","Organization","Customer.CompanyName","Brand.CompanyName") -Default ""
$reportTitleText = Get-ProfileValue -Keys @("ReportTitle","Brand.ReportTitle") -Default "Security Assessment"
$plainSummaryTitle = Get-ProfileValue -Keys @("Labels.PlainSummaryTitle","PlainSummaryTitle") -Default "Executive Summary (Plain English)"
$techSummaryTitle = Get-ProfileValue -Keys @("Labels.TechnicalSummaryTitle","TechnicalSummaryTitle") -Default "Technical Summary (Implementation Details)"
$footerTextOverride = Get-ProfileValue -Keys @("FooterText","Brand.FooterText") -Default ""
$brandStart = Get-ProfileColor -Keys @("Brand.PrimaryColor","Theme.PrimaryColor") -Default "#0f172a"
$brandEnd = Get-ProfileColor -Keys @("Brand.SecondaryColor","Theme.SecondaryColor") -Default "#1e3a5f"
$brandAccent = Get-ProfileColor -Keys @("Brand.AccentColor","Theme.AccentColor") -Default "#38bdf8"
$headerVersionLabel = "BLUE TEAM ASSESSMENT REPORT v9.0"
if ($customerDisplayName) { $headerVersionLabel = "BLUE TEAM ASSESSMENT REPORT v9.0 - $customerDisplayName" }

# Run-to-run diff (when artifacts are available).
$findingDiffHtml = "<div class='mini'>No prior run was available for comparison.</div>"
try {
    if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot) {
        $prevDir = Find-PreviousArtifactsDir -CurrentArtifactsDir $script:ArtifactsRoot -Domain $domain
        if ($prevDir) {
            $prevFindPath = Join-Path $prevDir "findings.json"
            $prevFindings = @()
            $prevFindings = Read-FindingsFromArtifact -FindingsJsonPath $prevFindPath
            if ($prevFindings.Count -gt 0) {
                try { Normalize-Findings -Findings $prevFindings -Domain $domain -TargetUrl $TargetUrl } catch { }
                try { Apply-PolicyRules -Findings $prevFindings } catch { }
                $prevActive = @($prevFindings | Where-Object { -not ($_.PSObject.Properties.Name -contains "Suppressed" -and [bool]$_.Suppressed) })
                $script:FindingDiff = Compare-FindingSets -CurrentFindings $sorted -PreviousFindings $prevActive
                $diffRows = @(
                    ,@("<strong>New findings</strong>", [string]$script:FindingDiff.NewCount)
                    ,@("<strong>Resolved findings</strong>", [string]$script:FindingDiff.ResolvedCount)
                    ,@("<strong>Unchanged findings</strong>", [string]$script:FindingDiff.UnchangedCount)
                    ,@("<strong>Compared against</strong>", "<code>$(EH $prevDir)</code>")
                )
                $findingDiffHtml = hTable @("Metric","Value") $diffRows
                try {
                    $previewRows = [System.Collections.Generic.List[object[]]]::new()
                    foreach ($f in @($script:FindingDiff.New | Select-Object -First 6)) { $previewRows.Add(@(hBadge "NEW" "warn", RiskBadge ([string]$f.Risk), (EH [string]$f.Title))) }
                    foreach ($f in @($script:FindingDiff.Resolved | Select-Object -First 6)) { $previewRows.Add(@(hBadge "RESOLVED" "pass", RiskBadge ([string]$f.Risk), (EH [string]$f.Title))) }
                    if ($previewRows.Count -gt 0) { $findingDiffHtml += hTable @("Change","Severity","Finding") $previewRows }
                } catch { }
            }
        }
    }
} catch { }

# Best-effort: verify key findings against artifacts (trust-building).
$verification = @()
$verifySummaryHtml = ""
try {
    if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot) {
        $verification = Verify-FindingsAgainstArtifacts -Findings $sortedAll -ArtifactsRoot $script:ArtifactsRoot
        if ($verification -and $verification.Count -gt 0) {
            $vOk = @($verification | Where-Object { $_.Verified }).Count
            $vTot = @($verification).Count
            $vBad = @($verification | Where-Object { -not $_.Verified -and $_.Method -ne "Not verified" -and $_.Method -ne "Verifier error" }).Count
            $verifySummaryHtml = hInfo ("Verification: {0}/{1} finding(s) were verified against artifacts (where verifiers exist). {2} mismatch(es) detected." -f $vOk, $vTot, $vBad)
            if ($script:SaveArtifactsEnabled) { Write-ArtifactJson -FileName "finding_verification.json" -Object $verification -Depth 6 }
        }
    }
} catch { }

$css = @"
*{box-sizing:border-box;margin:0;padding:0}
:root{--brand-start:$brandStart;--brand-end:$brandEnd;--brand-accent:$brandAccent}
body{font-family:'Segoe UI',Tahoma,sans-serif;background:#eef2f7;color:#1e293b;font-size:14px}
a{color:#2563eb;text-decoration:none}a:hover{text-decoration:underline}
.toolbar{position:sticky;top:0;z-index:20;background:rgba(238,242,247,.92);backdrop-filter:blur(8px);border-bottom:1px solid #e2e8f0}
.tb{max-width:1200px;margin:0 auto;padding:10px 24px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.tb .sp{flex:1}
.tb input,.tb select{padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:13px;background:#fff;min-width:180px}
.tb button{padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;font-size:13px;cursor:pointer}
.tb button:hover{background:#f8fafc}
.toc{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:14px 16px;margin-top:16px}
.toc a{display:inline-block;margin:3px 10px 3px 0}
.hdr{background:linear-gradient(135deg,var(--brand-start) 0%,var(--brand-end) 100%);color:#fff;padding:36px 40px}
.hdr h1{font-size:24px;font-weight:300;letter-spacing:3px;text-transform:uppercase;margin-bottom:4px}
.hdr h1 b{color:var(--brand-accent);font-weight:700}
.hdr .sub{opacity:.65;font-size:13px;margin-bottom:20px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-top:20px}
.meta-item{background:rgba(255,255,255,.08);border-radius:8px;padding:12px 16px}
.meta-item .lbl{font-size:11px;opacity:.6;text-transform:uppercase;letter-spacing:1px}
.meta-item .val{font-size:14px;font-weight:600;margin-top:4px;overflow-wrap:anywhere;word-break:break-word}
.meta-item .val code{font-size:12px;white-space:normal;display:inline-block;max-width:100%}
.rb{display:inline-block;padding:6px 18px;border-radius:20px;font-weight:700;font-size:13px;margin-top:8px}
.rb-critical{background:#dc2626;color:#fff}.rb-high{background:#ea580c;color:#fff}
.rb-medium{background:#d97706;color:#fff}.rb-low{background:#16a34a;color:#fff}.rb-clean{background:#0891b2;color:#fff}
.sgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;padding:24px;max-width:860px;margin:0 auto}
.sc{background:#fff;border-radius:12px;padding:20px;text-align:center;box-shadow:0 2px 8px rgba(0,0,0,.08)}
.sc .n{font-size:52px;font-weight:800;line-height:1}.sc .l{font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#64748b;margin-top:6px}
.sc-critical .n{color:#dc2626}.sc-high .n{color:#ea580c}.sc-medium .n{color:#d97706}.sc-low .n{color:#16a34a}
.wrap{padding:0 24px 48px;max-width:1200px;margin:0 auto}
.sec-wrap{background:#fff;border-radius:12px;margin-bottom:12px;box-shadow:0 2px 6px rgba(0,0,0,.06);overflow:hidden}
details>summary{padding:16px 20px;cursor:pointer;font-size:15px;font-weight:600;list-style:none;display:flex;align-items:center;user-select:none;border-bottom:2px solid transparent}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"▶";font-size:11px;margin-right:10px;color:#94a3b8;transition:transform .2s;flex-shrink:0}
details[open]>summary::before{transform:rotate(90deg)}
details[open]>summary{border-bottom:2px solid #e2e8f0}
.sec-body{padding:16px 20px 20px}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}
th{background:#f8fafc;padding:9px 12px;text-align:left;font-weight:600;color:#475569;border-bottom:2px solid #e2e8f0;white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid #f1f5f9;vertical-align:top}
tr:last-child td{border-bottom:0}tr:hover td{background:#f8fafc}
.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;white-space:nowrap}
.b-critical{background:#fee2e2;color:#b91c1c}.b-high{background:#ffedd5;color:#c2410c}
.b-medium{background:#fef9c3;color:#a16207}.b-low{background:#dcfce7;color:#15803d}
.b-pass{background:#dcfce7;color:#15803d}.b-fail{background:#fee2e2;color:#b91c1c}
.b-warn{background:#ffedd5;color:#c2410c}.b-info{background:#e0f2fe;color:#0369a1}
pre{background:#0f172a;color:#e2e8f0;padding:16px;border-radius:8px;overflow-x:auto;font-size:12px;margin-top:12px;line-height:1.5;font-family:Consolas,'Courier New',monospace;white-space:pre-wrap;word-break:break-all}
h3{font-size:13px;text-transform:uppercase;letter-spacing:.5px;color:#475569;margin:18px 0 6px;font-weight:700}
ul{padding-left:20px;margin-top:8px}li{margin-bottom:4px;font-size:13px}
.check-pass,.check-fail,.check-warn,.check-info{padding:7px 12px;border-radius:6px;margin-bottom:6px;font-size:13px}
.check-pass{background:#f0fdf4;color:#15803d;border-left:3px solid #16a34a}
.check-fail{background:#fff5f5;color:#b91c1c;border-left:3px solid #dc2626}
.check-warn{background:#fffbeb;color:#a16207;border-left:3px solid #d97706}
.check-info{background:#f0f9ff;color:#0369a1;border-left:3px solid #38bdf8}
.alert{padding:12px 16px;border-radius:8px;margin-bottom:12px;font-size:13px;font-weight:500}
.a-danger{background:#fee2e2;color:#b91c1c;border:1px solid #fecaca}
.a-warn{background:#fffbeb;color:#a16207;border:1px solid #fde68a}
.a-info{background:#f0f9ff;color:#0369a1;border:1px solid #bae6fd}
	.findings-section{margin-top:24px}
	.f-card{border-left:4px solid;border-radius:0 8px 8px 0;padding:14px 16px;margin-bottom:10px;background:#fafafa}
	.f-card.critical{border-color:#dc2626;background:#fff5f5}
	.f-card.high{border-color:#ea580c;background:#fff8f5}
	.f-card.medium{border-color:#d97706;background:#fffbeb}
	.f-card.low{border-color:#16a34a;background:#f0fdf4}
	.f-num{font-size:11px;color:#94a3b8;font-weight:600}
	.f-title{font-weight:700;font-size:14px;margin:2px 0}
	.f-rec{font-size:12px;color:#475569;margin-top:6px}
	.f-detail{font-size:11px;color:#94a3b8;font-family:monospace;margin-top:6px;word-break:break-word}
	.f-phase{font-size:11px;color:#64748b;margin-top:6px}
	.f-ev{margin-top:10px}
	.f-ev summary{cursor:pointer;font-size:12px;color:#334155;user-select:none}
	.f-ev[open] summary{font-weight:700}
	.scope{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:16px;margin-top:16px;font-size:13px;line-height:1.8}
	.scope h4{margin-bottom:8px;color:#334155}
	.execsum{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 16px 8px;margin:16px 0;box-shadow:0 2px 6px rgba(0,0,0,.06)}
	.execsum h2{font-size:16px;margin-bottom:8px;color:#0f172a}
	.execsum .row{display:grid;grid-template-columns:1.2fr .8fr;gap:16px;align-items:start}
	.execsum ul{margin-top:6px}
	.execsum .mini{font-size:12px;color:#64748b;margin-top:6px}
	@media (max-width:900px){.execsum .row{grid-template-columns:1fr}}
	.footer{background:#0f172a;color:rgba(255,255,255,.35);padding:20px 40px;text-align:center;font-size:12px;margin-top:0}
	.section-hdr{font-size:18px;font-weight:700;color:#334155;margin:28px 0 12px;padding-bottom:8px;border-bottom:2px solid #e2e8f0}
	@media print{body{background:#fff}.toolbar{display:none}.sec-wrap{box-shadow:none;border:1px solid #e2e8f0;page-break-inside:avoid}.hdr{-webkit-print-color-adjust:exact;print-color-adjust:exact}details{display:block}details>summary{pointer-events:none}}
"@

			# Build findings cards + action plan tables
			$findingCards = ""
			$planRows = [System.Collections.Generic.List[object[]]]::new()
			$retestRows = [System.Collections.Generic.List[object[]]]::new()
		$seenPlan = @{}
		$seenRetest = @{}
		$fidMap = @{}
			$planMax = 15
			$retestMax = 20
			$artifactDirForLinks = ""
			if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot -and (Test-Path $script:ArtifactsRoot)) {
			    try { $artifactDirForLinks = Split-Path -Leaf $script:ArtifactsRoot } catch { $artifactDirForLinks = "" }
			}
			$idx = 1
				foreach ($f in $sorted) {
				    $cls = RiskClass $f.Risk
				    $badge = RiskBadge $f.Risk
		    $detailText = ""
		    if ($f.Detail) {
		        $detailText = [string]$f.Detail
		        if ($detailText.Length -gt 600) { $detailText = $detailText.Substring(0,600) + "..." }
		    }
		    $evHtml = ""
		    if ($f.PSObject.Properties.Name -contains "Evidence") {
		        $ev = @($f.Evidence | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
		        if ($ev.Count -gt 0) {
		            $links = $ev | ForEach-Object {
		                $nm = [string]$_
		                $cell = "<code>$(EH $nm)</code>"
			                if ($artifactDirForLinks) { $cell = "<a href='$(EH ($artifactDirForLinks + "/" + $nm))' target='_blank'>$cell</a>" }
		                $cell
		            }
		            $evHtml = "<div class='f-detail'><strong>Artifacts:</strong> " + ($links -join " ") + "</div>"
		        }
		    }
		    $detail = if($detailText -or $evHtml){"<details class='f-ev'><summary>Evidence</summary>$evHtml" + $(if ($detailText) { "<div class='f-detail'>$(EH $detailText)</div>" } else { "" }) + "</details>"}else{""}
		    $phase = ""
		    if ($f.PSObject.Properties.Name -contains "Phase") { $phase = [string]$f.Phase }
				    $phHtml = if ($phase) { "<div class='f-phase'><strong>Source:</strong> $(EH $phase)</div>" } else { "" }
					    $ownerCard = ""
					    $effortCard = ""
					    $impactCard = ""
					    $confCard = ""
                        $evidenceCard = ""
                        $dispCard = ""
					    $retestCard = ""
					    try { if ($f.PSObject.Properties.Name -contains "Owner") { $ownerCard = [string]$f.Owner } } catch { }
					    try { if ($f.PSObject.Properties.Name -contains "Effort") { $effortCard = [string]$f.Effort } } catch { }
					    try { if ($f.PSObject.Properties.Name -contains "Impact") { $impactCard = [string]$f.Impact } } catch { }
					    try { if ($f.PSObject.Properties.Name -contains "Confidence") { $confCard = [string]$f.Confidence } } catch { }
                        try { if ($f.PSObject.Properties.Name -contains "EvidenceStrength") { $evidenceCard = [string]$f.EvidenceStrength } } catch { }
                        try { if ($f.PSObject.Properties.Name -contains "Disposition") { $dispCard = [string]$f.Disposition } } catch { }
					    try { if ($f.PSObject.Properties.Name -contains "Retest") { $retestCard = [string]$f.Retest } } catch { }
					    if (-not $ownerCard) { $ownerCard = Guess-Owner -Finding $f }
					    if (-not $effortCard) { $effortCard = Guess-Effort -Finding $f }
					    if (-not $impactCard) { $impactCard = Guess-Impact -Finding $f }
					    if (-not $confCard) { $confCard = Guess-Confidence -Finding $f }
                        if (-not $evidenceCard) { $evidenceCard = Get-EvidenceStrength -Finding $f }
					    if (-not $retestCard) { $retestCard = Build-RetestHint -Finding $f -Domain $domain -TargetUrl $TargetUrl }
	                        $dispBadge = ""
	                        if ($dispCard -eq "Accepted Risk") { $dispBadge = hBadge "DISPOSITION: ACCEPTED" "info" }
	                        elseif ($dispCard -eq "Suppressed") { $dispBadge = hBadge "DISPOSITION: SUPPRESSED" "warn" }
                        $dispHtml = ""
                        if ($dispBadge) { $dispHtml = " &nbsp; $dispBadge" }
					    $metaCard = "<div class='f-phase'>$(ConfidenceBadge $confCard) &nbsp; $(EvidenceBadge $evidenceCard)$dispHtml &nbsp; <strong>Owner:</strong> $(EH $ownerCard) &nbsp; <strong>Effort:</strong> <code>$(EH $effortCard)</code></div>"
					    $fixCard = "<div class='f-rec'><strong>Fix:</strong> $(EH $f.Rec)</div>"
				    $impactHtml = "<div class='f-rec'><strong>Impact:</strong> $(EH $impactCard)</div>"
				    $plain = ""
				    try { if ($f.PSObject.Properties.Name -contains "PlainEnglish") { $plain = [string]$f.PlainEnglish } } catch { }
				    if (-not $plain) { try { $plain = Layman-SummaryLine -Finding $f -Domain $domain } catch { $plain = "" } }
				    $plainHtml = if ($plain -and $plain -ne $f.Title) { "<div class='f-rec'><strong>Plain English:</strong> $(EH $plain)</div>" } else { "" }
				    $retestHtml2 = "<div class='f-rec'><strong>Retest:</strong> <code>$(EH $retestCard)</code></div>"
				    $findingCards += "<div class='f-card $cls' id='f-$idx' data-risk='$cls'><div class='f-num'>#$idx</div><div class='f-title'>$badge &nbsp;$(EH $f.Title)</div>$plainHtml$fixCard$impactHtml$retestHtml2$metaCard$phHtml$detail</div>"
				    if ($f.Title -and -not $fidMap.ContainsKey([string]$f.Title)) { $fidMap[[string]$f.Title] = $idx }

		    # Remediation plan (dedupe by title)
			    if ($planRows.Count -lt $planMax) {
			        $k = [string]$f.Title
			        if ($k -and -not $seenPlan.ContainsKey($k) -and $f.Risk -in @("Critical","High","Medium","Low")) {
			            $seenPlan[$k] = $true
		            $pri = switch ($f.Risk) {
		                "Critical" { "Urgent (P0)" }
		                "High"     { "High Priority (P1)" }
		                "Medium"   { "Near-term (P2)" }
		                "Low"      { "Planned (P3)" }
		                default    { "Backlog (P3)" }
		            }
			            $owner = Guess-Owner -Finding $f
			            $effort = Guess-Effort -Finding $f
			            $recShort = [string]$f.Rec
			            if ($recShort.Length -gt 120) { $recShort = $recShort.Substring(0,120) + "..." }
			            $planRows.Add(@("$(EH $pri)", (RiskBadge $f.Risk), "<a href='#f-$idx'>$(EH $f.Title)</a>", "$(EH $owner)", "<code>$(EH $effort)</code>", "$(EH $recShort)"))
			        }
			    }

		    # Retest checklist (dedupe by title)
		    if ($retestRows.Count -lt $retestMax) {
		        $k2 = [string]$f.Title
		        if ($k2 -and -not $seenRetest.ContainsKey($k2) -and $f.Risk -in @("Critical","High","Medium","Low")) {
		            $seenRetest[$k2] = $true
		            $hint = Build-RetestHint -Finding $f -Domain $domain -TargetUrl $TargetUrl
		            $retestRows.Add(@((RiskBadge $f.Risk), "<a href='#f-$idx'>$(EH $f.Title)</a>", "<code>$(EH $hint)</code>"))
		        }
		    }
		    $idx++
		}

		$remediationHtml = if ($planRows.Count -gt 0) {
		    hTable @("Priority","Severity","Finding","Owner","Effort","Recommendation") $planRows
		} else { "<div class='mini'>No remediation plan generated (no findings).</div>" }

		$retestHtml = if ($retestRows.Count -gt 0) {
		    hTable @("Severity","Finding","How To Retest") $retestRows
		} else { "<div class='mini'>No retest checklist generated (no findings).</div>" }

		# Priority fix order buckets (customer utility)
			function Bucket-Name {
			    param([PSCustomObject]$Finding)
			    $t = [string]$Finding.Title
			    if ($t -match "Missing Header:|Insecure Cookie|SPF|DMARC|DKIM|security\.txt|HTTP Method|robots\.txt|sitemap\.xml") { return "Quick wins" }
			    if ($t -match "Services Exposed|Open$|Exposed$|WAF|TLS|Cipher|SSH|RDP|SMB|FTP|Telnet|IPv6") { return "Perimeter exposure" }
			    if ($t -match "^Nikto:|Auth|Crawl|Path Discovery|Sensitive file|Subdomain|CMS|Git Repo") { return "App surface" }
			    return "App surface"
			}
		$bucketOrder = @("Quick wins","Perimeter exposure","App surface")
		$bucketHtml = ""
		foreach ($bn in $bucketOrder) {
		    $items = @($sorted | Where-Object { $_.Risk -in @("Critical","High","Medium","Low") -and (Bucket-Name -Finding $_) -eq $bn } | Select-Object -First 10)
		    if ($items.Count -eq 0) { continue }
		    $rows = $items | ForEach-Object {
		        $id = if ($fidMap.ContainsKey([string]$_.Title)) { [int]$fidMap[[string]$_.Title] } else { 0 }
		        $lnk = if ($id -gt 0) { "<a href='#f-$id'>$(EH $_.Title)</a>" } else { "$(EH $_.Title)" }
		        $ow = Guess-Owner -Finding $_
		        $ef = Guess-Effort -Finding $_
		        ,@((RiskBadge $_.Risk), $lnk, "$(EH $ow)", "<code>$(EH $ef)</code>")
		    }
		    $bucketHtml += "<h3>$bn</h3>" + (hTable @("Severity","Finding","Owner","Effort") $rows)
		}
			$priorityFixHtml = if ($bucketHtml) { $bucketHtml } else { "<div class='mini'>No prioritized fix order generated (no findings).</div>" }
			
			# Finding guide (dictionary): stable finding types -> deduplicated guidance usable by non-technical and technical readers.
			$findingGuideHtml = ""
			try {
			    $typedFindings = @($sorted | Where-Object { $_.PSObject.Properties.Name -contains "Type" -and -not [string]::IsNullOrWhiteSpace([string]$_.Type) })
			    if ($typedFindings.Count -gt 0) {
			        $groups = $typedFindings | Group-Object Type | Sort-Object Count -Descending
			        $blocks = [System.Collections.Generic.List[string]]::new()
				        foreach ($g in $groups) {
				            $rep = @($g.Group | Select-Object -First 1)[0]
				            $typeId = [string]$g.Name
				            $count = [int]$g.Count
				            $title = [string]$rep.Title
				            $plain = ""; try { if ($rep.PSObject.Properties.Name -contains "PlainEnglish") { $plain = [string]$rep.PlainEnglish } } catch { }
				            if (-not $plain) { try { $plain = Layman-SummaryLine -Finding $rep -Domain $domain } catch { $plain = "" } }
				            $impact = ""; try { if ($rep.PSObject.Properties.Name -contains "Impact") { $impact = [string]$rep.Impact } } catch { }
				            if (-not $impact) { $impact = Guess-Impact -Finding $rep }
				            $owner = ""; try { if ($rep.PSObject.Properties.Name -contains "Owner") { $owner = [string]$rep.Owner } } catch { }
				            if (-not $owner) { $owner = Guess-Owner -Finding $rep }
				            $effort = ""; try { if ($rep.PSObject.Properties.Name -contains "Effort") { $effort = [string]$rep.Effort } } catch { }
				            if (-not $effort) { $effort = Guess-Effort -Finding $rep }
					            $conf = ""; try { if ($rep.PSObject.Properties.Name -contains "Confidence") { $conf = [string]$rep.Confidence } } catch { }
					            if (-not $conf) { $conf = Guess-Confidence -Finding $rep }
                                $evs = ""; try { if ($rep.PSObject.Properties.Name -contains "EvidenceStrength") { $evs = [string]$rep.EvidenceStrength } } catch { }
                                if (-not $evs) { $evs = Get-EvidenceStrength -Finding $rep }
					            $retest = ""; try { if ($rep.PSObject.Properties.Name -contains "Retest") { $retest = [string]$rep.Retest } } catch { }
					            if (-not $retest) { $retest = Build-RetestHint -Finding $rep -Domain $domain -TargetUrl $TargetUrl }
					            $fix = [string]$rep.Rec
				
				            $blocks.Add((
				                "<details class='sec-wrap' style='margin:10px 0'><summary><code>{0}</code> <span class='mini'>({1}x)</span> &nbsp; <strong>{2}</strong></summary>" -f (EH $typeId), $count, (EH $title)
				            ) + "<div class='sec-body'>" +
			                $(if ($plain -and $plain -ne $title) { "<div class='f-rec'><strong>Plain English:</strong> $(EH $plain)</div>" } else { "" }) +
				                "<div class='f-rec'><strong>Impact:</strong> $(EH $impact)</div>" +
				                "<div class='f-rec'><strong>Fix:</strong> $(EH $fix)</div>" +
				                "<div class='f-rec'><strong>Retest:</strong> <code>$(EH $retest)</code></div>" +
				                "<div class='f-phase'>$(ConfidenceBadge $conf) &nbsp; $(EvidenceBadge $evs) &nbsp; <strong>Owner:</strong> $(EH $owner) &nbsp; <strong>Effort:</strong> <code>$(EH $effort)</code></div>" +
				            "</div></details>"
				            )
				        }
			        $findingGuideHtml = "<div class='mini'>Common finding types observed in this run (deduplicated guidance; counts shown in parentheses).</div>" + ($blocks -join "")
			    } else {
			        $findingGuideHtml = "<div class='mini'>No typed findings were available for the finding guide.</div>"
			    }
			} catch {
			    $findingGuideHtml = "<div class='mini'>Finding guide generation failed: $(EH $_.Exception.Message)</div>"
			}

				# Asset inventory (customer context)
				$assetBits = [System.Collections.Generic.List[string]]::new()
			if ($script:InputTargetUrl -and $script:InputTargetUrl -ne $TargetUrl) {
			    $assetBits.Add(("<strong>Target (input)</strong>: <code>{0}</code>" -f (EH $script:InputTargetUrl)))
			    $assetBits.Add(("<strong>Target (canonical)</strong>: <code>{0}</code>" -f (EH $TargetUrl)))
			} else {
			    $assetBits.Add(("<strong>Target</strong>: <code>{0}</code>" -f (EH $TargetUrl)))
			}
			$assetBits.Add(("<strong>Scope apex</strong>: <code>{0}</code>" -f (EH $script:ScopeApexDomain)))
			$assetBits.Add(("<strong>Assessment mode</strong>: <code>{0}</code>" -f (EH $script:AssessmentMode)))
			if ($script:RedirectChain -and @($script:RedirectChain).Count -gt 1) {
			    $assetBits.Add(("<strong>Redirect chain</strong>: <code>{0}</code>" -f (EH (Summarize-RedirectChain -Chain $script:RedirectChain))))
			}
			if ($targetDisplay -and $targetDisplay -ne "N/A") { $assetBits.Add(("<strong>Resolved IP(s)</strong>: <code>{0}</code>" -f (EH $targetDisplay))) }
			if ($subsFinal) { $assetBits.Add(("<strong>Discovered in-scope hosts</strong>: <code>{0}</code>" -f $subsFinal.Count)) }
			if ($script:AnonCrawlUrls -and $script:AnonCrawlUrls.Count -gt 0) { $assetBits.Add(("<strong>Anon crawl URLs</strong>: <code>{0}</code>" -f $script:AnonCrawlUrls.Count)) }
			if ($script:AuthCrawlUrls -and $script:AuthCrawlUrls.Count -gt 0) { $assetBits.Add(("<strong>Auth crawl URLs</strong>: <code>{0}</code> (auth-only <code>{1}</code>)" -f $script:AuthCrawlUrls.Count, (@($script:AuthOnlyUrls).Count))) }
		if ($script:PathDiscoveryResults) { $assetBits.Add(("<strong>Derived path probes</strong>: <code>{0}</code>" -f $script:PathDiscoveryResults.Count)) }
		if ($script:HostSweepResults) {
		    $hs = @($script:HostSweepResults)
		    $priv = @($hs | Where-Object { $_.PrivateIP }).Count
		    $diff = @($hs | Where-Object { $_.Note -match "Different IP" }).Count
		    $noHttps = @($hs | Where-Object { -not $_.HttpRedirectsToHttps -and $_.HttpFinalStatus -in @(200,401,403) }).Count
		    $assetBits.Add(("<strong>Host sweep</strong>: <code>{0}</code> host(s) (private-IP: <code>{1}</code>, diff-IP: <code>{2}</code>, HTTP-no-redirect: <code>{3}</code>)" -f $hs.Count, $priv, $diff, $noHttps))
		}
			$assetInventoryHtml = "<ul>" + (($assetBits | ForEach-Object { "<li>$_</li>" }) -join "") + "</ul>"

            # Policy exceptions / accepted-risk transparency.
            $policyDispositionHtml = "<div class='mini'>No policy exceptions were applied in this run.</div>"
            if ($nSuppressed -gt 0) {
                $polRows = $suppressedFindings | Select-Object -First 200 | ForEach-Object {
                    $reason = ""; $ruleId = ""; $exp = ""
                    try { if ($_.PSObject.Properties.Name -contains "PolicyReason") { $reason = [string]$_.PolicyReason } } catch { }
                    try { if ($_.PSObject.Properties.Name -contains "PolicyRuleId") { $ruleId = [string]$_.PolicyRuleId } } catch { }
	                    try { if ($_.PSObject.Properties.Name -contains "PolicyExpires") { $exp = [string]$_.PolicyExpires } } catch { }
	                    $disp = ""; try { $disp = [string]$_.Disposition } catch { $disp = "" }
	                    if (-not $disp) { $disp = "Accepted Risk" }
                        $ttl = ""; try { $ttl = [string]$_.Title } catch { $ttl = "" }
	                    ,@("$(EH $disp)", (RiskBadge ([string]$_.Risk)), "$(EH $ttl)", "$(EH $reason)", "<code>$(EH $ruleId)</code>", "<code>$(EH $exp)</code>")
	                }
                $policyDispositionHtml = hWarn ("{0} finding(s) are marked as accepted/suppressed by policy and are excluded from active risk scoring." -f $nSuppressed)
                $policyDispositionHtml += hTable @("Disposition","Severity","Finding","Reason","Rule ID","Expires") $polRows
            }

			# 7/30/90 next steps (stakeholder-friendly)
				$ns7  = [System.Collections.Generic.List[string]]::new()
			$ns30 = [System.Collections.Generic.List[string]]::new()
			$ns90 = [System.Collections.Generic.List[string]]::new()
			if ($nCrit -gt 0 -or $nHigh -gt 0) {
			    $ns7.Add("Start with <strong>Critical and High severity</strong> items in <strong>Priority Fix Order</strong>, then validate each fix with the <strong>Retest Checklist</strong>.")
			}
			$ns7.Add("If exposed secrets or configuration files are present (for example <code>.env</code>, <code>/.git/</code>, backup files): remove public access immediately and rotate affected credentials/keys.")
			$ns7.Add("If HTTP is reachable without redirect: enforce HTTP-to-HTTPS redirects and enable HSTS where appropriate.")
			$ns30.Add("Close or restrict externally exposed services to VPN or approved source IP ranges; ensure IPv4 and IPv6 controls are equivalent.")
			$ns30.Add("Harden browser protections: add missing security headers, enforce secure cookie flags, and confirm auth-only endpoints are enforced server-side.")
			$ns30.Add("Re-run this assessment after fixes to verify findings are resolved and to catch regressions.")
			$ns90.Add("Operationalize: add continuous monitoring for certificate expiry, exposed ports, and accidental secret exposure; schedule recurring assessments.")
			$ns90.Add("Engineering: add automated checks (CI) for headers, dependency hygiene, and config/secret leakage to prevent regressions.")
			$nextStepsHtml = "<div class='check-info'><strong>7 days</strong>" + (hList $ns7) + "</div>" + "<div class='check-info'><strong>30 days</strong>" + (hList $ns30) + "</div>" + "<div class='check-info'><strong>90 days</strong>" + (hList $ns90) + "</div>"

			# Evidence index (artifacts) for engineers
			$evidenceIndexHtml = ""
			if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot -and (Test-Path $script:ArtifactsRoot)) {
			    $artifactDir = ""
			    try { $artifactDir = Split-Path -Leaf $script:ArtifactsRoot } catch { $artifactDir = "" }
			    $files = Get-ChildItem -File -Path $script:ArtifactsRoot -ErrorAction SilentlyContinue | Sort-Object Name
			    if ($files -and $files.Count -gt 0) {
				        $desc = @{
				            "metadata.json" = "Scan metadata and option summary (redacted)."
				            "canonical_target.json" = "Input vs canonical target URL plus redirect chain."
				            "commandline_redacted.txt" = "Safe command line used (cookie/seeds redacted)."
					            "findings.json" = "All findings (machine-readable)."
                                "findings_summary.json" = "High-level machine summary (risk score, counts, diff)."
                                "findings.csv" = "Flat findings export for spreadsheets/ticket import."
                                "findings.sarif" = "SARIF v2.1.0 findings export for pipeline/tooling integration."
					            "finding_type_counts.json" = "Counts of findings by stable finding type ID."
                                "finding_diff.json" = "Run-to-run delta (new/resolved/unchanged findings)."
					            "finding_catalog.json" = "Finding type dictionary used for default plain-English/impact/owner/effort/retest messaging."
                                "artifact_manifest.json" = "Integrity manifest with file hashes/sizes."
                                "Executive_Brief.html" = "Short stakeholder brief suitable for non-technical leadership."
			            "coverage.json" = "Coverage areas and statuses."
			            "scan_issues.json" = "Execution issues encountered."
			            "waf_detection_nmap.txt" = "Raw Nmap WAF detection script output."
			            "dns_security_evidence.json" = "DNS/email posture evidence bundle (SPF/DMARC/DKIM/CAA/MTA-STS)."
			            "web_response_get.json" = "GET response header evidence (Set-Cookie redacted)."
			            "web_response_head.json" = "HEAD response header evidence (Set-Cookie redacted)."
			            "security_txt_results.json" = "security.txt discovery results (status per path + parsed fields)."
			            "security_txt_excerpt.txt" = "security.txt excerpt (public policy)."
			            "nmap_runs.json" = "Nmap runs (args + stderr preview)."
			            "nmap_tcp_discovery.txt" = "Nmap TCP discovery output."
				            "nmap_tcp_detail.txt" = "Nmap TCP detail output (preferred evidence)."
				            "nmap_ipv6_80_443.txt" = "Nmap IPv6 spot-check output."
				            "nikto_output_first_attempt.txt" = "Nikto output from the initial attempt (typically Windows Perl/TLS/module failure) before any WSL retry."
				            "nikto_output.txt" = "Raw Nikto output."
			            "nikto_findings.txt" = "Nikto extracted finding lines."
			            "wsl_preflight.json" = "WSL/Nikto setup preflight results."
		            "subdomains.txt" = "Discovered in-scope hostnames."
		            "host_sweep_results.json" = "Discovered host sweep results."
		            "auth_crawl_urls.txt" = "Authenticated crawl URLs."
		            "anon_crawl_urls.txt" = "Anonymous crawl URLs."
		            "crawl_diff.json" = "Crawl diff summary (auth-only endpoints)."
		            "crawl_urls.txt" = "Crawl URL list used for derived probing."
		            "crawl_derived_probe_paths.txt" = "Derived probe paths generated from crawl directories."
		            "path_discovery_sources.json" = "Path discovery source counts."
		            "path_discovery_results.json" = "Path discovery probe results (bounded)."
		            "sensitive_file_probe_hits.json" = "Confirmed sensitive-file probe hits."
			            "sensitive_file_probe_indeterminate.json" = "Redirect/anomaly probe list."
			        }
			        $rows = $files | Select-Object -First 200 | ForEach-Object {
			            $name = [string]$_.Name
			            $bytes = [int64]$_.Length
			            $note = if ($desc.ContainsKey($name)) { $desc[$name] } else { "" }
			            $nameCell = "<code>$(EH $name)</code>"
			            if ($artifactDir) { $nameCell = "<a href='$(EH ($artifactDir + "/" + $name))' target='_blank'>$nameCell</a>" }
			            ,@($nameCell, "<code>$bytes</code>", "$(EH $note)")
			        }
			        $evidenceIndexHtml = hTable @("Artifact","Bytes","Purpose") $rows
			    } else {
		        $evidenceIndexHtml = "<div class='mini'>Artifacts were enabled, but no files were found in the artifacts directory.</div>"
		    }
		} else {
		    $evidenceIndexHtml = "<div class='mini'>Artifacts were not enabled for this run (<code>-SaveArtifacts</code>).</div>"
		}

		# Customer-safe retest boilerplate (OS-aware)
		$retestBoilerplate = ""
		$retestBoilerplate += "<h3>Common Retest Commands</h3>"
		$retestBoilerplate += "<div class='mini'>Windows (PowerShell):</div>"
		$retestBoilerplate += hPre ("curl.exe -I `"{0}`"`r`n" -f $TargetUrl)
		$retestBoilerplate += "<div class='mini'>Linux/macOS/WSL (bash):</div>"
		$retestBoilerplate += hPre ("curl -I '{0}'`n" -f $TargetUrl)
		if (-not $SkipNmap) {
		    $retestBoilerplate += "<div class='mini'>Ports (Nmap):</div>"
		    $retestBoilerplate += hPre ("nmap -Pn -p 80,443 {0}`n" -f $domain)
		}

		# Executive summary blocks (customer-friendly)
		$topFindings = @($sorted | Where-Object { $_.Risk -in @("Critical","High","Medium","Low") } | Select-Object -First 8)
		$topFindingList = ""
		if ($topFindings.Count -gt 0) {
	    $topFindingList += "<ul>"
	    for ($i = 0; $i -lt $topFindings.Count; $i++) {
	        $tf = $topFindings[$i]
	        $rid = RiskClass $tf.Risk
	        $fid = 0
	        try { if ($tf.Title -and $fidMap.ContainsKey([string]$tf.Title)) { $fid = [int]$fidMap[[string]$tf.Title] } } catch { $fid = 0 }
	        if ($fid -le 0) { $fid = [int]($i + 1) }
	        $topFindingList += "<li>$(RiskBadge $tf.Risk) <a href='#f-$fid'>$(EH $tf.Title)</a></li>"
	    }
	    $topFindingList += "</ul>"
		} else {
		    $topFindingList = "<div class='mini'>No findings were recorded.</div>"
		}

		$laymanLines = [System.Collections.Generic.List[string]]::new()
		foreach ($tf in $topFindings) {
		    try {
		        $ln = Layman-SummaryLine -Finding $tf -Domain $domain
		        if ($ln -and -not $laymanLines.Contains($ln)) { $laymanLines.Add([string]$ln) }
		    } catch { }
			}
			if ($laymanLines.Count -gt 6) {
			    $first = @($laymanLines | Select-Object -First 6)
			    $laymanLines = [System.Collections.Generic.List[string]]::new()
			    foreach ($x in $first) { [void]$laymanLines.Add([string]$x) }
			}
		$laymanListHtml = if ($laymanLines.Count -gt 0) { "<ul>" + (($laymanLines | ForEach-Object { "<li>$(EH $_)</li>" }) -join "") + "</ul>" } else { "<div class='mini'>No prioritized issues were recorded.</div>" }

		$laymanActions = [System.Collections.Generic.List[string]]::new()
		if (@($sorted | Where-Object { $_.Title -match '^Missing SPF Record|^Missing DMARC Record' }).Count -gt 0) {
		    $laymanActions.Add("Protect your domain against email spoofing: set up SPF and DMARC (and confirm DKIM with your mail provider).")
		}
		if (@($sorted | Where-Object { $_.Title -match '^SSH Exposed' }).Count -gt 0) {
		    $laymanActions.Add("Reduce remote-admin exposure: restrict SSH to VPN/allowlisted IPs or remove it from the public internet.")
		}
		if (@($sorted | Where-Object { $_.Title -match '^Missing Header: Strict-Transport-Security' }).Count -gt 0) {
		    $laymanActions.Add("Force encrypted connections in browsers: enable HSTS so visitors always use HTTPS.")
		}
		if (@($sorted | Where-Object { $_.Title -match '^Missing Header: Content-Security-Policy' }).Count -gt 0) {
		    $laymanActions.Add("Add browser protections: implement a Content Security Policy (CSP) to reduce XSS and script-supply-chain risk.")
		}
			if (@($sorted | Where-Object { $_.Title -match '^No security\.txt Published' }).Count -gt 0) {
			    $laymanActions.Add("Publish a security contact: add `/.well-known/security.txt` so researchers can report issues safely.")
			}
		if ($laymanActions.Count -eq 0) {
		    $laymanActions.Add("Work through the Priority Fix Order and validate fixes using the Retest Checklist.")
		}
		$laymanActionsHtml = "<ol>" + ((@($laymanActions | Select-Object -First 5) | ForEach-Object { "<li>$(EH $_)</li>" }) -join "") + "</ol>"

		$techSummaryLines = [System.Collections.Generic.List[string]]::new()
		try {
		    if ($script:CanonicalUrl -and $script:CanonicalUrl -ne $TargetUrl) { $techSummaryLines.Add(("Canonical target: {0}" -f $script:CanonicalUrl)) }
		} catch { }
		try {
		    if (-not $SkipNmap -and $script:NmapOpenTcpPorts -and @($script:NmapOpenTcpPorts).Count -gt 0) {
		        $techSummaryLines.Add(("Open TCP ports (discovery): {0}" -f ((@($script:NmapOpenTcpPorts) | Sort-Object) -join ", ")))
		    }
		} catch { }
			$missingHeaders = @($sorted | Where-Object { $_.Title -match '^Missing Header:' } | Select-Object -First 8 | ForEach-Object { ([string]$_.Title -replace '^Missing Header:\s*','') })
		if ($missingHeaders.Count -gt 0) { $techSummaryLines.Add(("Missing security headers: {0}" -f ($missingHeaders -join ", "))) }
		$dnsItems = @($sorted | Where-Object { $_.Title -match '^Missing SPF Record|^Missing DMARC Record|DKIM Not Confirmed|Missing CAA DNS Record|MTA-STS' } | Select-Object -First 8 | ForEach-Object { [string]$_.Title })
		if ($dnsItems.Count -gt 0) { $techSummaryLines.Add(("DNS/Email: {0}" -f ($dnsItems -join "; "))) }
		try {
		    $interesting = @($script:PathDiscoveryResults | Where-Object { $_.Status -in @(200,401,403) -and -not $_.LooksLikeBaseline } | Select-Object -First 5)
		    if ($interesting.Count -gt 0) {
		        $techSummaryLines.Add(("Notable endpoints (path discovery): {0}" -f (($interesting | ForEach-Object { "{0} ({1})" -f $_.Path,$_.Status }) -join ", ")))
		    }
		} catch { }
		$techSummaryHtml = if ($techSummaryLines.Count -gt 0) { "<ul>" + (($techSummaryLines | ForEach-Object { "<li><code>$(EH $_)</code></li>" }) -join "") + "</ul>" } else { "<div class='mini'>No technical highlights available.</div>" }

	$covMiniRows = @()
	if ($coverageMap.Count -gt 0) {
	    $covMiniRows = foreach ($cv in $coverageMap.Values) {
	        $badge = switch -Regex ($cv.Status) {
	            "Completed" { hBadge "COMPLETED" "pass" }
	            "Planned" { hBadge "PLANNED" "info" }
	            "Skipped|Not enabled|Not available" { hBadge ($cv.Status.ToUpperInvariant()) "warn" }
	            "Failed" { hBadge "FAILED" "fail" }
	            default { hBadge ($cv.Status.ToUpperInvariant()) "info" }
	        }
	        ,@($badge, "<strong>$(EH $cv.Area)</strong>", "$(EH $cv.Notes)")
	    }
	}
	$coverageMini = if ($covMiniRows.Count -gt 0) { hTable @("Status","Coverage Area","Notes") $covMiniRows } else { "<div class='mini'>Coverage telemetry unavailable.</div>" }

	$paramsSummary = @(
	    "<code>-TargetUrl</code> <code>$(EH $TargetUrl)</code>",
	    ("<code>-AssessmentMode</code> <code>$(EH $script:AssessmentMode)</code>"),
	    ("<code>-WebAppTest</code> " + ($(if ($WebAppTest) { hBadge "ON" "warn" } else { hBadge "OFF" "info" }))),
	    ("<code>-CookieHeader</code> " + ($(if ($CookieHeader) { hBadge "PROVIDED" "warn" } else { hBadge "NOT PROVIDED" "info" }))),
	    ("<code>-ApexDomain</code> " + ($(if ($ApexDomain) { "<code>$(EH $ApexDomain)</code>" } else { hBadge "NOT SET" "info" }))),
	    ("<code>-ScanDiscoveredHosts</code> " + ($(if ($ScanDiscoveredHosts) { hBadge "ON" "warn" } else { hBadge "OFF" "info" }))),
	    ("<code>-PathDiscoveryMode</code> <code>$(EH $PathDiscoveryMode)</code>"),
	    ("<code>-NmapTcpProfile</code> <code>$(EH $NmapTcpProfile)</code>"),
	    ("<code>-NmapDnsServers</code> " + ($(if ($NmapDnsServers) { "<code>$(EH $NmapDnsServers)</code>" } else { hBadge "DEFAULT" "info" }))),
	    ("<code>-EnableUdpScan</code> " + ($(if ($EnableUdpScan) { hBadge "ON" "warn" } else { hBadge "OFF" "info" }))),
	    ("<code>-EnableIPv6Scan</code> " + ($(if ($EnableIPv6Scan) { hBadge "ON" "warn" } else { hBadge "OFF" "info" }))),
	    ("<code>-DisableCrawlDerivedProbe</code> " + ($(if ($DisableCrawlDerivedProbe) { hBadge "YES" "warn" } else { hBadge "NO" "pass" }))),
        ("<code>-NmapDiscoveryMaxMinutes</code> <code>$NmapDiscoveryMaxMinutes</code>"),
        ("<code>-NmapDetailMaxMinutes</code> <code>$NmapDetailMaxMinutes</code>"),
        ("<code>-NmapUdpMaxMinutes</code> <code>$NmapUdpMaxMinutes</code>"),
        ("<code>-NmapIPv6MaxMinutes</code> <code>$NmapIPv6MaxMinutes</code>"),
        ("<code>-NiktoMaxMinutes</code> <code>$NiktoMaxMinutes</code>"),
        ("<code>-CustomerProfileFile</code> " + ($(if ($CustomerProfileFile) { "<code>$(EH $CustomerProfileFile)</code>" } else { hBadge "NOT SET" "info" }))),
        ("<code>-PolicyFile</code> " + ($(if ($PolicyFile) { "<code>$(EH $PolicyFile)</code>" } else { hBadge "NOT SET" "info" }))),
        ("<code>-FindingCatalogFile</code> " + ($(if ($FindingCatalogFile) { "<code>$(EH $FindingCatalogFile)</code>" } else { hBadge "NOT SET" "info" }))),
        ("<code>-GenerateExecutiveBrief</code> " + ($(if ($GenerateExecutiveBrief) { hBadge "ON" "pass" } else { hBadge "OFF" "warn" })))
	)
	if ($script:IsPassiveMode -and $script:ActiveModeAdjustments.Count -gt 0) {
	    $paramsSummary += ("<code>PassiveAdjustments</code> <code>$(EH (($script:ActiveModeAdjustments | ForEach-Object { [string]$_ }) -join '; '))</code>")
	}

	$scopeBits = @()
	$scopeBits += ("Assessment mode: <code>{0}</code>." -f (EH $script:AssessmentMode))
	if ($script:IsPassiveMode) {
	    $scopeBits += "Passive mode was used: this run limited itself to non-intrusive checks and disabled active scanner modules."
	} else {
	    $scopeBits += "AuthorizedActive mode was used: this run included active security testing and can trigger security monitoring."
	}
	$scopeBits += "This report reflects <strong>unauthenticated</strong> visibility unless an authenticated cookie was provided."
	if ($WebAppTest) { $scopeBits += "Nikto was enabled (<code>-WebAppTest</code>): this is <strong>active scanning</strong> and increases request volume." }
	if ($CookieHeader) { $scopeBits += "An authenticated cookie header was provided: the tool performed an authenticated crawl and compared anon vs auth behavior." }
	else { $scopeBits += "No authenticated cookie was provided: pages behind login may not be visible." }
	if (-not $SkipNmap) { $scopeBits += "Nmap was enabled: network port/service enumeration was performed." } else { $scopeBits += "Nmap was skipped (<code>-SkipNmap</code>): port/service coverage is reduced." }
	if ($SkipFileProbe) { $scopeBits += "Sensitive file probing was skipped (<code>-SkipFileProbe</code>)." } else { $scopeBits += "Sensitive file probing was enabled with baseline-validation to reduce false positives." }
	if (-not $DisableCrawlDerivedProbe) { $scopeBits += "Crawl-derived probing was enabled (directory-driven targeted probes from discovered URLs)." }
	if ($ScanDiscoveredHosts) { $scopeBits += "Discovered host sweeping was enabled: additional same-apex hosts may have been probed with safe requests (scope enforced)." }
	if ($script:RunPathDiscoveryExpansion) {
		$scopeBits += "Path discovery expansion ran in <code>$(EH $PathDiscoveryMode)</code> mode with a hard cap of <code>$MaxDerivedPaths</code> derived paths."
	} else {
		$scopeBits += "Path discovery expansion was skipped in passive mode."
	}
		$scopeHtml = "<ul>" + (($scopeBits | ForEach-Object { "<li>$_</li>" }) -join "") + "</ul>"

		# Coverage + limitations (customer trust): show what ran, what failed, and why.
		$covIssuesTop = ""
		try {
		    $topIssues = @($scanIssueMap.Values | Sort-Object Count -Descending | Select-Object -First 8)
		    if ($topIssues.Count -gt 0) {
		        $iRows = $topIssues | ForEach-Object { ,@("<code>$(EH $_.Phase)</code>", "<code>$(EH $_.Operation)</code>", "$(EH $_.Message)", $_.Count) }
		        $covIssuesTop = hTable @("Phase","Operation","Issue","Count") $iRows
		    }
		} catch { }
		$covFailures = @()
		try { $covFailures = @($coverageMap.Values | Where-Object { $_.Status -eq "Failed" }) } catch { $covFailures = @() }
		$covFailuresHtml = ""
		if ($covFailures.Count -gt 0) {
		    $covFailuresHtml = hAlert ("Coverage failure(s): {0}" -f ((@($covFailures | ForEach-Object { $_.Area }) | Select-Object -First 6) -join ", ")) "warn"
		}

		$evIntegrityHtml = ""
		try {
		    if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot -and (Test-Path $script:ArtifactsRoot)) {
		        $missing = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
			        foreach ($f in @($sortedAll)) {
		            $ev = @()
		            try { $ev = @($f.Evidence | Where-Object { $_ } | ForEach-Object { [string]$_ }) } catch { $ev = @() }
		            foreach ($e in $ev) {
		                $p = Join-Path $script:ArtifactsRoot $e
		                if (-not (Test-Path $p)) { [void]$missing.Add($e) }
		            }
		        }
		        if ($missing.Count -gt 0) {
		            $missList = (@($missing) | Sort-Object | Select-Object -First 12) -join ", "
		            $evIntegrityHtml = hWarn ("Evidence integrity: {0} referenced artifact(s) were missing on disk (showing up to 12): {1}" -f $missing.Count, (EH $missList))
		            Add-ScanIssue -Operation "Evidence integrity" -Message ("{0} missing referenced artifact(s)" -f $missing.Count) -Phase "Finalization"
		            try { if ($script:SaveArtifactsEnabled) { Write-ArtifactJson -FileName "evidence_integrity.json" -Object @($missing) -Depth 2 } } catch { }
		        } else {
		            $evIntegrityHtml = hPass "Evidence integrity: all referenced artifacts were present."
		        }
		    }
		} catch { }
			$coverageLimitationsHtml =
			    $covFailuresHtml +
			    "<div class='mini' style='margin-top:6px'><strong>What ran (and what did not)</strong>:</div>" +
			    $coverageMini +
			    $(if ($covIssuesTop) { "<div class='mini' style='margin-top:10px'><strong>Top execution issues</strong> (may limit confidence/coverage):</div>" + $covIssuesTop } else { "<div class='mini' style='margin-top:10px'>No scan execution issues were recorded.</div>" }) +
			    $(if ($evIntegrityHtml) { "<div style='margin-top:10px'>$evIntegrityHtml</div>" } else { "" }) +
			    $(if ($verifySummaryHtml) { "<div style='margin-top:10px'>$verifySummaryHtml</div>" } else { "" }) +
                $(if ($nSuppressed -gt 0) { "<div style='margin-top:10px'>" + (hInfo ("{0} finding(s) were marked as accepted/suppressed by policy and removed from active risk scoring." -f $nSuppressed)) + "</div>" } else { "" }) +
			    "<div class='mini' style='margin-top:10px'><strong>Important limitation</strong>: unless a valid login cookie was provided, this report shows mostly public (not logged-in) exposure. A low-finding report is not the same as a full security validation.</div>"

		$glossaryRows = @(
		    ,@("<strong>Critical / High / Medium / Low</strong>", "Severity of business/security risk if not fixed.")
		    ,@("<strong>Evidence files (artifacts)</strong>", "Raw outputs captured during testing to support each finding.")
		    ,@("<strong>Retest</strong>", "A command or step to confirm a finding is fixed.")
		    ,@("<strong>WAF/CDN</strong>", "Edge protection that helps block common web attacks before they reach your origin.")
		    ,@("<strong>CSP</strong>", "Browser rule set that limits where scripts/content can load from.")
		    ,@("<strong>HSTS</strong>", "Browser instruction to always use HTTPS for your site.")
		    ,@("<strong>SPF / DKIM / DMARC</strong>", "Email anti-spoofing controls that reduce phishing impersonation risk.")
		    ,@("<strong>CISA KEV</strong>", "US CISA catalog of vulnerabilities known to be actively exploited.")
		)
		$glossaryHtml = hTable @("Term","What it means") $glossaryRows

		# Navigation (major sections + detailed results sections)
			$majorLinks = @(
                "<a href='#run-diff'>Changes Since Previous Run</a>",
                "<a href='#policy-dispositions'>Policy Exceptions / Accepted Risk</a>",
			    "<a href='#asset-inventory'>What Was In Scope</a>",
			    "<a href='#next-steps'>Recommended Next Steps</a>",
		    "<a href='#glossary'>Plain-Language Glossary</a>",
		    "<a href='#priority-fix'>Priority Fix Order</a>",
		    "<a href='#finding-guide'>Finding Guide</a>",
		    "<a href='#remediation-plan'>Action Plan For Engineering Teams</a>",
		    "<a href='#retest-checklist'>How To Verify Fixes</a>",
		    "<a href='#evidence-index'>Evidence Files</a>",
		    "<a href='#all-findings'>Detailed Findings</a>",
		    "<a href='#detailed-results'>Technical Results</a>",
		    "<a href='#scope-limitations'>Assessment Boundaries</a>"
		) -join ""

		# Build section accordion
		$sectionHtml = ""
		$tocLinks = ""
		$secIdx = 1
	foreach ($sec in $htmlSections) {
	    $sid = "sec-$secIdx"
	    $tocLinks += "<a href='#$sid'>$(EH $sec.Title)</a>"
	    $sectionHtml += "<div class='sec-wrap' id='$sid'><details><summary>$(EH $sec.Title)</summary><div class='sec-body'>$($sec.Html)</div></details></div>"
	    $secIdx++
	}
		$navHtml = "<div class='toc'><div class='mini'><strong>Report sections</strong>:</div>$majorLinks<div class='mini' style='margin-top:10px'><strong>Detailed results</strong>:</div>$tocLinks</div>"
        $boundariesIntro = ""
        if ($script:IsPassiveMode) {
            $boundariesIntro = "This assessment ran in <strong>Passive</strong> mode and focused on non-intrusive checks. Active scanner modules (for example Nikto, full-port Nmap, aggressive path probing) were disabled by policy."
        } else {
            $boundariesIntro = "This assessment ran in <strong>AuthorizedActive</strong> mode and included public-surface checks, network service discovery, and bounded active probing. These actions can trigger security alerts, which is expected."
        }

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(EH $reportTitleText) &mdash; $(EH $domain)</title>
<style>$css</style>
</head>
<body>

<div class="toolbar">
  <div class="tb">
    <button type="button" id="expandAll">Expand All</button>
    <button type="button" id="collapseAll">Collapse All</button>
    <select id="riskFilter" aria-label="Severity filter">
      <option value="all">All Severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <input id="findQ" type="search" placeholder="Search findings..." aria-label="Search findings">
    <span class="sp"></span>
    <button type="button" onclick="window.print()">Print</button>
  </div>
</div>

<div class="hdr">
  <div class="sub">$(EH $headerVersionLabel)</div>
  <h1><b>$(EH $reportTitleText)</b> &mdash; $(EH $domain)</h1>
  <div class="rb rb-$overallClass">Overall Risk: $overallRisk</div>
		  <div class="meta">
            $(if ($customerDisplayName) { "<div class='meta-item'><div class='lbl'>Customer</div><div class='val'>$(EH $customerDisplayName)</div></div>" } else { "" })
		    <div class="meta-item"><div class="lbl">Target URL</div><div class="val">$(EH $TargetUrl)</div></div>
		    <div class="meta-item"><div class="lbl">Target (Input)</div><div class="val">$(EH $(if ($script:InputTargetUrl) { $script:InputTargetUrl } else { $TargetUrl }))</div></div>
            <div class="meta-item"><div class="lbl">Assessment Mode</div><div class="val"><code>$(EH $script:AssessmentMode)</code></div></div>
		    <div class="meta-item"><div class="lbl">IP Address(es)</div><div class="val">$(EH $targetDisplay)</div></div>
		    <div class="meta-item"><div class="lbl">Scan Date</div><div class="val">$($scanTime.ToString('yyyy-MM-dd HH:mm'))</div></div>
		    <div class="meta-item"><div class="lbl">Run ID</div><div class="val"><code title='$(EH $script:RunId)'>$(EH $runIdDisplay)</code></div></div>
		    <div class="meta-item"><div class="lbl">Active Findings</div><div class="val">$nTot</div></div>
            <div class="meta-item"><div class="lbl">Accepted / Suppressed</div><div class="val">$nSuppressed</div></div>
		    <div class="meta-item"><div class="lbl">Risk Score</div><div class="val"><span class="rb rb-$riskScoreCls" style="font-size:16px;padding:4px 14px;margin:0">$riskScore / 100</span></div></div>
		  </div>
</div>

<div class="sgrid">
  <div class="sc sc-critical"><div class="n">$nCrit</div><div class="l">Critical</div></div>
  <div class="sc sc-high">   <div class="n">$nHigh</div><div class="l">High</div></div>
  <div class="sc sc-medium"> <div class="n">$nMed</div> <div class="l">Medium</div></div>
  <div class="sc sc-low">    <div class="n">$nLow</div> <div class="l">Low</div></div>
</div>

	<div class="wrap">

				  <div class="execsum">
				    <h2>$(EH $plainSummaryTitle)</h2>
				    <div class="row">
			      <div>
			        <div class="mini"><strong>What we found</strong> (prioritized):</div>
			        $laymanListHtml
			        <div class="mini"><strong>If you only do a few things next</strong>:</div>
			        $laymanActionsHtml
			      </div>
			      <div>
			        <div class="mini"><strong>Top findings</strong> (for reference):</div>
			        $topFindingList
			        <div class="mini"><strong>What this assessment covered</strong>:</div>
			        $scopeHtml
			      </div>
			    </div>
			  </div>

						  <div class="execsum">
						    <h2>$(EH $techSummaryTitle)</h2>
				    <div class="row">
			      <div>
			        <div class="mini"><strong>Highlights</strong> (evidence-backed):</div>
			        $techSummaryHtml
			        <div class="mini"><strong>Scan configuration</strong>:</div>
			        <ul>$(($paramsSummary | ForEach-Object { "<li>$_</li>" }) -join "")</ul>
			      </div>
			      <div>
			        <div class="mini"><strong>Coverage snapshot</strong>:</div>
			        $coverageMini
				        <div class="mini"><strong>Evidence files</strong>:</div>
				        <div class="mini">$(EH $(if ($script:ArtifactsRoot) { $script:ArtifactsRoot } else { "Evidence files were not enabled for this run." }))</div>
				      </div>
				    </div>
					  </div>

				  <h2 class="section-hdr" id="navigation">How To Read This Report</h2>
				  $navHtml

					  <h2 class="section-hdr" id="coverage-limitations">What Ran / What Did Not</h2>
					  $coverageLimitationsHtml

                      <h2 class="section-hdr" id="run-diff">Changes Since Previous Run</h2>
                      $findingDiffHtml

                      <h2 class="section-hdr" id="policy-dispositions">Policy Exceptions / Accepted Risk</h2>
                      $policyDispositionHtml

					  <h2 class="section-hdr" id="asset-inventory">What Was In Scope</h2>
					  $assetInventoryHtml

				  <h2 class="section-hdr" id="next-steps">Recommended Next Steps</h2>
				  $nextStepsHtml

				  <h2 class="section-hdr" id="glossary">Plain-Language Glossary</h2>
				  $glossaryHtml

					  <h2 class="section-hdr" id="priority-fix">Priority Fix Order</h2>
					  $priorityFixHtml
					  
					  <h2 class="section-hdr" id="finding-guide">Finding Guide (Plain Language + Technical)</h2>
					  $findingGuideHtml

					  <h2 class="section-hdr" id="remediation-plan">Action Plan For Engineering Teams</h2>
					  $remediationHtml

				  <h2 class="section-hdr" id="retest-checklist">How To Verify Fixes (Retest Checklist)</h2>
				  $retestHtml
				  $retestBoilerplate

				  <h2 class="section-hdr" id="evidence-index">Evidence Files (Artifacts)</h2>
				  $evidenceIndexHtml

				  <h2 class="section-hdr" id="all-findings">Detailed Findings</h2>
				  <div class="findings-section">
				    $findingCards
				  </div>

	  <h2 class="section-hdr" id="detailed-results">Section-By-Section Technical Results</h2>
	  $sectionHtml
		
		  <div class="scope" id="scope-limitations">
		    <h4>Assessment Boundaries</h4>
		    $scopeHtml
            $boundariesIntro<br>
		    The following were <strong>NOT tested</strong> and require a full penetration test:<br>
		    &nbsp;&nbsp;&#10007; SQL injection / XSS / input validation &nbsp;&nbsp;
		    &#10007; Authentication bypass &nbsp;&nbsp;
		    &#10007; Business logic flaws &nbsp;&nbsp;
		    &#10007; Internal network / firewall rules<br>
		    A low-finding report does <strong>not</strong> guarantee the application is secure.
		  </div>

</div>

<div class="footer">
  $(EH $(if ($footerTextOverride) { $footerTextOverride } else { "Generated by Blue Team Assessment Tool v9.0" })) &nbsp;|&nbsp; $($scanTime.ToString('yyyy-MM-dd HH:mm:ss')) &nbsp;|&nbsp;
  For authorised security testing only. Unauthorised scanning may violate applicable laws.
</div>

<script>
(function () {
  function setAllDetails(open) {
    document.querySelectorAll('details').forEach(function (d) { d.open = open; });
  }
  var expand = document.getElementById('expandAll');
  var collapse = document.getElementById('collapseAll');
  if (expand) expand.addEventListener('click', function () { setAllDetails(true); });
  if (collapse) collapse.addEventListener('click', function () { setAllDetails(false); });

  function applyFindingFilter() {
    var q = (document.getElementById('findQ') || {}).value || '';
    q = q.toLowerCase().trim();
    var rf = (document.getElementById('riskFilter') || {}).value || 'all';
    document.querySelectorAll('.f-card').forEach(function (c) {
      var risk = c.getAttribute('data-risk') || '';
      var text = (c.innerText || '').toLowerCase();
      var okRisk = (rf === 'all') || (risk === rf);
      var okQ = (!q) || (text.indexOf(q) !== -1);
      c.style.display = (okRisk && okQ) ? '' : 'none';
    });
  }
  var qEl = document.getElementById('findQ');
  var rEl = document.getElementById('riskFilter');
  if (qEl) qEl.addEventListener('input', applyFindingFilter);
  if (rEl) rEl.addEventListener('change', applyFindingFilter);
})();
</script>

</body>
</html>
"@

try {
    Write-TextUtf8NoBom -Path $ReportFile -Content $html
} catch {
    # Fallback to Out-File if a restrictive environment blocks direct .NET file I/O.
    $html | Out-File $ReportFile -Encoding UTF8
}

$executiveBriefPath = ""
if ($GenerateExecutiveBrief) {
    try {
        $briefDir = ""
        if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot) { $briefDir = $script:ArtifactsRoot }
        if (-not $briefDir) {
            try { $briefDir = Split-Path -Parent $ReportFile } catch { $briefDir = "" }
            if (-not $briefDir) { $briefDir = $PSScriptRoot }
        }
        $executiveBriefPath = Join-Path $briefDir "Executive_Brief.html"
        $topBrief = @($sorted | Select-Object -First 5)
        $topBriefHtml = if ($topBrief.Count -gt 0) {
            "<ul>" + (($topBrief | ForEach-Object { "<li>$(RiskBadge ([string]$_.Risk)) $(EH [string]$_.Title)</li>" }) -join "") + "</ul>"
        } else { "<div>No active findings were recorded.</div>" }
        $briefActions = @($laymanActions | Select-Object -First 5)
        $briefActionsHtml = if ($briefActions.Count -gt 0) { "<ol>" + (($briefActions | ForEach-Object { "<li>$(EH [string]$_)</li>" }) -join "") + "</ol>" } else { "<div>No actions listed.</div>" }
        $briefTitle = $(if ($customerDisplayName) { "$customerDisplayName - Executive Security Brief" } else { "Executive Security Brief" })
        $briefHtml = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(EH $briefTitle)</title>
<style>
body{font-family:'Segoe UI',Tahoma,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px}
.card{max-width:980px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px}
h1{font-size:24px;margin:0 0 6px}
.sub{color:#64748b;font-size:13px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.kpi{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:10px}
.kpi .n{font-size:24px;font-weight:700}
.kpi .l{font-size:12px;color:#64748b}
h2{font-size:16px;margin:18px 0 8px}
ul,ol{margin:8px 0 0 18px}
li{margin:4px 0}
.foot{margin-top:18px;font-size:12px;color:#64748b}
@media (max-width:900px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
  <div class="card">
    <h1>$(EH $briefTitle)</h1>
    <div class="sub">Target: <code>$(EH $TargetUrl)</code> | Scan date: $($scanTime.ToString('yyyy-MM-dd HH:mm')) | Run ID: <code title='$(EH $script:RunId)'>$(EH $runIdDisplay)</code></div>
    <div class="grid">
      <div class="kpi"><div class="n">$overallRisk</div><div class="l">Overall Risk</div></div>
      <div class="kpi"><div class="n">$riskScore</div><div class="l">Risk Score (/100)</div></div>
      <div class="kpi"><div class="n">$nTot</div><div class="l">Active Findings</div></div>
      <div class="kpi"><div class="n">$nSuppressed</div><div class="l">Accepted/Suppressed</div></div>
    </div>
    <h2>Top Findings</h2>
    $topBriefHtml
    <h2>Priority Actions</h2>
    $briefActionsHtml
    <div class="foot">Full technical report: <code>$(EH $ReportFile)</code></div>
  </div>
</body>
</html>
"@
        Write-TextUtf8NoBom -Path $executiveBriefPath -Content $briefHtml
    } catch {
        Add-ScanIssue -Operation "Executive brief generation" -Message $_.Exception.Message -Phase "Finalization"
    }
}

if ($script:SaveArtifactsEnabled -and $script:ArtifactsRoot) {
	    try {
	        $scriptPath = ""
	        $scriptHash = ""
	        try {
	            $scriptPath = [string]$MyInvocation.MyCommand.Path
	            if ($scriptPath -and (Test-Path $scriptPath)) {
	                $scriptHash = Get-FileSha256Hex -Path $scriptPath
	            }
	        } catch { }
	        $meta = [ordered]@{
	            ToolVersion = "9.0"
	            RunId = $script:RunId
	            ScriptPath = $scriptPath
	            ScriptSha256 = $scriptHash
	            TargetUrl = $TargetUrl
	            Domain = $domain
	            ScopeApexDomain = $script:ScopeApexDomain
	            ResolvedIPs = $targetDisplay
	            ScanTime = $scanTime.ToString("o")
	            Preset = $Preset
	            ReportFile = $ReportFile
                ExecutiveBriefFile = $executiveBriefPath
	            ArtifactsRoot = $script:ArtifactsRoot
                Findings = [ordered]@{
                    ActiveTotal = $nTot
                    SuppressedTotal = $nSuppressed
                    Critical = $nCrit
                    High = $nHigh
                    Medium = $nMed
                    Low = $nLow
                    OverallRisk = $overallRisk
                    RiskScore = $riskScore
                }
	            Options = [ordered]@{
                    AssessmentMode = $script:AssessmentMode
                    PassiveMode = [bool]$script:IsPassiveMode
                    ActiveModeAdjustments = @($script:ActiveModeAdjustments)
                    RunMethodAndApiProbes = [bool]$script:RunMethodAndApiProbes
                    RunPathDiscoveryExpansion = [bool]$script:RunPathDiscoveryExpansion
	                SkipNmap = [bool]$SkipNmap
	                NmapExeOverrideProvided = [bool]([string]::IsNullOrWhiteSpace($NmapExe) -eq $false)
	                NmapExeResolved = $script:NmapExe
	                SkipFileProbe = [bool]$SkipFileProbe
	                WebAppTest = [bool]$WebAppTest
	                PreferWslNikto = [bool]$PreferWslNikto
	                WslDistro = $WslDistro
                ApexDomain = $ApexDomain
                CookieHeaderProvided = [bool]([string]::IsNullOrWhiteSpace($CookieHeader) -eq $false)
                AuthCrawlSeedsCount = @($AuthCrawlSeeds | Where-Object { $_ }).Count
                ProxyUrl = $ProxyUrl
                HttpMaxRetries = $HttpMaxRetries
                MinRequestIntervalMs = $MinRequestIntervalMs
                PathDiscoveryMode = $PathDiscoveryMode
                MaxDerivedPaths = $MaxDerivedPaths
                ScanDiscoveredHosts = [bool]$ScanDiscoveredHosts
                MaxDiscoveredHosts = $MaxDiscoveredHosts
                HostSweepConcurrency = $HostSweepConcurrency
                NmapTcpProfile = $NmapTcpProfile
                EnableUdpScan = [bool]$EnableUdpScan
                UdpTopPorts = $UdpTopPorts
                EnableIPv6Scan = [bool]$EnableIPv6Scan
                NmapDnsServers = $NmapDnsServers
                DisableCrawlDerivedProbe = [bool]$DisableCrawlDerivedProbe
                CrawlDerivedProbeScope = $CrawlDerivedProbeScope
	                CrawlMaxPages = $CrawlMaxPages
	                CrawlMaxDepth = $CrawlMaxDepth
	                CrawlDerivedMaxProbes = $CrawlDerivedMaxProbes
                    NmapDiscoveryMaxMinutes = $NmapDiscoveryMaxMinutes
                    NmapDetailMaxMinutes = $NmapDetailMaxMinutes
                    NmapUdpMaxMinutes = $NmapUdpMaxMinutes
                    NmapIPv6MaxMinutes = $NmapIPv6MaxMinutes
                    NiktoMaxMinutes = $NiktoMaxMinutes
                    CustomerProfileFile = $CustomerProfileFile
                    PolicyFile = $PolicyFile
                    FindingCatalogFile = $FindingCatalogFile
                    GenerateExecutiveBrief = [bool]$GenerateExecutiveBrief
	            }
	        }

        $cmdParts = [System.Collections.Generic.List[string]]::new()
        $cmdParts.Add(".\\blue_team_assessment.ps1")
        $cmdParts.Add("-TargetUrl")
        $cmdParts.Add(("`"{0}`"" -f $TargetUrl))
        if ($script:AssessmentMode -and ($script:AssessmentMode -ne "AuthorizedActive" -or $PSBoundParameters.ContainsKey("AssessmentMode"))) { $cmdParts.Add("-AssessmentMode"); $cmdParts.Add($script:AssessmentMode) }
	        if ($Preset -and $Preset -ne "Standard") { $cmdParts.Add("-Preset"); $cmdParts.Add($Preset) }
	        if ($SkipNmap) { $cmdParts.Add("-SkipNmap") }
	        if ($NmapExe) { $cmdParts.Add("-NmapExe"); $cmdParts.Add(("`"{0}`"" -f $NmapExe)) }
	        if ($SkipFileProbe) { $cmdParts.Add("-SkipFileProbe") }
	        if ($WebAppTest) { $cmdParts.Add("-WebAppTest") }
	        if ($PreferWslNikto) { $cmdParts.Add("-PreferWslNikto") }
        if ($WslDistro) { $cmdParts.Add("-WslDistro"); $cmdParts.Add(("`"{0}`"" -f $WslDistro)) }
        if ($ApexDomain) { $cmdParts.Add("-ApexDomain"); $cmdParts.Add(("`"{0}`"" -f $ApexDomain)) }
        if ($CookieHeader) { $cmdParts.Add("-CookieHeader"); $cmdParts.Add("`"<REDACTED>`"") }
        if ($AuthCrawlSeeds -and @($AuthCrawlSeeds | Where-Object { $_ }).Count -gt 0) { $cmdParts.Add("-AuthCrawlSeeds"); $cmdParts.Add("`"<REDACTED_SEEDS>`"") }
        if ($ProxyUrl) { $cmdParts.Add("-ProxyUrl"); $cmdParts.Add(("`"{0}`"" -f $ProxyUrl)) }
        if ($HttpMaxRetries -ne 2) { $cmdParts.Add("-HttpMaxRetries"); $cmdParts.Add("$HttpMaxRetries") }
        if ($MinRequestIntervalMs -gt 0) { $cmdParts.Add("-MinRequestIntervalMs"); $cmdParts.Add("$MinRequestIntervalMs") }
        if ($PathDiscoveryMode -and $PathDiscoveryMode -ne "Standard") { $cmdParts.Add("-PathDiscoveryMode"); $cmdParts.Add($PathDiscoveryMode) }
        if ($MaxDerivedPaths -ne 600) { $cmdParts.Add("-MaxDerivedPaths"); $cmdParts.Add("$MaxDerivedPaths") }
        if ($ScanDiscoveredHosts) { $cmdParts.Add("-ScanDiscoveredHosts"); $cmdParts.Add("-MaxDiscoveredHosts"); $cmdParts.Add("$MaxDiscoveredHosts") }
        if ($NmapDnsServers) { $cmdParts.Add("-NmapDnsServers"); $cmdParts.Add(("`"{0}`"" -f $NmapDnsServers)) }
        if ($SaveArtifacts) { $cmdParts.Add("-SaveArtifacts") }
        if ($ArtifactsDir) { $cmdParts.Add("-ArtifactsDir"); $cmdParts.Add(("`"{0}`"" -f $ArtifactsDir)) }
        if ($EnableUdpScan) { $cmdParts.Add("-EnableUdpScan"); $cmdParts.Add("-UdpTopPorts"); $cmdParts.Add("$UdpTopPorts") }
	        if ($EnableIPv6Scan) { $cmdParts.Add("-EnableIPv6Scan") }
	        if ($DisableCrawlDerivedProbe) { $cmdParts.Add("-DisableCrawlDerivedProbe") }
	        if ($CrawlDerivedProbeScope -and $CrawlDerivedProbeScope -ne "Anon") { $cmdParts.Add("-CrawlDerivedProbeScope"); $cmdParts.Add($CrawlDerivedProbeScope) }
            if ($NmapDiscoveryMaxMinutes -ne 60) { $cmdParts.Add("-NmapDiscoveryMaxMinutes"); $cmdParts.Add("$NmapDiscoveryMaxMinutes") }
            if ($NmapDetailMaxMinutes -ne 90) { $cmdParts.Add("-NmapDetailMaxMinutes"); $cmdParts.Add("$NmapDetailMaxMinutes") }
            if ($NmapUdpMaxMinutes -ne 60) { $cmdParts.Add("-NmapUdpMaxMinutes"); $cmdParts.Add("$NmapUdpMaxMinutes") }
            if ($NmapIPv6MaxMinutes -ne 45) { $cmdParts.Add("-NmapIPv6MaxMinutes"); $cmdParts.Add("$NmapIPv6MaxMinutes") }
            if ($NiktoMaxMinutes -ne 90) { $cmdParts.Add("-NiktoMaxMinutes"); $cmdParts.Add("$NiktoMaxMinutes") }
            if ($CustomerProfileFile) { $cmdParts.Add("-CustomerProfileFile"); $cmdParts.Add(("`"{0}`"" -f $CustomerProfileFile)) }
            if ($PolicyFile) { $cmdParts.Add("-PolicyFile"); $cmdParts.Add(("`"{0}`"" -f $PolicyFile)) }
            if ($FindingCatalogFile) { $cmdParts.Add("-FindingCatalogFile"); $cmdParts.Add(("`"{0}`"" -f $FindingCatalogFile)) }
            if (-not $GenerateExecutiveBrief) { $cmdParts.Add("-GenerateExecutiveBrief"); $cmdParts.Add("`$false") }

	        Write-ArtifactJson -FileName "metadata.json" -Object $meta -Depth 8
	        Write-ArtifactText -FileName "commandline_redacted.txt" -Content ($cmdParts -join " ")
	        Write-ArtifactJson -FileName "findings.json" -Object $sortedAll -Depth 8
            Write-ArtifactJson -FileName "active_findings.json" -Object $sorted -Depth 8
            if ($nSuppressed -gt 0) { Write-ArtifactJson -FileName "suppressed_findings.json" -Object $suppressedFindings -Depth 8 }
            $summaryObj = [ordered]@{
                RunId = $script:RunId
                Domain = $domain
                TargetUrl = $TargetUrl
                ScanTime = $scanTime.ToString("o")
                OverallRisk = $overallRisk
                RiskScore = $riskScore
                ActiveFindings = [ordered]@{
                    Total = $nTot
                    Critical = $nCrit
                    High = $nHigh
                    Medium = $nMed
                    Low = $nLow
                }
                SuppressedFindings = $nSuppressed
                TypeCounts = @()
                Diff = $null
            }
	        try {
	            $tc = @($sorted | Where-Object { $_.PSObject.Properties.Name -contains "Type" -and -not [string]::IsNullOrWhiteSpace([string]$_.Type) } | Group-Object Type | Sort-Object Count -Descending | ForEach-Object {
	                [PSCustomObject]@{ Type=[string]$_.Name; Count=[int]$_.Count }
	            })
                $summaryObj.TypeCounts = @($tc)
	            Write-ArtifactJson -FileName "finding_type_counts.json" -Object $tc -Depth 4
	        } catch { }
            try {
                if ($script:FindingDiff) {
                    $diffObj = [ordered]@{
                        NewCount = [int]$script:FindingDiff.NewCount
                        ResolvedCount = [int]$script:FindingDiff.ResolvedCount
                        UnchangedCount = [int]$script:FindingDiff.UnchangedCount
                        New = @($script:FindingDiff.New)
                        Resolved = @($script:FindingDiff.Resolved)
                        Unchanged = @($script:FindingDiff.Unchanged)
                    }
                    $summaryObj.Diff = $diffObj
                    Write-ArtifactJson -FileName "finding_diff.json" -Object $diffObj -Depth 8
                }
            } catch { }
            Write-ArtifactJson -FileName "findings_summary.json" -Object $summaryObj -Depth 8
            try {
                $csvTxt = Convert-FindingsToCsvText -Findings $sortedAll -RunId $script:RunId -Domain $domain -TargetUrl $TargetUrl
                Write-ArtifactText -FileName "findings.csv" -Content $csvTxt
            } catch { }
            try {
                $sarifObj = Convert-FindingsToSarifObject -Findings $sorted -TargetUrl $TargetUrl -ToolVersion "9.0"
                Write-ArtifactJson -FileName "findings.sarif" -Object $sarifObj -Depth 15
            } catch { }
	        try {
	            $cat = Get-FindingCatalog
	            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
	            foreach ($k in @($cat.Keys | Sort-Object)) {
	                $v = $cat[$k]
	                $rows.Add([PSCustomObject]@{
	                    Type = [string]$k
	                    Title = [string]$v.Title
	                    PlainEnglish = [string]$v.PlainEnglish
	                    Impact = [string]$v.Impact
	                    Owner = [string]$v.Owner
	                    Effort = [string]$v.Effort
	                    Confidence = [string]$v.Confidence
	                    Retest = [string]$v.Retest
	                })
	            }
	            Write-ArtifactJson -FileName "finding_catalog.json" -Object $rows -Depth 5
	        } catch { }
	        Write-ArtifactJson -FileName "coverage.json" -Object $coverageMap.Values -Depth 6
	        Write-ArtifactJson -FileName "scan_issues.json" -Object $scanIssueMap.Values -Depth 6
	        Write-ArtifactJson -FileName "nmap_runs.json" -Object $nmapRunLog -Depth 6
            if ($script:PolicyConfig) { Write-ArtifactJson -FileName "policy_config_effective.json" -Object $script:PolicyConfig -Depth 8 }
            if ($script:CustomerProfile) { Write-ArtifactJson -FileName "customer_profile_effective.json" -Object $script:CustomerProfile -Depth 8 }
            if ($script:FindingCatalogOverride) { Write-ArtifactJson -FileName "finding_catalog_overrides_effective.json" -Object $script:FindingCatalogOverride -Depth 8 }
            try {
                $manifest = Build-ArtifactManifest -ArtifactsRoot $script:ArtifactsRoot -RunId $script:RunId -ToolVersion "9.0"
                Write-ArtifactJson -FileName "artifact_manifest.json" -Object $manifest -Depth 8
            } catch { }

	        try {
	            $count = (Get-ChildItem -File -Path $script:ArtifactsRoot -ErrorAction SilentlyContinue | Measure-Object).Count
	            Set-Coverage "Artifacts bundle" "Completed" "Saved $count file(s) to $script:ArtifactsRoot"
	        } catch {
	            Set-Coverage "Artifacts bundle" "Completed" "Saved to $script:ArtifactsRoot"
	        }
	    } catch {
	        Add-ScanIssue -Operation "Artifacts finalization" -Message $_.Exception.Message
        Set-Coverage "Artifacts bundle" "Failed" $_.Exception.Message
    }
}

Log-Success "Report saved: $ReportFile"
Log-Info    "Findings: $nCrit Critical | $nHigh High | $nMed Medium | $nLow Low | $nTot Active | $nSuppressed Accepted/Suppressed"
