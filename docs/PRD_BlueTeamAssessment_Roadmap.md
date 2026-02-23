# PRD: Blue Team Assessment Tool (PowerShell) Roadmap

Date: 2026-02-15
Owner: Security Assessment Tooling
Project: `blue_team_assessment.ps1` (HTML report + artifacts bundle)

## 1. Background
The tool produces an unauthenticated web and perimeter assessment against a single target URL and outputs a customer-facing HTML report (`Assessment_Report.html`) plus optional artifacts. Recent work stabilized core correctness (Nmap argument passing, discovery/detail fallback, report evidence gating, Nikto failure handling, crawl-derived probes).

Remaining work is primarily about (a) increasing coverage in ways customers expect, and (b) making operator workflows and reporting more trustworthy and actionable.

## 2. Problem Statement
Customers want a “full picture” assessment, but typical web apps (especially login apps) hide most of the surface area behind authentication. Additionally, discovery outputs (subdomains, robots/sitemap, crawl results) are currently not fully exploited to expand coverage. Finally, Nikto setup and WSL networking/proxy issues frequently block webapp scanning.

## 3. Goals
- Increase unauthenticated and optional authenticated coverage in a controlled, low-friction way.
- Convert discovered attack surface (subdomains, robots/sitemap, crawl) into additional checks automatically.
- Make scan limitations explicit, evidence-based, and customer-trustworthy.
- Improve operator experience: predictable presets, preflight checks, and guided setup.

## 4. Non-Goals
- Full penetration test (auth bypass, business logic exploitation, fuzzing, destructive testing).
- Exploit development or weaponized payload generation.
- Large-scale internet scanning (must remain target-scoped and authorized).

## 5. Users and Personas
- Operator (You): runs assessments for customers, needs reliable tooling, clear coverage, and artifacts.
- Customer Stakeholder: reads report, needs prioritized remediation and retest steps.
- Customer Engineer: wants concrete evidence (headers, endpoints, ports) and reproducible commands.

## 6. Scope Overview (Epic List)
1. WSL Nikto Preflight + Setup Assistant
2. Discovered Host Sweep (Subdomain Coverage)
3. Path Discovery Expansion (robots, sitemap, crawl, JS hints)
4. Authenticated Coverage Enhancements (login apps)
5. Nmap Reliability Enhancements (DNS/proxy variance)
6. Report Polish: Prioritized Fix Order, Evidence, Retest Commands

## 7. Detailed Requirements

### Epic 1: WSL Nikto Preflight + Setup Assistant
Problem:
- Nikto frequently fails on Windows due to missing Perl TLS modules or corporate network constraints.
- Operators lose time debugging WSL sudo/DNS/proxy issues.

Requirements:
- Add a “WSL Preflight” check that runs when `-WebAppTest` is enabled (or when Nikto is otherwise expected).
- Detect and report:
  - WSL presence (`wsl.exe` exists)
  - Distro list (optional)
  - `nikto` availability in default distro or specified `-WslDistro`
  - basic connectivity tests from WSL (IP ping optional; DNS resolve check; HTTPS fetch check)
- Provide exact, copy/paste fix instructions in report when preflight fails:
  - reset WSL user password guidance
  - `apt-get` proxy config hints
  - `Acquire::ForceIPv4=true` workaround
- Record the preflight results in artifacts (`wsl_preflight.json`).

Acceptance Criteria:
- When Nikto cannot run, coverage shows `FAILED` with the specific reason and an operator playbook.
- When WSL Nikto is available, the report clearly states “Nikto executed via WSL” and includes distro if provided.

### Epic 2: Discovered Host Sweep (Subdomain Coverage)
Problem:
- Subdomains are discovered, but the tool does not assess them, leaving a major coverage gap.

Requirements:
- Add a new option `-ScanDiscoveredHosts` (default: OFF).
- Add limits:
  - `-MaxDiscoveredHosts` (default 10)
  - `-HostSweepConcurrency` (default 6)
- For each discovered same-apex host (from CT/SAN/DNS-common/HTML):
  - Resolve A/AAAA (record)
  - Perform `HEAD` and/or `GET` to `https://host/` and `http://host/` with safe timeouts
  - Collect security headers, server banner, redirect chain summary
  - Detect “dangling” hosts (NXDOMAIN, timeout) and “different origin” (IP differs significantly)
- Report output:
  - Table: host, resolved IPs, status, notable issues (HSTS/CSP missing, HTTP->HTTPS behavior)
  - Findings generated only for high-signal issues (e.g., HTTP exposed without redirect, admin/login on unexpected hosts, different stack banner)
- Artifacts:
  - `host_sweep_results.json`

Acceptance Criteria:
- Enabling the sweep adds a new report subsection and produces artifacts.
- The sweep never scans outside same apex scope.

### Epic 3: Path Discovery Expansion
Problem:
- Sensitive file probing relies on a static list plus directory-derived probes. Many real endpoints are revealed by robots/sitemap and app navigation.

Requirements:
- Expand “derived probe” sources:
  - robots.txt disallow entries
  - sitemap.xml URLs
  - anon crawl URLs
  - auth crawl URLs (when cookie provided)
  - Nmap `http-enum` results (if present)
  - JS bundle hints (same-origin links found in JS; must be conservative)
- New controls:
  - `-PathDiscoveryMode` = `Basic|Standard|Deep` (default `Standard`)
  - `-MaxDerivedPaths` (reuse/align with `-CrawlDerivedMaxProbes`)
- Dedup + normalize + scope-check paths.
- Baseline-validation remains mandatory to reduce false positives.
- Report:
  - Summarize derived sources and counts.
  - Show “Top 20” probed interesting paths and responses (200/401/403/redirect anomalies).

Acceptance Criteria:
- Derived probes explicitly list what sources contributed.
- Tool avoids runaway probing by enforcing caps and normalization.

### Epic 4: Authenticated Coverage Enhancements (Login Apps)
Problem:
- Authenticated crawl exists but needs clearer UX and stronger validation (session expiry, redirect-to-login, CSRF patterns).

Requirements:
- Validate cookie header formatting and show a clear operator error if malformed.
- Add “auth health checks”:
  - detect if authenticated seed request is still on login page
  - detect if cookie causes immediate redirect to login
- Add a diff view:
  - URLs found in auth crawl but not anon crawl
  - endpoints that change status code when authenticated (e.g., 401->200)
- Optional: allow additional seed URLs for auth crawl:
  - `-AuthCrawlSeeds @('https://.../app','https://.../dashboard')`
- Artifacts:
  - `auth_crawl_urls.txt`, `anon_crawl_urls.txt`, `crawl_diff.json`

Acceptance Criteria:
- Report clearly states whether auth crawl was truly authenticated (not just “cookie provided”).
- Auth-only endpoints feed into derived probing when scope allows.

### Epic 5: Nmap Reliability Enhancements
Problem:
- DNS/proxy/network variance can cause Nmap detail/UDP failures even when discovery succeeded.

Requirements:
- For detail/UDP scans, prefer:
  - IP targeting (`-n` + IP) when discovery produced an IP
  - preserve Host/SNI via script args
- Optional fallback resolver:
  - `-NmapDnsServers "1.1.1.1,8.8.8.8"` (OFF by default)
- Treat “No targets were specified” / resolve failures as coverage failures, not “0 ports”.
- Maintain artifacts and Nmap run log (args, stderr previews).

Acceptance Criteria:
- Report never claims “no open ports” when discovery found open ports.
- TLS/SSH checks never claim PASS unless supported by evidence from a successful detail run.

### Epic 6: Report Polish (Customer Utility)
Problem:
- Customers need an actionable remediation sequence and reproducible retest steps.

Requirements:
- Add a “Priority Fix Order” section that groups findings into:
  - Quick wins (headers, DNS records)
  - Perimeter exposure (ports/services)
  - App surface findings (paths, auth-only endpoints)
- For every finding, standardize:
  - Evidence: what was observed (status, header value, snippet)
  - Impact: why it matters
  - Fix: what to change
  - Retest: exact command(s) or steps
- Add a “Coverage and Limitations” summary that lists what ran and what failed with reasons.

Acceptance Criteria:
- A customer can use the report alone to remediate and retest top issues without asking for clarifications.

## 8. Presets and Defaults
- `-Preset Deep` tunes intensity/timeouts and enables broader path discovery.
- Presets must NOT silently enable UDP/IPv6 scans (explicit opt-in only).
- When `-WebAppTest` is set and WSL Nikto is available, the tool should auto-prefer WSL Nikto unless the operator explicitly disables it.

## 9. Telemetry and Artifacts
- Artifacts bundle must include:
  - `metadata.json` (including `PreferWslNikto` and `WslDistro`)
  - `coverage.json`
  - `scan_issues.json`
  - `findings.json`
  - host sweep outputs (if enabled)
  - crawl and diff outputs (if cookie provided)

## 10. Security, Legal, and Safety Constraints
- Only authorized targets.
- Target-scoped, same-apex enforcement for host sweeping.
- Rate limiting and retries must remain configurable.
- Cookie values must never be stored in the report or artifacts.

## 11. Success Metrics
- Reduced operator setup time for Nikto from “trial/error” to < 5 minutes.
- Increased unique endpoint coverage for login apps (measured via crawl + derived probes count).
- Reduced “false clean” claims (e.g., TLS PASS without evidence).
- Customer satisfaction: report is actionable and credible (feedback + fewer follow-up questions).

## 12. Rollout Plan
- Phase 1: WSL preflight + host sweep (read-only checks).
- Phase 2: path discovery expansion + auth diff.
- Phase 3: report polish + additional Nmap reliability options.
