# PowerShell Script to Install Blue Team Tools via Chocolatey
# Usage: Right-click and select "Run with PowerShell" (Must be Administrator)

Write-Host "Starting installation of Blue Team tools via Chocolatey..." -ForegroundColor Cyan

# Check if Chocolatey is installed
if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
    Write-Error "Chocolatey is not detected. Please install it first from https://chocolatey.org/install"
    exit
}

# 1. Wireshark (Network Protocol Analyzer)
Write-Host "Installing Wireshark..." -ForegroundColor Yellow
choco install wireshark -y

# 2. Nmap (Network Mapper)
Write-Host "Installing Nmap..." -ForegroundColor Yellow
choco install nmap -y

# 3. Sysinternals (Contains Sysmon, ProcMon, etc.)
Write-Host "Installing Sysinternals..." -ForegroundColor Yellow
choco install sysinternals -y

# 4. OWASP Dependency Check (SCA Tool)
Write-Host "Installing OWASP Dependency Check..." -ForegroundColor Yellow
choco install dependency-check -y

# 5. Putty (SSH/Telnet client - useful for secure remote logging)
Write-Host "Installing PuTTY..." -ForegroundColor Yellow
choco install putty -y

# 6. Git (Needed for many blue team scripts/tools on GitHub)
Write-Host "Installing Git..." -ForegroundColor Yellow
choco install git -y

Write-Host "Installation attempts complete." -ForegroundColor Green
Write-Host "Note: You may need to restart your terminal for new environment variables to take effect." -ForegroundColor White
