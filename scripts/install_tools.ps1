# PowerShell Script to Install Blue Team Tools via Winget
# Usage: Right-click and select "Run with PowerShell" or run from terminal: .\install_tools.ps1

Write-Host "Starting installation of Blue Team tools..." -ForegroundColor Cyan

# Check if Winget is installed
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Error "Winget (Windows Package Manager) is not detected. Please update Windows or install App Installer from the Microsoft Store."
    exit
}

# 1. Wireshark (Network Protocol Analyzer)
Write-Host "Installing Wireshark..." -ForegroundColor Yellow
winget install -e --id WiresharkFoundation.Wireshark --accept-package-agreements --accept-source-agreements

# 2. Nmap (Network Mapper - often used for discovery/inventory in Blue Team)
Write-Host "Installing Nmap..." -ForegroundColor Yellow
winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements

# 3. Sysinternals Suite (Contains Sysmon, ProcMon, TCPView, etc.)
Write-Host "Installing Sysinternals Suite..." -ForegroundColor Yellow
winget install -e --id Microsoft.Sysinternals --accept-package-agreements --accept-source-agreements

# 4. OWASP Dependency Check (Software Composition Analysis)
# Note: Requires Java. Winget handles dependencies often, but verify Java is installed if this fails.
Write-Host "Installing OWASP Dependency Check..." -ForegroundColor Yellow
winget install -e --id OWASP.DependencyCheck --accept-package-agreements --accept-source-agreements

Write-Host "Installation attempts complete. Please verify any errors above." -ForegroundColor Green
Write-Host "Note: For Sysmon, you will still need to configure and install the service manually using 'sysmon -i config.xml'." -ForegroundColor White
