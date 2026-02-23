# Troubleshooting

## Nmap not found

Symptom:
- `[WARN] nmap not found...`

Fix:
- Install Nmap and/or pass explicit path:

```powershell
-NmapExe "C:\Program Files (x86)\Nmap\nmap.exe"
```

## Nikto TLS support missing

Symptom:
- Nikto cannot scan HTTPS due to missing Perl modules.

Fix (Strawberry Perl):

```powershell
C:\Strawberry\perl\bin\cpanm.bat --notest IO::Socket::SSL LWP::Protocol::https Mozilla::CA Net::SSLeay
```

Then verify:

```powershell
C:\Strawberry\perl\bin\perl.exe -MIO::Socket::SSL -MLWP::Protocol::https -e "print qq(OK\n)"
```

## PathDiscoveryMode parameter error

Use:

```powershell
-PathDiscoveryMode Standard
```

or convenience switch:

```powershell
-PathDiscoveryModeStandard
```

## Target URL accidentally malformed (`https://https://...`)

Current script normalizes common duplicate-scheme typos automatically and logs a warning.

## Run appears stuck during long scans

Active scans can legitimately run for a long time based on network behavior and timeout policy.

Validate activity with:

```powershell
Get-Process perl,nmap,wsl -ErrorAction SilentlyContinue | Select Name,Id,CPU,StartTime
netstat -ano | findstr " 443"
```

Use passive mode for faster, lower-impact execution.
