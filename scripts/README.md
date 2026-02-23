# Script Utilities

- `install_tools.ps1`
  - Install common tools via Winget

- `install_tools_choco.ps1`
  - Install common tools via Chocolatey

- `install_dependency_check.ps1`
  - Download and verify OWASP Dependency-Check

- `setup_sysmon.ps1` + `sysmon_config.xml`
  - Optional Sysmon setup artifacts
  - Uses script-relative config resolution so it works from any current directory

- `run_passive_assessment.ps1`
  - Simple wrapper for passive mode execution

- `run_authorized_active_assessment.ps1`
  - Simple wrapper for authorized active execution
  - Lets the main assessment script auto-discover Nmap by default
  - Optional override remains available via `-NmapExe`
