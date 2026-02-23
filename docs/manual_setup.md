# Manual Blue Team Tool Setup Guide

The following tools require specific configurations, licenses, or operating systems (Linux) and cannot be automated with a simple Windows script.

## Vulnerability Scanners (Requires License/Login)

### Tenable Nessus
1.  **Download:** [https://www.tenable.com/downloads/nessus?loginAttempted=true](https://www.tenable.com/downloads/nessus?loginAttempted=true)
2.  **Install:** Download the `.msi` for Windows.
3.  **Configure:** During installation, select "Essentials" (Free for personal use) or "Professional" (Paid).
4.  **Register:** You must provide an email to receive an activation code.
5.  **Run:** Open a browser to `https://localhost:8834` to complete setup.

### Qualys (Cloud Agent)
1.  **Register:** [https://www.qualys.com/forms/remote-scanning/](https://www.qualys.com/forms/remote-scanning/) (Trial) or log in to your existing account.
2.  **Download:** In the Qualys Cloud Platform, navigate to `Cloud Agent` > `Activation Keys` > `Install New Agent`.
3.  **Install:** Download the `.exe` installer and run it using the command provided in the portal (includes your specific CustomerId and ActivationId).

## Linux-Focused Tools (Run via WSL or VM)
*Many network monitoring tools are optimized for Linux. It is recommended to run these in a virtual machine (VMware/VirtualBox) or WSL (Windows Subsystem for Linux).*

### Zeek (Network Security Monitor)
*   **Platform:** Linux (Ubuntu/Debian recommended).
*   **Install (Debian/Ubuntu):**
    ```bash
    echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
    curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
    sudo apt update
    sudo apt install zeek
    ```

### Suricata (IDS/IPS)
*   **Platform:** Linux (can run on Windows but Linux is standard).
*   **Install (Ubuntu):**
    ```bash
    sudo add-apt-repository ppa:oisf/suricata-stable
    sudo apt update
    sudo apt install suricata
    ```

### Wazuh (SIEM/XDR)
*   **Components:** Manager (Server) & Agent (Endpoint).
*   **Manager:** Requires a Linux server (Ubuntu/CentOS).
    *   **Quick Install:** `curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh && sudo bash ./wazuh-install.sh -a`
*   **Agent (Windows):**
    *   **Download:** [https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html)
    *   **Install:** Run the `.msi` and point it to your Manager's IP address.

## Configuration Auditing

### ScoutSuite (Multi-Cloud Auditing)
*   **Prerequisites:** Python 3.x, PIP.
*   **Install:**
    ```powershell
    pip install scoutsuite
    ```
*   **Run (AWS Example):**
    ```powershell
    scout aws
    ```
    *(Requires AWS CLI credentials to be configured)*

### CIS-CAT Pro
*   **Requires Membership:** Log in to [CIS WorkBench](https://workbench.cisecurity.org/) to download the bundle.
*   **Run:** Extract the zip file. Open PowerShell as Administrator and navigate to the folder. Run `CIS-CAT.bat` (GUI) or `CIS-CAT.sh` (CLI).
