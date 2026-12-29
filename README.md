# Suricata + Wazuh detection Lab

A home lab where a network IDS (Suricata) and a Windows endpoint (Sysmon, Defender) send events to a SIEM (Wazuh), tested with custom detection rules.

## Environment
- VirtualBox with a host-only lab network
- Ubuntu Server 26.04: Wazuh 4.14 (manager, indexer, dashboard) and Suricata
- Windows machine with the Wazuh agent and Sysmon
- Kali Linux VM for scanning, plus the host computer for pings

## What I built
1. Installed Wazuh all-in-one on Ubuntu Server
2. Installed Suricata on the lab interface and wrote two custom rules (ICMP and port scan)
3. Configured Wazuh to ingest Suricata's `eve.json`
4. Connected a Windows agent and installed Sysmon with a community config
5. Configured Wazuh to collect Windows Defender's event log

## Custom rules
```
alert icmp any any -> any any (msg:"LAB TEST - ICMP ping detected"; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"LAB TEST - possible port scan (SYN)"; flags:S; threshold: type both, track by_src, count 20, seconds 5; sid:1000002; rev:1;)
```

## Results
| Test | Tool | Result |
|---|---|---|
| Ping from host to VM | Suricata | Alert fired for request and reply |
| nmap scan from Kali | Suricata | "possible port scan (SYN)" alerts fired |
| Suricata events | Wazuh | Events visible in Threat Hunting |
| Windows agent | Wazuh | Agent `windows-lab` Active |
| Sysmon install | Wazuh | Sysmon-based alerts generated |
| EICAR test string | Defender / Wazuh | Defender did not block it in my setup (see findings) |

**Custom ICMP rule firing**
![Suricata ICMP alert](https://github.com/kamyalpraise/suricata-wazuh-detection-lab/blob/main/screenshots/Suricata-icmp-alert.png)

**Port scan from Kali detected**
![Suricata port scan alert](https://github.com/kamyalpraise/suricata-wazuh-detection-lab/blob/main/screenshots/suricata-port-scan.png)

**Suricata events received in Wazuh**
![Wazuh Suricata events](https://github.com/kamyalpraise/suricata-wazuh-detection-lab/blob/main/screenshots/wazuh-suricata-events.png)

**Windows agent connected**
![Agent active](https://github.com/kamyalpraise/suricata-wazuh-detection-lab/blob/main/screenshots/wazuh-agent-active.png)

**Sysmon alerts from the Windows machine**
![Sysmon alerts](https://github.com/kamyalpraise/suricata-wazuh-detection-lab/blob/main/screenshots/wazuh-sysmon-alerts.png)

## Findings
- **My ICMP rule is too broad.** It alerts on all ICMP, including routine IPv6 neighbour discovery between the VMs, so it generates noise. A better rule would match only echo requests, or only specific sources.
- **Benign alerts from my own setup.** After installing Sysmon, Wazuh raised level 9 alerts for PowerShell creating an executable in the Windows folder. This matched my own Sysmon installation, so it was a true event but not malicious. Alerts need triage and a baseline.
- **EICAR gap.** Defender did not block the EICAR test string in my setup. Wazuh was ingesting Defender's event log, but I could not tie those events to the test, so I've recorded it as an open item to investigate (real-time protection state, and file-integrity monitoring as an alternative detection).

## Problems I fixed
- **Wazuh dashboard install failed ("No space left on device").** The Ubuntu installer had allocated only about half of the 50 GB virtual disk. I extended the logical volume with `lvextend` and re-ran the installer.
- **Suricata timed out on start.** Loading rules was slow on the VM, so I raised `TimeoutStartSec` in a systemd override.
- **My first custom rule didn't load.** The rule file had to be in Suricata's rules folder and listed in `rule-files`.
- **Wazuh dashboard showed "No API available" after a restart.** `wazuh-modulesd` had stopped, and restarting the manager once the indexer was up fixed it.

## Limitations and next steps
- Suricata runs on the same VM as Wazuh, to keep the lab small
- Ubuntu 26.04 isn't on Wazuh's list of recommended systems, so the installer shows a warning
- Suricata's `eve.json` causes "too many fields" decoder errors in Wazuh; next I'll log only alerts to that file
- Next: Snort, tighter rules, file-integrity monitoring for EICAR, and mapping detections to MITRE ATT&CK

All activity was carried out in my own isolated lab.
