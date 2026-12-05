# SOC Detection Engineering Home Lab

Two virtualized labs built to practice blue-team detection engineering with Splunk Enterprise, Sysmon and Windows Security logs. I simulated attacks with Kali Linux, Metasploit and Atomic Red Team, then wrote and tuned 14 custom Splunk detections mapped to MITRE ATT&CK.

## Lab architecture
<!-- Add diagram: screenshots/lab-setup/architecture.png -->
![Lab architecture](screenshots/lab-setup/architecture.png)

| System | IP | Role |
|---|---|---|
| Splunk server | 192.168.10.10 | Splunk Enterprise, receives forwarded logs |
| Active Directory | 192.168.10.7 | Domain controller (`domain.test`), Universal Forwarder + Sysmon |
| Victim (Windows 10) | DHCP | Universal Forwarder, Sysmon, Atomic Red Team |
| Kali Linux (attacker) | 192.168.10.250 | Crowbar, Metasploit |

Network: 192.168.10.0/24 behind a virtual switch and router.

VirtualBox snapshots were used to reset both labs between tests.

## Detections
See [docs/mitre-mapping.md](docs/mitre-mapping.md) for the full table.

| # | Detection | Technique | Severity |
|---|---|---|---|
| 1 | [Office app spawning cmd/PowerShell](detections/sysmon/01_office_app_spawning_cmd_powershell.spl) | T1059.003, T1059.001 | High |
| 2 | [Unauthorized cmd.exe launched by non-standard parent](detections/sysmon/02_unauthorized_cmd_exe_launched_by_non_sta.spl) | T1059.003 | Medium |
| 3 | [PowerShell encoded command](detections/sysmon/03_powershell_encoded_command.spl) | T1059.001 | High |
| 4 | [PowerShell download cradle](detections/sysmon/04_powershell_download_cradle.spl) | T1059.001, T1105 | High |
| 5 | [Reconnaissance command burst](detections/sysmon/05_reconnaissance_command_burst.spl) | T1033, T1082, T1087 | Medium |
| 6 | [Local privilege/group discovery](detections/sysmon/06_local_privilege_group_discovery.spl) | T1069.001 | Medium |
| 7 | [LOLBin file download](detections/sysmon/07_lolbin_file_download.spl) | T1105 | High |
| 8 | [PowerShell/cmd spawned by rundll32 or mshta](detections/sysmon/08_powershell_cmd_spawned_by_rundll32_or_ms.spl) | T1218, T1059 | High |
| 9 | [Brute force](detections/windows-security/09_brute_force.spl) | T1110  | Medium |
| 10 | [Password spraying](detections/windows-security/10_password_spraying.spl) | T1110.003  | High |
| 11 | [Successful logon after multiple failures](detections/windows-security/11_successful_logon_after_multiple_failures.spl) | T1110 | High |
| 12 | [New domain account created](detections/windows-security/12_new_domain_account_created.spl) | T1136.002  | Medium |
| 13 | [User added to privileged group](detections/windows-security/13_user_added_to_privileged_group.spl) | T1098  | High |
| 14 | [Scheduled task created](detections/windows-security/14_scheduled_task_created.spl) | T1053.005  | Medium |

## AD & Atomic Red Team lab (rules 9-14)

**Environment:** Splunk Enterprise 10.x collecting Sysmon and Windows Security logs into `index=endpoint` (about 78k events: Sysmon, Security, System, Application). Domain `domain.test` with OUs for Finance, HR, IT and Marketing.

![Splunk data sources](screenshots/lab-setup/splunk-data-sources.png)
![Active Directory Users and Computers](screenshots/lab-setup/ad-users-and-ous.png)

### Brute force over RDP: T1110 (Event ID 4625)
Kali ran `crowbar -b rdp` with a password list against the Windows target; the target logged 43 failed network logons (Logon Type 3) from the Kali host. The detection groups failures by source and time window ([rule 9](detections/windows-security/09_brute_force.spl)).

![Crowbar RDP brute force](screenshots/attack-simulations/crowbar-rdp-bruteforce.png)
![4625 failed logons in Splunk](screenshots/alerts/4625-brute-force.png)

### Account creation: T1136 (Event ID 4720)
Ran Atomic Red Team `T1136.002` from PowerShell, then searched Splunk for Event ID 4720 to see who created which account ([rule 12](detections/windows-security/12_new_domain_account_created.spl)).

![Atomic Red Team T1136.002](screenshots/attack-simulations/atomic-t1136-002.png)
![4720 account created in Splunk](screenshots/alerts/4720-account-created.png)

### Privilege escalation: T1098 (Event ID 4732)
Detection of accounts added to a privileged group ([rule 13](detections/windows-security/13_user_added_to_privileged_group.spl)).

![4732 added to Administrators](screenshots/alerts/4732-admin-group-add.png)

## Sysmon detections (rules 1-8)
<!-- TODO: add screenshots of the Sysmon process-creation searches and the PowerShell/cmd test -->

## False positives and tuning
<!-- Write 3-4 real notes from your testing, e.g. thresholds you changed and why. -->

## What I learned
<!-- 3-4 honest bullets. -->

## How to reproduce
1. Install Sysmon with a standard config on the Windows 10 VM.
2. Forward Sysmon and Security logs to Splunk (indexes `sysmon`, `wineventlog`).
3. Save each `.spl` file in `detections/` as a Splunk alert.
4. Run the matching Atomic Red Team test and confirm the alert fires.
