# SOC Detection Engineering Home Lab

I built a small Active Directory lab to learn how attacks show up in logs, and how to write Splunk searches that catch them. I attacked it from Kali Linux with Metasploit, Crowbar and Atomic Red Team, then wrote 14 detections mapped to MITRE ATT&CK.

## The lab
![Lab architecture](screenshots/lab-setup/architecture.png)

| System | IP | Role |
|---|---|---|
| Splunk server | 192.168.10.10 | Receives and indexes the logs |
| Active Directory | 192.168.10.7 | Domain controller (`domain.test`) with Sysmon and a Universal Forwarder |
| Victim (Windows 10) | DHCP | Sysmon, Universal Forwarder, Atomic Red Team |
| Kali Linux | 192.168.10.250 | Attacker |

Everything runs in VirtualBox on an isolated network, and I used snapshots to reset the lab between tests. Sysmon and Windows Security logs go to `index=endpoint` in Splunk.

![Splunk data sources](screenshots/lab-setup/splunk-data-sources.png)
![Active Directory Users and Computers](screenshots/lab-setup/ad-users-and-ous.png)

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

## What I tested
### Brute force over RDP (T1110, Event ID 4625)
I ran `crowbar -b rdp` from Kali against the Windows target. Splunk showed 43 failed network logons (Logon Type 3) from the Kali IP, which [rule 9](detections/windows-security/09_brute_force.spl) groups by source and time window.

![Crowbar RDP brute force](screenshots/attack-simulations/crowbar-rdp-bruteforce.png)
![4625 failed logons in Splunk](screenshots/alerts/4625-brute-force.png)

### Account creation (T1136, Event ID 4720)
I ran Atomic Red Team `T1136.002`, then searched for Event ID 4720 to see who created which account ([rule 12](detections/windows-security/12_new_domain_account_created.spl)).

![Atomic Red Team T1136.002](screenshots/attack-simulations/atomic-t1136-002.png)
![4720 account created in Splunk](screenshots/alerts/4720-account-created.png)

### Adding a user to Administrators (T1098, Event ID 4732)
[Rule 13](detections/windows-security/13_user_added_to_privileged_group.spl) catches accounts added to privileged groups.

![4732 added to Administrators](screenshots/alerts/4732-admin-group-add.png)

### Sysmon process detections (rules 1-8)
These use Sysmon Event ID 1, which logs the process, its parent, the command line and the user. Most of them look for a suspicious parent/child pair or command line.

| # | Detection | MITRE | How I tested it | What to look for in Splunk |
|---|---|---|---|---|
| 1 | [Office app spawning cmd/PowerShell](detections/sysmon/01_office_app_spawning_cmd_powershell.spl) | T1059.003, T1059.001 | Macro-enabled test document or Atomic test that launches a shell from Word/Excel | ParentImage `winword.exe`, Image `powershell.exe` |
| 2 | [cmd.exe from a non-standard parent](detections/sysmon/02_unauthorized_cmd_exe_launched_by_non_sta.spl) | T1059.003 | `wmic process call create "cmd.exe /c whoami"` | ParentImage `WmiPrvSE.exe` |
| 3 | [Encoded PowerShell](detections/sysmon/03_powershell_encoded_command.spl) | T1059.001 | `$c=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('whoami')); powershell -enc $c` | CommandLine contains `-enc` |
| 4 | [PowerShell download cradle](detections/sysmon/04_powershell_download_cradle.spl) | T1059.001, T1105 | `powershell -c "(New-Object Net.WebClient).DownloadString('http://192.168.10.250/test.txt')"` with `python3 -m http.server 80` on Kali | CommandLine contains `DownloadString` |
| 5 | [Recon command burst](detections/sysmon/05_reconnaissance_command_burst.spl) | T1033, T1082, T1087 | Run `whoami`, `systeminfo`, `ipconfig /all`, `net user`, `nltest /dclist:domain.test` within 5 minutes | 3+ distinct tools per host |
| 6 | [Privilege/group discovery](detections/sysmon/06_local_privilege_group_discovery.spl) | T1069.001 | `whoami /priv` and `net localgroup administrators` | CommandLine matches |
| 7 | [LOLBin file download](detections/sysmon/07_lolbin_file_download.spl) | T1105 | `certutil -urlcache -split -f http://192.168.10.250/test.txt C:\Windows\Temp\t.txt` | Image `certutil.exe`, `urlcache` |
| 8 | [Shell spawned by rundll32/mshta](detections/sysmon/08_powershell_cmd_spawned_by_rundll32_or_ms.spl) | T1218, T1059 | `mshta vbscript:Execute("CreateObject(""Wscript.Shell"").Run ""cmd /c whoami"":close")` | ParentImage `mshta.exe` |


## False positives
Most of my rules would also fire on normal admin work, so each one needs tuning to its environment.
- **Process rules (1-8):** admin scripts, installers and update tools use PowerShell, `certutil` and `net` too. I'd exclude known accounts, hosts and parent processes, one at a time, instead of loosening the rule.
- **Logon rules (9-11):** mistyped passwords and old service-account credentials cause failures. Thresholds (I used 10 failures in 5 minutes) and excluding known service accounts help.
- **Account and task rules (12-14):** normal onboarding and software updates trigger these. Alerting on odd hours, non-admin creators or unknown publishers cuts the noise.

## What I learned
I learned how logs actually get into a SIEM: Sysmon and Windows Security create the events, the Universal Forwarder sends them to Splunk, and Splunk turns them into fields I can search. Once the data was flowing, I could see how each attack leaves its own trail. PowerShell and recon commands appear in Sysmon process logs, brute force appears as a burst of failed logons (4625) from one IP, and new accounts or admin group changes appear as 4720 and 4732. The biggest lesson was that a detection is only as good as the logs behind it, so audit settings and field handling matter as much as the search itself.

## How to reproduce
1. Install Sysmon on the Windows hosts with a standard config (SwiftOnSecurity or Olaf Hartong's).
2. Install the Splunk Universal Forwarder and send the Sysmon and Security logs to `index=endpoint`.
3. Turn on the audit policies the rules need (logon failures, account management, group management, scheduled tasks).
4. Save each `.spl` file in `detections/` as an alert (every 5 minutes, trigger when results > 0).
5. Run the matching test, e.g. `Invoke-AtomicTest T1136.002` or `crowbar -b rdp`.
