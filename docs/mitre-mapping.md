# MITRE ATT&CK Mapping

| # | Detection | Technique | Data source | Severity |
|---|---|---|---|---|
| 1 | [Office app spawning cmd/PowerShell](detections/sysmon/01_office_app_spawning_cmd_powershell.spl) | T1059.003, T1059.001 | Sysmon Event ID 1 | High |
| 2 | [Unauthorized cmd.exe launched by non-standard parent](detections/sysmon/02_unauthorized_cmd_exe_launched_by_non_sta.spl) | T1059.003 | Sysmon Event ID 1 | Medium |
| 3 | [PowerShell encoded command](detections/sysmon/03_powershell_encoded_command.spl) | T1059.001 | Sysmon Event ID 1 | High |
| 4 | [PowerShell download cradle](detections/sysmon/04_powershell_download_cradle.spl) | T1059.001, T1105 | Sysmon Event ID 1 | High |
| 5 | [Reconnaissance command burst](detections/sysmon/05_reconnaissance_command_burst.spl) | T1033, T1082, T1087 | Sysmon Event ID 1 | Medium |
| 6 | [Local privilege/group discovery](detections/sysmon/06_local_privilege_group_discovery.spl) | T1069.001 | Sysmon Event ID 1 | Medium |
| 7 | [LOLBin file download](detections/sysmon/07_lolbin_file_download.spl) | T1105 | Sysmon Event ID 1 | High |
| 8 | [PowerShell/cmd spawned by rundll32 or mshta](detections/sysmon/08_powershell_cmd_spawned_by_rundll32_or_ms.spl) | T1218, T1059 | Sysmon Event ID 1 | High |
| 9 | [Brute force](detections/windows-security/09_brute_force.spl) | T1110  | Windows Security | Medium |
| 10 | [Password spraying](detections/windows-security/10_password_spraying.spl) | T1110.003  | Windows Security | High |
| 11 | [Successful logon after multiple failures](detections/windows-security/11_successful_logon_after_multiple_failures.spl) | T1110 | Windows Security | High |
| 12 | [New domain account created](detections/windows-security/12_new_domain_account_created.spl) | T1136.002  | Windows Security | Medium |
| 13 | [User added to privileged group](detections/windows-security/13_user_added_to_privileged_group.spl) | T1098  | Windows Security | High |
| 14 | [Scheduled task created](detections/windows-security/14_scheduled_task_created.spl) | T1053.005  | Windows Security | Medium |
