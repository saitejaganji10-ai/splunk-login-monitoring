# Windows Login Monitoring with Splunk

A SIEM home lab that finds suspicious logons in Windows security logs, using Splunk searches, a dashboard and a scheduled alert.

> The logs are **simulated**. The company, people and addresses are invented, but the events use real Windows event IDs and layout. The log generator and the `win_login_monitoring` app were made with help from Claude, an AI assistant.

## Objective

- Collect Windows security logs in a SIEM.
- Find suspicious logons, and tell real attacks from false alarms.
- Build a dashboard and an alert that catch password guessing.

## Tools used

| Tool | Used for |
|---|---|
| Splunk Enterprise 10.9 (60-day trial) | Storing, searching and alerting on logs |
| Splunk Search Processing Language (SPL) | Investigating events |
| Windows security events | The log data |
| Python | Creating the simulated logs |
| PowerShell | Running the log generator and restarting Splunk |

**Windows event IDs used**

| Event ID | Meaning |
|---|---|
| 4624 | A logon worked |
| 4625 | A logon failed |
| 4720 | An account was created |
| 4732 | An account was added to a local group |
| 4740 | An account was locked out |

## Lab setup

1. Installed Splunk Enterprise on a Windows PC.
2. Installed the `win_login_monitoring` app from this repository through **Apps > Manage Apps > Install App From File**. The folder must first be compressed as a `.tar.gz` file.
3. The app created a week of simulated logs, about 4,000 events, and loaded them into an index called `wineventlog`.
4. Checked that the data had arrived:

```
index=wineventlog | stats count BY EventCode | sort -count
```

**Problem solved during setup:** the dashboard first showed 0 events. The logs had been created, but Splunk wasn't reading them. Splunk's internal log (`index=_internal`) showed a file path error, because the app used a `*` in a folder path in a way that failed on Windows. Pointing Splunk at the folder instead fixed it.

## Screenshots

**My dashboard:** accounts with the most failed logons, and password guessing by source

![My dashboard, with failed logons by account and a password guessing table](screenshots/my-dashboard.png)

**My alert:** the result after a new simulated attack

![Alert result showing 45 failed logons on the helpdesk account](screenshots/my-alert-result.png)

**Password spray:** one source failing on 30 accounts

![Search result showing one source failing on 30 accounts](screenshots/password-spray.png)

**New administrator created at night**

![Search result showing svc_update being created and an account added to Administrators](screenshots/new-admin.png)

**The app's dashboard,** showing the most severe of 13 findings

![Dashboard listing findings by severity](screenshots/app-dashboard.png)

## Investigation steps

**1. Find the accounts with the most failed logons**

```
index=wineventlog EventCode=4625 | stats count BY user | sort -count | head 10
```

`svc_report` was at the top, but it failed only twice an hour. It was a scheduled job with an expired password, not an attack.

**2. Look for fast password guessing**

```
index=wineventlog EventCode=4625 | bin _time span=10m | stats count BY _time src user | where count>=10
```

Three outside addresses were guessing passwords for `administrator`, `m.garcia` and `helpdesk`.

**3. Look for one source trying many accounts**

```
index=wineventlog EventCode=4625 | bin _time span=10m | stats dc(user) AS accounts BY _time src | where accounts>=8
```

A company PC, 10.10.20.27, had tried 30 accounts.

**4. Check whether that PC got into an account**

```
index=wineventlog src="10.10.20.27" user="k.patel" | table _time EventCode action user dest | sort _time
```

It got into `k.patel` and used the account on six servers.

**5. Look for new administrators**

```
index=wineventlog EventCode IN (4720, 4732) | table _time EventCode actor user member_sid Group_Name dest | sort _time
```

`it.admin1` created `svc_update` at 02:53 and made it an administrator 48 seconds later.

**6. Create and test an alert**

The search from step 2 runs every 5 minutes over the last 15 minutes. A new simulated attack set it off, and the result showed the attacker's address and the target account.

## Findings

| Finding | Severity | Evidence | MITRE ATT&CK |
|---|---|---|---|
| Brute force that worked | Critical | 198.51.100.23 failed 45 times on `helpdesk`, then logged on | T1110.001 |
| Stolen account used on many servers | Critical | `k.patel` used from 10.10.20.27 on 6 servers | T1078, T1021 |
| Hidden administrator | Critical | `svc_update` created and made an administrator at 02:53 | T1136, T1098 |
| Password spray | High | 10.10.20.27 failed on 30 accounts in 10 minutes | T1110.003 |
| Brute force that failed | High | 203.0.113.45 failed 140 times on `administrator` | T1110.001 |
| Brute force that locked an account | High | 198.51.100.77 failed 14 times on `m.garcia` | T1110.001 |
| False alarm | None | `d.chen` failed 5 times on their own PC, was locked out, then logged on normally | None |

**Main lesson:** the highest number of failures was not an attack. Where the failures come from, how fast they happen and what happens next matter more than the total.

## Recommendations

**Act now**

- Disable `helpdesk` and `k.patel`, and reset their passwords.
- Disconnect 10.10.20.27 and check it for malware.
- Check all six servers, including RDP01, for changes the attackers made.
- Disable `svc_update`, and confirm with the owner of `it.admin1` whether they created it.
- Block the three outside addresses.
- Ask `d.chen` to confirm the failed logons were theirs, then close the alert.

**Prevent it happening again**

- Don't allow Remote Desktop straight from the internet. Use a VPN instead.
- Require multi-factor authentication, especially for administrators and remote access.
- Apply an account lockout policy to local accounts as well as domain accounts.
- Update the expired password for `svc_report`, so it stops hiding real attacks.
- Alert whenever an account is added to an administrators group.

---

All the searches are in [detections.md](detections.md). The app has [its own guide](win_login_monitoring/README.md).
