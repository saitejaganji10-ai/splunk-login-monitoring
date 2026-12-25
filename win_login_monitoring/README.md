# Windows login monitoring for Splunk

This Splunk app loads a week of Windows security logs, finds suspicious logons, and shows them on a dashboard and as alerts. It was built and tested on Splunk Enterprise 10.9 on Linux. The sample logs, dashboard and alerts also work on Windows. Collecting real Windows logs has not been tested.

The logs are simulated. The people, machines and addresses are invented, but the events use the same text layout and event IDs as a real Windows Security log.

## Install

1. In Splunk Web, open **Apps > Manage Apps > Install app from file** and choose `win_login_monitoring.tar.gz`.
2. Restart Splunk when it asks.
3. Open **Windows Login Monitoring**. The sample logs load within about a minute, dated so that the week ends when you install.

A new Splunk Enterprise install runs on a 60-day trial. After that, Splunk Free still runs the searches and dashboard, but [it does not run alerts](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free).

## What it detects

| Finding | Severity | Rule | Events used | MITRE ATT&CK |
|---|---|---|---|---|
| Success after failures | Critical | A logon works within 30 minutes of 5 failures on that account, or of a spray, from the same source | 4625, 4771, 4768, 4624 | T1110, T1078 |
| New account made admin | Critical | An account is created and added to Administrators within an hour | 4720, 4732 | T1136, T1098 |
| Brute force | High | 10 failures for one account from one source in 10 minutes | 4625, 4771, 4768 | T1110.001 |
| Password spray | High | One source fails on 8 different accounts in 10 minutes | 4625, 4771, 4768 | T1110.003 |
| RDP logon from internet | High | A Remote Desktop logon from a public address | 4624 type 10 | T1133 |
| One account on many hosts | High | One account reaches 5 machines in 10 minutes | 4624 type 3 | T1021 |
| Account lockout | Medium | Any lockout | 4740 | T1110 |
| Admin logon out of hours | Medium | An admin logs on before 7 AM, after 8 PM or at a weekend | 4624 types 2 and 10 | T1078 |

Each alert runs every 5 minutes and appears in **Activity > Triggered Alerts**. The same account and source will not alert again for an hour.

## The story in the sample data

- **6 days ago, 3:12 AM:** 203.0.113.45 guesses the `administrator` password on RDP01 140 times and fails.
- **4 days ago, 10:20 AM:** a staff PC (10.10.20.27) tries one password on 30 accounts, gets into `k.patel`, then uses that account on all six servers.
- **3 days ago, 2:05 PM:** 198.51.100.77 guesses `m.garcia`'s password until the account locks.
- **2 days ago, 2:47 AM:** `it.admin1` logs on to APP01, creates `svc_update` and makes it an administrator.
- **Just before install:** 198.51.100.23 guesses the `helpdesk` password over Remote Desktop and gets in.

Some activity only looks bad:

- `d.chen` forgets a new password, is locked out and is let back in. This raises two findings that you should be able to dismiss.
- `svc_report` fails twice an hour because its password expired. It has the most failures of any account, but it is too slow to count as brute force.
- `svc_backup` reaches every server each night. It is ignored because it is listed in `known_service_accounts.csv`.
- If the spray falls on a weekday, the PC's owner, `q.nguyen`, can also show up under "Success after failures" for using their own PC.

## Try the alerts

Run this on the Splunk machine to add a new attack, then wait up to 5 minutes:

    $SPLUNK_HOME/bin/splunk cmd python3 $SPLUNK_HOME/etc/apps/win_login_monitoring/bin/generate_logs.py --attack

## Change it

- **Thresholds:** edit the `rule_...` macros in **Settings > Advanced search > Search macros**. The dashboard and alerts both use them.
- **Admin accounts and known jobs:** edit `admin_accounts.csv` and `known_service_accounts.csv` in the app's `lookups` folder.
- **Email:** set up a mail server under **Settings > Server settings > Email settings**, then add **Send email** to each alert.
- **Real logs:** on a Windows machine running Splunk, create `local/inputs.conf` in the app folder with `[WinEventLog://Security]` and `disabled = 0`, then restart Splunk. Splunk 10.2 and later runs as a low-privilege account that may not be able to read the Security log. If no events arrive, run the Splunkd service as Local System.

## Before using it on a real network

The thresholds were chosen with this sample data in mind, so expect to tune them. Slow attacks that stay under the limits, or that switch address often, will not be found. New admins are only spotted in the local Administrators group, not in Domain Admins (event 4728).
