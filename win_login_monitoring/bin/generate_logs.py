#!/usr/bin/env python3
"""Write simulated Windows Security events in the classic Splunk WinEventLog text format.

  generate_logs.py --first-run      history plus a recent attack, once only (used by inputs.conf)
  generate_logs.py --attack         one fresh brute-force attack, for testing alerts
  generate_logs.py --out DIR        write somewhere other than $SPLUNK_HOME/var/log/win_login_lab

All people, machines and addresses are invented. "External" addresses come from
the ranges reserved for documentation (198.51.100.0/24 and 203.0.113.0/24).
"""
import argparse
import csv
import os
import random
import sys
from datetime import datetime, timedelta

DOMAIN = "LABCORP"
FQDN = "labcorp.local"
DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"
STAFF = ("a.khan b.lopez c.wright d.chen e.rossi f.mbeki g.silva h.tanaka i.novak j.adams k.patel l.brown "
         "m.garcia n.ali o.jensen p.kumar q.nguyen r.scott s.meyer t.evans u.sato v.reddy w.clark x.li "
         "y.cohen z.ahmed a.moore b.singh c.dubois d.okafor").split()
ADMINS = ["it.admin1", "it.admin2"]
SERVERS = {"DC01": "10.10.0.10", "FS01": "10.10.0.20", "APP01": "10.10.0.30",
           "SQL01": "10.10.0.40", "WEB01": "10.10.0.50", "RDP01": "10.10.0.60"}
USERS = STAFF + ADMINS + ["svc_backup", "svc_report"]
SIDS = {u: "%s-%d" % (DOMAIN_SID, 1101 + i) for i, u in enumerate(USERS)}
WORKSTATION = {u: ("WS-%03d" % (i + 1), "10.10.20.%d" % (i + 11)) for i, u in enumerate(STAFF + ADMINS)}

BAD_PASSWORD = ("0xC000006D", "0xC000006A", "Unknown user name or bad password.")
NO_SUCH_USER = ("0xC000006D", "0xC0000064", "Unknown user name or bad password.")
LOCKED_OUT = ("0xC0000234", "0x0", "Account locked out.")
EXPIRED = ("0xC000006E", "0xC0000071", "The specified account's password has expired.")


def subject(sid="S-1-0-0", name="-", domain="-", logon_id="0x0"):
    return ("Subject:\n\tSecurity ID:\t\t%s\n\tAccount Name:\t\t%s\n\tAccount Domain:\t\t%s\n\tLogon ID:\t\t%s\n"
            % (sid, name, domain, logon_id))


class Log:
    def __init__(self, rng, now):
        self.rng, self.now, self.events, self.record = rng, now, [], 480000

    def add(self, when, host, code, category, message, ok=True):
        if when <= self.now:
            self.events.append((when, host, code, category, message, ok))

    def logon_id(self):
        return "0x%X" % self.rng.randint(0x100000, 0xFFFFFFF)

    def success(self, when, host, user, kind, ip="-", station="-", domain=DOMAIN):
        lid = self.logon_id()
        sid = SIDS.get(user, DOMAIN_SID + "-1901")
        package = "Kerberos" if kind == 3 else "Negotiate"
        process = {3: "Kerberos", 5: "Advapi"}.get(kind, "User32")
        self.add(when, host, 4624, "Logon",
                 "An account was successfully logged on.\n\n"
                 + subject("S-1-5-18", host + "$", DOMAIN, "0x3E7")
                 + "\nLogon Information:\n\tLogon Type:\t\t%d\n\tRestricted Admin Mode:\t-\n\tVirtual Account:\t\tNo\n"
                   "\tElevated Token:\t\t%s\n" % (kind, "Yes" if user in ADMINS else "No")
                 + "\nImpersonation Level:\t\tImpersonation\n"
                 + "\nNew Logon:\n\tSecurity ID:\t\t%s\n\tAccount Name:\t\t%s\n\tAccount Domain:\t\t%s\n\tLogon ID:\t\t%s\n"
                   "\tLinked Logon ID:\t\t0x0\n\tNetwork Account Name:\t-\n\tNetwork Account Domain:\t-\n" % (sid, user, domain, lid)
                 + "\nNetwork Information:\n\tWorkstation Name:\t%s\n\tSource Network Address:\t%s\n\tSource Port:\t\t%s\n"
                   % (station, ip, self.rng.randint(49152, 65535) if ip != "-" else "-")
                 + "\nDetailed Authentication Information:\n\tLogon Process:\t\t%s\n\tAuthentication Package:\t%s\n" % (process, package))
        if user in ADMINS:
            self.add(when, host, 4672, "Special Logon",
                     "Special privileges assigned to new logon.\n\n" + subject(sid, user, domain, lid)
                     + "\nPrivileges:\t\tSeSecurityPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeDebugPrivilege\n")

    def failure(self, when, host, user, kind, ip="-", station="-", why=BAD_PASSWORD, domain=DOMAIN):
        self.add(when, host, 4625, "Logon" if why is not LOCKED_OUT else "Account Lockout",
                 "An account failed to log on.\n\n" + subject()
                 + "\nLogon Type:\t\t\t%d\n" % kind
                 + "\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\t%s\n\tAccount Domain:\t\t%s\n" % (user, domain)
                 + "\nFailure Information:\n\tFailure Reason:\t\t%s\n\tStatus:\t\t\t%s\n\tSub Status:\t\t%s\n" % (why[2], why[0], why[1])
                 + "\nNetwork Information:\n\tWorkstation Name:\t%s\n\tSource Network Address:\t%s\n\tSource Port:\t\t%s\n"
                   % (station, ip, self.rng.randint(49152, 65535) if ip != "-" else "-")
                 + "\nDetailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM\n", ok=False)

    def lockout(self, when, user, caller):
        self.add(when, "DC01", 4740, "User Account Management",
                 "A user account was locked out.\n\n" + subject("S-1-5-18", "DC01$", DOMAIN, "0x3E7")
                 + "\nAccount That Was Locked Out:\n\tSecurity ID:\t\t%s\n\tAccount Name:\t\t%s\n" % (SIDS[user], user)
                 + "\nAdditional Information:\n\tCaller Computer Name:\t%s\n" % caller)

    def new_admin(self, when, host, actor, user):
        sid, lid = DOMAIN_SID + "-1950", self.logon_id()
        self.add(when, host, 4720, "User Account Management",
                 "A user account was created.\n\n" + subject(SIDS[actor], actor, DOMAIN, lid)
                 + "\nNew Account:\n\tSecurity ID:\t\t%s\n\tAccount Name:\t\t%s\n\tAccount Domain:\t\t%s\n" % (sid, user, host))
        # Windows really does leave the member's name as "-" here, so the SID has to link the two events.
        self.add(when + timedelta(seconds=48), host, 4732, "Security Group Management",
                 "A member was added to a security-enabled local group.\n\n" + subject(SIDS[actor], actor, DOMAIN, lid)
                 + "\nMember:\n\tSecurity ID:\t\t%s\n\tAccount Name:\t\t-\n" % sid
                 + "\nGroup:\n\tSecurity ID:\t\tS-1-5-32-544\n\tGroup Name:\t\tAdministrators\n\tGroup Domain:\t\tBuiltin\n")

    def write(self, path):
        self.events.sort(key=lambda e: e[0])
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            for when, host, code, category, message, ok in self.events:
                self.record += 1
                f.write("%s\nLogName=Security\nEventCode=%d\nEventType=0\nComputerName=%s.%s\n"
                        "SourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=%d\n"
                        "Keywords=%s\nTaskCategory=%s\nOpCode=Info\nMessage=%s\n"
                        % (when.strftime("%m/%d/%Y %I:%M:%S %p"), code, host, FQDN, self.record,
                           "Audit Success" if ok else "Audit Failure", category, message))
        os.replace(tmp, path)  # Splunk only ever sees the finished file


def normal_activity(log, days):
    rng = log.rng
    midnight = log.now.replace(hour=0, minute=0, second=0, microsecond=0)
    for back in range(days, -1, -1):
        day = midnight - timedelta(days=back)
        at = lambda hour, spread: day + timedelta(hours=hour, seconds=rng.randint(0, int(spread * 3600)))
        # Nightly backup reaches every server in a few minutes: harmless, but looks like lateral movement.
        for i, server in enumerate(SERVERS):
            log.success(day + timedelta(hours=1, minutes=30 + i), server, "svc_backup", 3, "10.10.0.30", "APP01")
        # A report job with an expired password fails twice an hour, all week.
        for half_hour in range(48):
            log.failure(day + timedelta(minutes=30 * half_hour + 7), "SQL01", "svc_report", 3, "10.10.0.30", "APP01", EXPIRED)
        if day.weekday() >= 5:
            continue
        for user in STAFF + ADMINS:
            if rng.random() < 0.08:
                continue  # day off
            station, ip = WORKSTATION[user]
            start = at(8, 1.5)
            for n in range(rng.choice([0, 0, 0, 0, 1, 1, 2])):  # mistyped password
                log.failure(start - timedelta(seconds=15 * (n + 1)), station, user, 2, "127.0.0.1", station)
            log.success(start, station, user, 2, "127.0.0.1", station)
            for _ in range(rng.randint(3, 7)):  # screen unlocks
                log.success(at(10, 7), station, user, 7, "127.0.0.1", station)
            for _ in range(rng.randint(6, 14)):  # file shares and domain controller
                log.success(at(9.6, 8), rng.choice(["DC01", "FS01", "FS01", "APP01"]), user, 3, ip, station)
        for admin in ADMINS:
            for _ in range(3):
                log.success(at(10, 6), rng.choice(list(SERVERS)), admin, 10, WORKSTATION[admin][1], WORKSTATION[admin][0])


def recent_attack(log, end, ip="198.51.100.23"):
    """Password guessing over RDP against a local account that has no lockout policy, until one works."""
    when = end - timedelta(minutes=8)
    for _ in range(45):
        log.failure(when, "RDP01", "helpdesk", 10, ip, "KALI", domain="RDP01")
        when += timedelta(seconds=log.rng.randint(5, 11))
    log.success(end, "RDP01", "helpdesk", 10, ip, "KALI", domain="RDP01")
    return [("Brute force", "helpdesk", ip), ("Success after failures", "helpdesk", ip),
            ("RDP logon from internet", "helpdesk", ip)]


def past_attacks(log):
    rng = log.rng
    midnight = log.now.replace(hour=0, minute=0, second=0, microsecond=0)
    at = lambda back, h, m: midnight - timedelta(days=back) + timedelta(hours=h, minutes=m)
    planted = []

    when = at(6, 3, 12)  # internet host guesses one account
    for _ in range(140):
        log.failure(when, "RDP01", "administrator", 10, "203.0.113.45", "-", domain="RDP01")
        when += timedelta(seconds=rng.randint(3, 7))
    planted.append(("Brute force", "administrator", "203.0.113.45"))

    station, ip = "WS-017", WORKSTATION["q.nguyen"][1]  # infected PC tries one password on everybody
    when = at(4, 10, 20)
    for user in rng.sample([u for u in STAFF if u != "k.patel"], 26) + ["admin", "test", "guest1", "scanner"]:
        log.failure(when, "DC01", user, 3, ip, station, BAD_PASSWORD if user in SIDS else NO_SUCH_USER)
        when += timedelta(seconds=rng.randint(8, 14))
    log.success(when, "DC01", "k.patel", 3, ip, station)
    planted += [("Password spray", "(many)", ip), ("Success after failures", "k.patel", ip)]
    for i, server in enumerate(SERVERS):  # then uses the account it cracked on every server
        log.success(at(4, 10, 41) + timedelta(seconds=50 * i), server, "k.patel", 3, ip, station)
    planted.append(("One account on many hosts", "k.patel", ip))

    when = at(3, 14, 5)  # guessing that trips the lockout policy
    for n in range(14):
        log.failure(when, "WEB01", "m.garcia", 3, "198.51.100.77", "-", BAD_PASSWORD if n < 5 else LOCKED_OUT)
        if n == 4:
            log.lockout(when + timedelta(seconds=1), "m.garcia", "WEB01")
        when += timedelta(seconds=rng.randint(8, 15))
    planted += [("Brute force", "m.garcia", "198.51.100.77"), ("Account lockout", "m.garcia", "WEB01")]

    # Harmless: someone forgets a new password, gets locked out, and IT unlocks them. It still raises two findings.
    log.events = [e for e in log.events
                  if not ("\td.chen\n" in e[4] and at(1, 12, 30) <= e[0] < at(1, 14, 0))]
    for n in range(5):
        log.failure(at(1, 13, 2) + timedelta(seconds=25 * n), "WS-004", "d.chen", 7, "127.0.0.1", "WS-004")
    log.lockout(at(1, 13, 4), "d.chen", "WS-004")
    log.success(at(1, 13, 21), "WS-004", "d.chen", 7, "127.0.0.1", "WS-004")
    planted += [("Account lockout", "d.chen", "WS-004"), ("Success after failures", "d.chen", "WS-004")]

    log.success(at(2, 2, 47), "APP01", "it.admin1", 10, "10.10.20.24", "WS-014")  # admin at 2:47 AM, hides a new admin
    log.new_admin(at(2, 2, 53), "APP01", "it.admin1", "svc_update")
    planted += [("Admin logon out of hours", "it.admin1", "10.10.20.24"), ("New account made admin", "svc_update", "it.admin1")]
    return planted


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--first-run", action="store_true")
    p.add_argument("--attack", action="store_true")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out")
    p.add_argument("--now", help="pretend the time is YYYY-MM-DDTHH:MM:SS")
    a = p.parse_args()
    if a.days < 6:
        p.error("--days must be at least 6, because the oldest simulated attack is 6 days back")
    home = os.environ.get("SPLUNK_HOME")
    if not a.out and not home:
        p.error("SPLUNK_HOME is not set, so give --out DIR")
    out = a.out or os.path.join(home, "var", "log", "win_login_lab")
    os.makedirs(out, exist_ok=True)
    now = datetime.fromisoformat(a.now) if a.now else datetime.now().replace(microsecond=0)

    if a.attack:
        log = Log(random.Random(), now)
        # A new address each time, so alert throttling does not hide a repeat test.
        recent_attack(log, now, "198.51.100.%d" % log.rng.randint(100, 250))
        path = os.path.join(out, "attack_%s.log" % now.strftime("%Y%m%d_%H%M%S"))
        log.write(path)
        print("Wrote %d events to %s" % (len(log.events), path), file=sys.stderr)
        return

    path = os.path.join(out, "windows_security_sample.log")
    if a.first_run and os.path.exists(path):
        return
    log = Log(random.Random(a.seed), now)
    normal_activity(log, a.days)
    planted = past_attacks(log) + recent_attack(log, now - timedelta(minutes=2))
    with open(os.path.join(out, "planted_attacks.csv"), "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows([("detection", "user", "src")] + planted)
    log.write(path)
    print("Wrote %d events to %s" % (len(log.events), path), file=sys.stderr)


if __name__ == "__main__":
    main()
