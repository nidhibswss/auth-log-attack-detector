import re
import csv
from datetime import datetime, timedelta
from collections import defaultdict
# Phase 2: Detection Engineering, with synthetic log generation completed and four detection rules implemented.


# \S+ -- Matches one or more non-whitespace characters
#  \w+ -- Matches one or more word characters (letters, digits, and underscores).
pattern = re.compile(r"(\S+ \S+) LOGIN (\w+) user=(\w+) ip=(\S+) reason=(\S+)")

# an empty list to store the extracted information.
events = []
with open("auth_v4.log") as f:
    for line in f:

        m = pattern.match(line) # Checks whether each line follows the pattern we defined.
        if m:
            ts_str, status, user, ip, reason = m.groups()
            events.append({
                "time": datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S"),
                "status": status,
                "user": user,
                "ip": ip,
                "reason": reason,
            })

print(f"Read {len(events)} events")



alerts = []   # one notebook where every alert gets saved


def raise_alert(name, severity, mitre, time, source_ip, target_user, details):
    alerts.append({
        "name": name,
        "severity": severity,
        "mitre": mitre,
        "time": time,
        "source_ip": source_ip,
        "target_user": target_user,
        "details": details,
        "status": "NEW"
    })


# ---------------------------------------------------------
# Detection 1: brute-force attack
# ---------------------------------------------------------

# RULE : atleast 5 failed login attempts within 60 seconds 
THRESHOLD = 5
WINDOW = timedelta(seconds=60)

# accounts where a compromise would do the most damage
PRIVILEGED = {"admin", "root", "security", "administration"}

# Group the failed logins by dict keys : (ip, user)
failures = defaultdict(list)

for e in events:
    if e["status"] == "FAILED":
        failures[(e["ip"], e["user"])].append(e["time"])

# Count the attempts within 60 seconds
for (ip, user), times in failures.items():
    for i in range(len(times)):
        count = 0
        for t in times[i:]:
            if t - times[i] > WINDOW:
                    break
            count += 1

        # If the count reaches five, Python prints an alert.
        if count >= THRESHOLD:
            if count >= 30:
                severity = "CRITICAL"
            elif count >= 15:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            # escalate when the targeted account is privileged
            if user.lower() in PRIVILEGED:
                severity = "CRITICAL"


            raise_alert("Brute force", severity, "T1110", times[i], ip, user,
                        f"{count} failed logins within 60s from {ip} on '{user}'")
            break

# ---------------------------------------------------------
# Detection 2: Password spraying
# ---------------------------------------------------------

SPRAY_USERS = 5   # how many different accounts count as suspicious

# Group failures by IP only because I want to investigate all failed attempts from the same IP, regardless which username was targeted.
fail_by_ip = defaultdict(list)

for e in events:
    if e["status"] == "FAILED":
        fail_by_ip[e["ip"]].append((e["time"], e["user"]))

# If the attempt is within 60 seconds, its username is added to the set.
for ip, items in fail_by_ip.items():
    for i in range(len(items)):
        users = set()
        
        for t, u in items[i:]:

            # Stop checking when 60 seconds have passed
                if t - items[i][0] > WINDOW:
                    break

                users.add(u)

        # trigger alert and counting how many usernames were found
        if len(users) >= SPRAY_USERS:
            if len(users) >= 15:
                severity = "CRITICAL"
            elif len(users) >= 7:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            raise_alert("Password spraying", severity, "T1110.003", items[i][0], ip, "Multiple users",
                        f"{len(users)} different accounts failed within 60s from {ip}")
            break

# ---------------------------------------------------------
# Detection 3: Account enumeration
# ---------------------------------------------------------

ENUM_THRESHOLD = 3                   # how many non-existent usernames count as suspicious
ENUM_WINDOW = timedelta(minutes=60)  # a longer window, because this attack is slow

# Group "no such user" failures by IP
invalid_by_ip = defaultdict(list)
for e in events:
    if e["status"] == "FAILED" and e["reason"] == "INVALID_USER":
        invalid_by_ip[e["ip"]].append((e["time"], e["user"]))

for ip, items in invalid_by_ip.items():
    # Use a set to count each unique username only once.
    for i in range(len(items)):
        users = set()
        for t, u in items[i:]:
            if t - items[i][0] > ENUM_WINDOW:
                break
            users.add(u)

        # trigger an alert if more than3 non-existent users used
        if len(users) >= ENUM_THRESHOLD:
            if len(users) >= 8:
                severity = "HIGH"
            elif len(users) >= 4:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            raise_alert("Account enumeration", severity, "T1087", items[i][0], ip, "multiple usernames",
                        f"{len(users)} non-existent usernames probed within 60 min from {ip}")
            break




print("\n=== ALERTS ===")
for a in sorted(alerts, key=lambda a: a["time"]):
    print(f"[{a['severity']}] {a['name']} ({a['mitre']}) at {a['time']:%H:%M:%S} - {a['details']}")



# ---------------------------------------------------------
# EXPORT ALERTS TO CSV
# ---------------------------------------------------------
fieldnames = [
    "Alert ID",
    "Time",
    "Detection",
    "Severity",
    "Source IP",
    "Target User",
    "MITRE ATT&CK",
    "Status"
]

with open("alerts.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()

    sorted_alerts = sorted(alerts, key=lambda a: a["time"])

    for i, a in enumerate(sorted_alerts, start=1):
         writer.writerow({
            "Alert ID": f"A{i:03d}",
            "Time": a["time"].strftime("%H:%M:%S"),
            "Detection": a["name"],
            "Severity": a["severity"],
            "Source IP": a["source_ip"],
            "Target User": a["target_user"],
            "MITRE ATT&CK": a["mitre"],
            "Status": a["status"]
        })

    

print(f"\nSaved {len(alerts)} alerts to alerts.csv")