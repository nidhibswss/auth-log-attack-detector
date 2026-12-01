
#Phase 1: Synthetic Log Generation
# Import Python's random module to generate random values
import random

# Import datetime to create timestamps and timedelta to add time intervals
from datetime import datetime, timedelta


# Initialize random number generator with starting value 42
random.seed(42) 

# Initialize an empty list to store all generated login events.
logs = []

# Define the base date and time for all generated login events.
# November 25, 2026, at midnight. (00:00:00)
base = datetime(2026, 11, 25, 0, 0, 0)

# Define a reusable function to create and store a login event.
# Parameters:
#   timestamp  = timestamp of the login event
#   status = login result (SUCCESS or FAILED)
#   user   = username attempting to log in
#   ip     = IP address associated with the login attempt
# reason   = reason "invalid_user" / "invalid_password"

def add(timestamp, status, user, ip,reason="N/A"):
     logs.append((
        timestamp,
        f"{timestamp:%Y-%m-%d %H:%M:%S} LOGIN {status} "
        f"user={user} ip={ip} reason={reason}"
    ))

# ---------------------------------------------------------
# NORMAL LOGIN ACTIVITY
# ---------------------------------------------------------

# Generate 400 simulated normal login events.
for i in range(400):

    timestamp = base + timedelta(hours=random.randint(9, 17), # generate random timestamp between 9am to 5pm (17)
                          minutes=random.randint(0, 59), # generate random minute from 0 to 59
                          seconds=random.randint(0, 59))

    user = random.choice(["Raye", "Justin", "Alice", "Sarah","administration"]) # randomly pick employees 

    # generate an internal IP address
    ip = f"10.0.0.{random.randint(2, 30)}"


    # Using random.random() to generate a decimal between 0.0 to 1.0
    # If the value is below 0.04 (4% probability for fail, 96% probability for succedd)
    status = "FAILED" if random.random() < 0.04 else "SUCCESS"


    # Store the generated details to the add() function which formats the events and appends it to logs.
    add(timestamp, status, user, ip)


#------- 5 possible attacks into the system ------#
'''
Our SIEM system needs to idenitfy suspicious behavior,
 so we deliberately introduce 4 different cyber threat scenerios into our log dataset. 
1. Brute Force attack -  a cyberattack where a cyber attacker repeatedly guessing passwords for 1 account
2. Password spraying -  a cyberattack where a cyber attacker tests a small number of commonly used passwords across many different user accounts 
3. Account enumuration - 
4. Login from a new IP address - 
5. Distributed brute-force attack - 

'''
# ---------------------------------------------------------
# ATTACK 1: BRUTE FORCE ATTACK
# ---------------------------------------------------------

start = base + timedelta(hours=9, minutes=5)  #the  attack starts (9:05) after the base time (midnight)

for i in range(40): # 40 attempts 
    add(start + timedelta(seconds=i * 3), "FAILED", "admin", "203.0.113.50") # Each failed attempts targetting admin happen 3 seconds after previous one


# ---------------------------------------------------------
# ATTACK 2: PASSWORD SPRAYING 
# ---------------------------------------------------------

start = base + timedelta(hours=12, minutes=20) #the attack starts (12:20) after the base time (midnight)

for i in range(15): # 15 attempts
    add(start + timedelta(seconds=i * 10), "FAILED", f"user{i}", "198.51.100.23")


# ---------------------------------------------------------
# ATTACK 3: ACCOUNT ENUMERATION
# ---------------------------------------------------------

start = base + timedelta(hours=13, minutes=10) #the attack starts (13:10) after the base time (midnight)

# List of usernames being tested and their simulated responses.
accounts = [
    ("Raye", "INVALID_PASSWORD"),
    ("admin", "INVALID_USER"),
    ("Justin", "INVALID_PASSWORD"),
    ("Paul", "INVALID_USER"),
    ("Alice", "INVALID_PASSWORD"),
    ("John", "INVALID_USER"),
    ("Sarah", "INVALID_PASSWORD"),
    ("security", "INVALID_USER")
]

for user, reason in accounts:
    timestamp = start + timedelta(
        minutes=random.randint(0, 40),
        seconds=random.randint(0, 59)
    )

    add(timestamp, "FAILED", user, "192.0.2.50", reason)



#  ***---- EXTRA ATTACK SCENERIOS ( with helper functions) ----****
# ---------------------------------------------------------
# EXTRA ATTACK SCENARIOS (to exercise every severity level)
# ---------------------------------------------------------
def brute(hour, minute, user, ip, attempts, gap):
    start = base + timedelta(hours=hour, minutes=minute)
    for i in range(attempts):
        add(start + timedelta(seconds=i * gap), "FAILED", user, ip, "INVALID_PASSWORD")

def spray(hour, minute, prefix, ip, accounts, gap):
    start = base + timedelta(hours=hour, minutes=minute)
    for i in range(accounts):
        add(start + timedelta(seconds=i * gap), "FAILED", f"{prefix}{i}", ip, "INVALID_PASSWORD")

def enum_probe(hour, minute, names, ip, gap_minutes):
    start = base + timedelta(hours=hour, minutes=minute)
    for i, name in enumerate(names):
        add(start + timedelta(minutes=i * gap_minutes), "FAILED", name, ip, "INVALID_USER")

# CRITICAL
brute(10, 40, "root", "203.0.113.88", 12, 4)        # privileged account

# HIGH
brute(11, 15, "Justin", "203.0.113.120", 20, 2)     # 20 failures in the window
enum_probe(16, 0, ["backup", "oracle", "postgres", "jenkins",
                   "ftpuser", "test", "guest", "support"], "192.0.2.80", 3)

# MEDIUM
brute(14, 20, "Sarah", "203.0.113.140", 8, 5)       # 8 failures
spray(9, 40, "acct", "198.51.100.99", 5, 10)        # 5 accounts

# LOW
enum_probe(10, 10, ["mike", "david", "lisa"], "192.0.2.101", 5)
enum_probe(13, 45, ["tom", "anna", "kevin"], "192.0.2.102", 5)
enum_probe(16, 45, ["nick", "olga", "peter"], "192.0.2.103", 5)


# ---------------------------------------------------------
# SORT ALL GENERATED LOGIN EVENTS
# ---------------------------------------------------------

logs.sort()
with open("auth_v4.log", "w") as f:
    for _, line in logs:
        f.write(line + "\n")

print(f"Created auth.log (version 4) with {len(logs)} lines")