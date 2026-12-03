# Authentication Log Attack Detector

A Python-based mini SIEM project that analyses authentication logs, detects suspicious login behaviour, and presents security alerts through an interactive SOC monitoring dashboard.

**Developed by Nidhi Biswas**

---

## Overview

The Authentication Log Attack Detector simulates a basic Security Operations Centre (SOC) monitoring workflow.

The project generates synthetic authentication logs containing normal employee login activity and simulated attack scenarios. A Python detection engine parses the logs, identifies suspicious patterns, assigns severity levels, and maps detected activity to the MITRE ATT&CK framework.

The resulting alerts are exported to a CSV file and displayed through an interactive Streamlit dashboard for security monitoring and review.

## Project Workflow

The project consists of three independent stages:

```text
generate_logs.py
       |
       v
  auth_v4.log
       |
       v
    detect.py
       |
       v
   alerts.csv
       |
       v
  dashboard.py
       |
       v
 Streamlit Dashboard
```

| Stage | File | Description |
|---|---|---|
| Generate | `generate_logs.py` | Generates synthetic authentication logs with normal activity and simulated attacks. |
| Detect | `detect.py` | Parses log entries, applies detection rules, assigns severity, and exports alerts. |
| Visualize | `dashboard.py` | Displays security alerts and monitoring visualizations through Streamlit. |

## Detection Capabilities

The detection engine identifies three types of suspicious authentication behaviour:

### 1. Brute Force

Detects repeated failed login attempts against the same username from the same IP address.

- Detection threshold: 5 or more failed attempts within 60 seconds.
- Events are grouped by IP address and username.
- Severity increases based on the number of failed attempts.
- Attempts against privileged accounts can be escalated to CRITICAL.

### 2. Password Spraying

Detects failed login attempts targeting multiple usernames from the same IP address.

- Detection threshold: 5 or more unique usernames within 60 seconds.
- Events are grouped by source IP address.
- Unique usernames are counted to identify activity across multiple accounts.

### 3. Account Enumeration

Detects attempts to discover valid usernames by probing accounts that do not exist.

- Detection threshold: 3 or more unique usernames rejected as `INVALID_USER` within 60 minutes.
- Events are grouped by source IP address.
- Only failed attempts with the `INVALID_USER` reason are considered.

## MITRE ATT&CK Mapping

Detected activity is mapped to the following MITRE ATT&CK techniques:

| Detection | Technique ID | Technique |
|---|---|---|
| Brute Force | T1110 | Brute Force |
| Password Spraying | T1110.003 | Password Spraying |
| Account Enumeration | T1087 | Account Discovery |

## Synthetic Dataset

Since real company authentication logs may contain sensitive information, this project uses generated authentication data.

The current dataset contains **525 login events**:

- 400 normal employee login events.
- 125 events across 11 simulated attack scenarios.
- Three attack categories: brute force, password spraying, and account enumeration.

The generator uses `random.seed(42)` to make randomly generated activity repeatable when the code remains unchanged.

### Log Format

Each authentication event is stored as a single line:

```text
2026-11-25 09:05:00 LOGIN FAILED user=admin ip=203.0.113.50 reason=N/A
```

Each record contains:

| Field | Description |
|---|---|
| Timestamp | Date and time of the login attempt |
| Status | `SUCCESS` or `FAILED` |
| User | Username associated with the attempt |
| IP | Source IP address |
| Reason | Login result reason, such as `INVALID_USER` or `INVALID_PASSWORD` |

## Dashboard Features

The Streamlit dashboard provides an overview of detected security activity.

- **KPI Summary:** Displays total alerts, severity counts, and detection types.
- **Severity Chart:** Visualizes alerts by severity level.
- **Detection Chart:** Shows the distribution of detected attack categories.
- **Attack Timeline:** Displays alerts by time of day, with additional details available on hover.
- **Severity Filter:** Filters dashboard results by alert severity.
- **Color-Coded Alert Table:** Highlights alerts according to their severity.
- **CSV Export:** Allows users to download the currently filtered alerts.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Log generation and detection logic |
| Regular Expressions (`re`) | Parsing raw authentication log entries |
| `datetime` | Timestamp conversion and time-window calculations |
| `csv` | Writing generated logs and alert records |
| `random` | Generating synthetic login activity |
| `collections` | Organizing events for analysis |
| Pandas | Reading and processing alert data |
| Streamlit | Building the interactive dashboard |
| Altair | Creating dashboard visualizations |

## Getting Started

### Requirements

- Python 3
- pip

Install the required third-party packages:

```bash
pip install streamlit pandas altair
```

### Project Structure

```text
auth-log-attack-detector/
│
├── generate_logs.py
├── detect.py
├── dashboard.py
│
├── auth_v4.log       # Generated authentication logs
├── alerts.csv        # Generated security alerts
│
├── screenshots/
│   └── dashboard screenshots
│
└── README.md
```

### Running the Project

Run the following commands in order from the project directory.

**Step 1 — Generate authentication logs**

```bash
python generate_logs.py
```

Creates `auth_v4.log` containing normal login activity and simulated attack scenarios.

**Step 2 — Run the detection engine**

```bash
python detect.py
```

Reads the generated log file, applies detection rules, prints detected alerts, and creates `alerts.csv`.

**Step 3 — Launch the dashboard**

```bash
streamlit run dashboard.py
```

Starts the interactive Streamlit dashboard in your browser.
<img width="1512" height="982" alt="Screenshot 2026-12-03 at 12 33 26 PM" src="https://github.com/user-attachments/assets/e308b10c-87d1-40e0-93fe-9fa611868a07" />


## Severity Classification

Detected activity is assigned one of four severity levels:

| Severity | Description |
|---|---|
| CRITICAL | Activity meeting the highest detection thresholds or targeting a privileged account |
| HIGH | Significant suspicious activity |
| MEDIUM | Suspicious activity meeting moderate thresholds |
| LOW | Activity meeting the minimum detection threshold |

Severity is determined by the detection-specific thresholds described above.

## Limitations

This project is a learning-oriented detection prototype and has several limitations:

- Uses synthetic authentication logs rather than real company data.
- Detection thresholds are manually configured and have not been tuned against real-world traffic.
- Legitimate login failures may occasionally trigger false positives.
- Processes generated log files rather than continuously monitoring live authentication events.
- Does not include centralized log ingestion, persistent alert storage, or incident case management.

## Future Improvements

Potential improvements include:

- Integrating real authentication log sources.
- Implementing continuous log monitoring.
- Expanding detection rules to identify additional attack patterns.
- Improving detection accuracy through threshold tuning.
- Adding alert investigation and status management features.

---

**Note:** This project demonstrates fundamental SIEM concepts through synthetic authentication data. It is not intended to replace a production security monitoring platform.
