# Mini SIEM v2 – Security Information and Event Management System

## Project Overview

Mini SIEM v2 is a C++ console-based Security Information and Event Management (SIEM) system designed to analyze security log files, detect suspicious activities, generate alerts, and calculate IP-based risk scores.

The project simulates the basic functionality of real-world SIEM tools such as Splunk and Wazuh.

## Features

- **Log Management:** Loads, parses, and sorts security events from log files.
- **Brute Force Detection:** Detects multiple failed login attempts from a single IP address.
- **Password Spraying Detection:** Identifies attempts using multiple usernames from one IP.
- **Account Compromise Detection:** Detects successful logins following repeated failed attempts.
- **Off-Hours Login Detection:** Identifies successful logins during unusual hours.
- **Multiple Location Detection:** Detects users logging in from multiple IP addresses.
- **Data Exfiltration Detection:** Identifies unusual file access activity.
- **Risk Scoring:** Calculates risk scores for individual IP addresses.
- **IP Ranking:** Ranks IP addresses based on their risk levels.
- **Dashboard:** Displays security statistics and threat levels.
- **Event Search:** Searches logs by IP, username, event type, or date.
- **User Reports:** Generates activity reports for individual users.
- **Hourly Chart:** Displays event activity across 24 hours.
- **Attack Timeline:** Shows the sequence of events associated with an IP.
- **Blocklist Generation:** Saves high-risk external IP addresses.
- **Report Export:** Exports dashboard, ranking, and alerts into a report file.

## Detection Rules

The system uses six detection rules:

1. Brute Force Attack
2. Password Spraying
3. Possible Account Compromise
4. Off-Hours Login
5. Multiple IP Locations
6. Data Exfiltration

## Alert Severity Levels

| Severity | Description |
|---|---|
| LOW | Low-risk suspicious activity |
| MEDIUM | Moderate suspicious activity |
| HIGH | High-risk activity |
| CRITICAL | Extremely high-risk activity |

## Risk Assessment

Each IP address receives a risk score based on:

- Alert severity points.
- Failed login attempts.
- External IP activity.

The system assigns one of three decisions:

- **BLOCK:** High-risk IP address.
- **WATCH:** Suspicious IP address.
- **OK:** Low-risk IP address.

## Technologies Used

- C++
- C++11 Standard
- File Handling
- Structures
- Vectors
- Maps and Sets
- Functions and Loops
- String Parsing
- Sorting Algorithms

## Project Files

```text
Mini-SIEM-v2/
│
├── mini_siem.cpp
├── logs.txt
├── blocklist.txt
├── report.txt
└── README.md
```

## How to Compile and Run

### Step 1: Compile the Project

```bash
g++ -std=c++11 mini_siem.cpp -o mini_siem
```

### Step 2: Run the Program

```bash
./mini_siem
```

For Windows:

```bash
mini_siem.exe
```

### Step 3: Login

Enter the configured master password to access the system.

## Log File Format

The program reads log entries in the following format:

```text
Timestamp,IP Address,Username,Event Type
```

Example:

```text
2026-12-18 23:10:14,103.45.67.89,zain,LOGIN_SUCCESS
2026-12-18 23:10:44,103.45.67.89,zain,FILE_ACCESS
2026-12-15 01:35:02,45.133.1.20,admin,LOGIN_FAILED
```

Supported event types:

- LOGIN_SUCCESS
- LOGIN_FAILED
- FILE_ACCESS
- LOGOUT

## Project Objective

The main objective of Mini SIEM v2 is to understand how security monitoring systems work by implementing log analysis, threat detection, alert generation, and risk assessment using C++ programming concepts.

## Future Improvements

- Real-time log monitoring.
- Integration with a graphical dashboard.
- Database integration.
- Advanced threat detection.
- Automated security notifications.

## Conclusion

Mini SIEM v2 demonstrates the practical implementation of cybersecurity concepts using C++. It provides a basic security monitoring environment that analyzes logs, identifies suspicious activities, generates alerts, and helps assess potential security risks.
