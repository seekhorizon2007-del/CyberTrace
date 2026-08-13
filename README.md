# CyberTrace

CyberTrace is a security log analysis and incident investigation web application. It analyzes structured Windows security-event data in CSV format and identifies potentially suspicious activities using rule-based detection.

## Project Objective

The objective of CyberTrace is to provide a simple investigation interface that helps users analyze security events, identify suspicious login activity, classify risk levels, and generate an investigation report.

## Key Features

- Security event log analysis
- CSV log file upload
- Failed login detection
- Repeated failed login detection
- Successful login after repeated failures detection
- High, Medium, and Low risk classification
- Investigation timeline
- Search by user, IP address, or event
- Event analysis table
- IP investigation
- Investigation report generation
- Print/Save report as PDF

## Technology Stack

- Python
- HTML
- CSS
- CSV
- Python HTTP Server
- VS Code

## How It Works

1. The user opens the CyberTrace application.
2. Security-event data is loaded from a CSV file.
3. The application analyzes the events using predefined detection rules.
4. Suspicious activities are assigned risk levels.
5. Results are displayed through the dashboard and investigation timeline.
6. The user can search events and investigate IP activity.
7. An investigation report can be generated from the analyzed data.

## Risk Detection

CyberTrace currently uses rule-based analysis:

- **High Risk:** 3 or more failed login attempts from the same IP.
- **Medium Risk:** Repeated failed login attempts or a successful login after repeated failures.
- **Low Risk:** Normal activity or events that do not match a detection rule.

## Project Structure

```text
CyberTrace/
├── app.py
├── data/
│   ├── logs.csv
│   └── uploaded.csv


├── static/
│   └── style.css
└── README.txt
