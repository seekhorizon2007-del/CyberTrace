# CyberTrace
Windows Security Event Analysis & Incident Timeline System

## Run
This emergency MVP uses only Python's standard library, so no pip installation is required.

1. Open this folder in VS Code.
2. Open Terminal.
3. Run:
   python app.py
4. Open Chrome:
   http://127.0.0.1:8000

## Features
- CSV evidence upload
- Event parsing
- Suspicious failed-login detection
- Basic risk classification
- Incident timeline
- Search
- Dashboard statistics
- Investigation report with Print/Save as PDF

## CSV format
timestamp,event_id,username,event_type,source_ip

The included data is synthetic and intended for demonstration.
