import csv, html, io, json, os, re
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
DEFAULT_LOG = os.path.join(DATA_DIR, "logs.csv")
UPLOAD_LOG = os.path.join(DATA_DIR, "uploaded.csv")

def load_rows(path=DEFAULT_LOG):
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def analyze(rows):
    failed_by_ip = {}
    failed_by_user = {}
    for r in rows:
        if (r.get("event_type") or "").lower() == "failed login":
            ip = r.get("source_ip", "Unknown")
            user = r.get("username", "Unknown")
            failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
            failed_by_user[user] = failed_by_user.get(user, 0) + 1

    out = []
    for r in rows:
        x = dict(r)
        typ = (x.get("event_type") or "").lower()
        ip = x.get("source_ip", "Unknown")
        if typ == "failed login":
            count = failed_by_ip.get(ip, 1)
            if count >= 3:
                x["risk"] = "High"
                x["reason"] = f"{count} failed login attempts from {ip}"
            elif count >= 2:
                x["risk"] = "Medium"
                x["reason"] = f"Repeated failed login attempts from {ip}"
            else:
                x["risk"] = "Low"
                x["reason"] = "Single failed login"
        elif typ == "successful login":
            x["risk"] = "Medium" if failed_by_ip.get(ip, 0) >= 2 else "Low"
            x["reason"] = "Successful login after repeated failures" if x["risk"] == "Medium" else "Normal successful login"
        elif typ in ("process created", "suspicious activity"):
            x["risk"] = "Medium"
            x["reason"] = "Activity selected for review"
        else:
            x["risk"] = "Low"
            x["reason"] = "No rule matched"
        out.append(x)
    out.sort(key=lambda x: x.get("timestamp",""))
    return out
def investigate(rows, ip):
    analyzed = analyze(rows)
    related = [
        r for r in analyzed
        if (r.get("source_ip") or "").strip() == ip.strip()
    ]

    if not related:
        return None

    high = sum(r["risk"] == "High" for r in related)
    medium = sum(r["risk"] == "Medium" for r in related)

    if high:
        status = "High Priority Investigation"
        overall_risk = "High"
    elif medium:
        status = "Requires Investigation"
        overall_risk = "Medium"
    else:
        status = "Routine Activity"
        overall_risk = "Low"

    return {
        "ip": ip,
        "events": related,
        "high": high,
        "medium": medium,
        "risk": overall_risk,
        "status": status
    }
def get_recommendation(event):
    risk = event.get("risk", "Low")
    event_type = (event.get("event_type") or "").lower()
    reason = (event.get("reason") or "").lower()

    if risk == "High":
        if "failed login" in event_type:
            return (
                "Review the source IP and affected account. "
                "Check whether the repeated authentication attempts "
                "were authorized and consider additional account monitoring."
            )

        return (
            "Prioritize this event for investigation and review "
            "the related user, IP address and activity."
        )

    if "successful login" in event_type and "failure" in reason:
        return (
            "Verify whether the successful login was authorized "
            "and review the preceding authentication failures."
        )

    if "process" in event_type:
        return (
            "Review the created process, its execution context and "
            "whether the activity was expected on the system."
        )

    if risk == "Medium":
        return (
            "Review this activity and correlate it with other events "
            "from the same user or source IP."
        )

    return (
        "No immediate action is required. Continue monitoring "
        "for related activity."
    )
def esc(v):
    return html.escape(str(v or ""))

def dashboard(rows, query=""):
    analyzed = analyze(rows)
    if query:
        q = query.lower()
        analyzed = [r for r in analyzed if q in " ".join(str(v) for v in r.values()).lower()]
    total = len(analyzed)
    suspicious = sum(r["risk"] != "Low" for r in analyzed)
    high = sum(r["risk"] == "High" for r in analyzed)
    medium = sum(r["risk"] == "Medium" for r in analyzed)

    low = sum(r["risk"] == "Low" for r in analyzed)
    failed_logins = sum(
        (r.get("event_type") or "").lower() == "failed login"
        for r in analyzed
    )
    successful_logins = sum(
        (r.get("event_type") or "").lower() == "successful login"
        for r in analyzed
    )

    ip_counts = {}
    user_counts = {}

    for r in analyzed:
        if r["risk"] != "Low":
            ip = r.get("source_ip", "Unknown")
            user = r.get("username", "Unknown")
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
            user_counts[user] = user_counts.get(user, 0) + 1

    top_ip = max(ip_counts, key=ip_counts.get) if ip_counts else "None"
    top_ip_count = ip_counts.get(top_ip, 0)

    top_user = max(user_counts, key=user_counts.get) if user_counts else "None"
    top_user_count = user_counts.get(top_user, 0)

    trs = []
    for r in analyzed:
        cls = r["risk"].lower()
        trs.append(f"""<tr>
<td>{esc(r.get('timestamp'))}</td><td>{esc(r.get('event_id'))}</td>
<td>{esc(r.get('username'))}</td><td>{esc(r.get('event_type'))}</td>
<td>{esc(r.get('source_ip'))}</td><td><span class="risk {cls}">{esc(r.get('risk'))}</span></td>
<td>{esc(r.get('reason'))}</td></tr>""")

    timeline = []
    for r in analyzed:
        cls = r["risk"].lower()
        timeline.append(f"""<div class="event">
<div class="dot {cls}"></div><div><b>{esc(r.get('timestamp'))}</b>
<span class="badge {cls}">{esc(r.get('risk'))}</span>
<p>{esc(r.get('event_type'))} — User: {esc(r.get('username'))} — IP: {esc(r.get('source_ip'))}</p>
</div></div>""")
# Build security alerts from suspicious events
    alerts = [r for r in analyzed if r["risk"] != "Low"]

    alert_rows = []

    for r in alerts:
        risk = r["risk"].lower()

        alert_rows.append(f"""
        <div class="alert-card {risk}">
            <div class="alert-top">
                <span class="badge {risk}">{esc(r.get('risk'))} Risk</span>
                <span class="alert-time">{esc(r.get('timestamp'))}</span>
            </div>

            <h3>{esc(r.get('event_type'))}</h3>

            <p>
                <b>User:</b> {esc(r.get('username'))}
                &nbsp; | &nbsp;
                <b>Source IP:</b> {esc(r.get('source_ip'))}
            </p>

            <p class="alert-reason">
                <b>Detection:</b> {esc(r.get('reason'))}
            </p>
            <a class="button"
   href="/investigate?ip={esc(r.get('source_ip'))}">
   Investigate IP
</a>
        </div>
        """)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>CyberTrace</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
<header><div><h1>🛡 CyberTrace</h1><p>Windows Security Event Analysis & Incident Timeline</p></div>
<form action="/upload" method="post" enctype="multipart/form-data"><input type="file" name="logfile" accept=".csv" required><button>Upload CSV</button></form></header>
<main>
<div class="cards"><div><span>Total Events</span><strong>{total}</strong></div><div><span>Suspicious</span><strong>{suspicious}</strong></div><div><span>High Risk</span><strong>{high}</strong></div><div><span>Medium Risk</span><strong>{medium}</strong></div></div>
<section>
    <div class="sectionhead">
        <h2>🚨 Security Alerts</h2>
        <span class="badge high">{len(alerts)} Alerts</span>
    </div>

    <div class="alerts">
        {''.join(alert_rows) if alert_rows else '<p>No security alerts detected.</p>'}
    </div>
</section>
<section><div class="sectionhead"><h2>Investigation Timeline</h2><section>
    <div class="sectionhead">
        <h2>Security Analytics</h2>
    </div>

    <div class="analytics-grid">
        <div class="analytics-card">
            <span>Failed Logins</span>
            <strong>{failed_logins}</strong>
            <small>Authentication failures detected</small>
        </div>

        <div class="analytics-card">
            <span>Successful Logins</span>
            <strong>{successful_logins}</strong>
            <small>Successful authentication events</small>
        </div>

        <div class="analytics-card">
            <span>Most Suspicious IP</span>
            <strong>{esc(top_ip)}</strong>
            <small>{top_ip_count} suspicious events</small>
        </div>

        <div class="analytics-card">
            <span>Most Targeted User</span>
            <strong>{esc(top_user)}</strong>
            <small>{top_user_count} suspicious events</small>
        </div>
    </div>

    <div class="risk-summary">
        <div><b>High Risk</b><span>{high}</span></div>
        <div><b>Medium Risk</b><span>{medium}</span></div>
        <div><b>Low Risk</b><span>{low}</span></div>
    </div>
</section><form><input name="q" value="{esc(query)}" placeholder="Search user, IP, event..."><button>Search</button></form></div>
<div class="timeline">{''.join(timeline) if timeline else '<p>No events found.</p>'}</div></section>
<section><div class="sectionhead"><h2>Event Analysis</h2><a class="button" href="/report">Generate Report</a></div>
<div class="tablewrap"><table><thead><tr><th>Timestamp</th><th>Event ID</th><th>User</th><th>Activity</th><th>Source IP</th><th>Risk</th><th>Reason</th></tr></thead><tbody>{''.join(trs)}</tbody></table></div></section>
<section><h2>Detection Rules</h2><div class="rules"><span>Repeated failed logins</span><span>Successful login after failures</span><span>Process creation review</span><span>Basic severity scoring</span></div></section>
</main></body></html>"""

def report(rows):
    analyzed = analyze(rows)
    high = [r for r in analyzed if r["risk"] == "High"]
    suspicious = [r for r in analyzed if r["risk"] != "Low"]
    items = "".join(f"<li><b>{esc(r.get('timestamp'))}</b> — {esc(r.get('event_type'))}; user {esc(r.get('username'))}; IP {esc(r.get('source_ip'))}; <b>{esc(r.get('risk'))}</b> — {esc(r.get('reason'))}</li>" for r in suspicious)
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>CyberTrace Investigation Report</title>
<link rel="stylesheet" href="/static/style.css"></head><body><main class="report">
<h1>CyberTrace Investigation Report</h1><p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
<h2>Executive Summary</h2><p>The analyzed dataset contains <b>{len(analyzed)}</b> events, of which <b>{len(suspicious)}</b> were flagged for review and <b>{len(high)}</b> were classified as high risk.</p>
<h2>Findings</h2><ul>{items or '<li>No suspicious events were identified by the current rules.</li>'}</ul>
<h2>Scope and Limitations</h2><p>This prototype uses structured Windows security-event data in CSV form and rule-based analysis. It is intended as an investigation aid, not as a replacement for a full SIEM or forensic suite.</p>
<button onclick="window.print()">Print / Save as PDF</button> <a class="button" href="/">Back to Dashboard</a>
</main></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def send_html(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status); self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path)
        if p.path == "/investigate":
            ip = parse_qs(p.query).get("ip", [""])[0].strip()

            rows = load_rows(
                UPLOAD_LOG if os.path.exists(UPLOAD_LOG) else DEFAULT_LOG
            )

            incident = investigate(rows, ip)

            if not incident:
                self.send_html(
                    "<main><h1>No events found</h1>"
                    "<p>No events were found for this IP address.</p>"
                    '<a class="button" href="/">Back to Dashboard</a></main>',
                    404
                )
                return

            event_items = ""

            for r in incident["events"]:
                event_items += f"""
                <div class="incident-event">
                    <div>
                        <b>{esc(r.get('timestamp'))}</b>
                        <span class="badge {r['risk'].lower()}">
                            {esc(r.get('risk'))}
                        </span>
                    </div>

                    <h3>{esc(r.get('event_type'))}</h3>

                    <p>
                        User: <b>{esc(r.get('username'))}</b>
                    </p>

                    <p>
                        Detection:
                        {esc(r.get('reason'))}
                    </p>
                </div>
                """

            page = f"""
            <!doctype html>
            <html>
            <head>
                <meta charset="utf-8">
                <title>CyberTrace Incident Investigation</title>
                <link rel="stylesheet" href="/static/style.css">
            </head>

            <body>

            <main class="report">

                <a class="button" href="/">← Dashboard</a>

                <h1>🕵️ Incident Investigation</h1>

                <section>
                    <h2>Incident Overview</h2>

                    <div class="analytics-grid">

                        <div class="analytics-card">
                            <span>Source IP</span>
                            <strong>{esc(incident["ip"])}</strong>
                        </div>

                        <div class="analytics-card">
                            <span>Overall Risk</span>
                            <strong>{incident["risk"]}</strong>
                        </div>

                        <div class="analytics-card">
                            <span>Related Events</span>
                            <strong>{len(incident["events"])}</strong>
                        </div>

                        <div class="analytics-card">
                            <span>Status</span>
                            <strong>{incident["status"]}</strong>
                        </div>

                    </div>
                </section>

                <section>
                    <h2>Related Events</h2>

                    <div class="incident-events">
                        {event_items}
                    </div>
                </section>

                <section>
                    <h2>Investigation Summary</h2>
<section>
                    <h2>🧠 Recommended Actions</h2>

                    <div class="recommendations">

                        {
                            ''.join(
                                f'''
                                <div class="recommendation">
                                    <span class="badge {r["risk"].lower()}">
                                        {esc(r["risk"])}
                                    </span>

                                    <h3>{esc(r.get("event_type"))}</h3>

                                    <p>
                                        {esc(get_recommendation(r))}
                                    </p>
                                </div>
                                '''
                                for r in incident["events"]
                            )
                        }

                    </div>
                </section>
                    <p>
                        CyberTrace identified
                        <b>{len(incident["events"])}</b>
                        events associated with source IP
                        <b>{esc(incident["ip"])}</b>.
                    </p>

                    <p>
                        High-risk events:
                        <b>{incident["high"]}</b>
                    </p>

                    <p>
                        Medium-risk events:
                        <b>{incident["medium"]}</b>
                    </p>

                    <p>
                        <b>{incident["status"]}</b>
                    </p>
                </section>

            </main>

            </body>
            </html>
            """

            self.send_html(page)
            return
        if p.path == "/":
            q = parse_qs(p.query).get("q", [""])[0]
            rows = load_rows(UPLOAD_LOG if os.path.exists(UPLOAD_LOG) else DEFAULT_LOG)
            self.send_html(dashboard(rows, q)); return
        if p.path == "/report":
            rows = load_rows(UPLOAD_LOG if os.path.exists(UPLOAD_LOG) else DEFAULT_LOG)
            self.send_html(report(rows)); return
        if p.path == "/static/style.css":
            with open(os.path.join(BASE,"static","style.css"), encoding="utf-8") as f: data=f.read().encode()
            self.send_response(200); self.send_header("Content-Type","text/css"); self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data); return
        self.send_html("<h1>404</h1>",404)

    def do_POST(self):
        if self.path != "/upload":
            self.send_html("Not found",404); return
        length = int(self.headers.get("Content-Length",0))
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type","")
        m = re.search(r'boundary=([^;]+)', ctype)
        if not m: self.send_html("Upload error",400); return
        boundary = m.group(1).encode()
        parts = body.split(b"--" + boundary)
        file_data = None
        for part in parts:
            if b'filename="' in part:
                head, data = part.split(b"\r\n\r\n",1)
                data = data.rsplit(b"\r\n",1)[0]
                file_data = data
                break
        if not file_data:
            self.send_html("No file selected",400); return
        with open(UPLOAD_LOG,"wb") as f: f.write(file_data)
        self.send_response(303); self.send_header("Location","/"); self.end_headers()

if __name__ == "__main__":
    os.makedirs(DATA_DIR, exist_ok=True)
    print("CyberTrace running at http://127.0.0.1:8000")
    ThreadingHTTPServer(("127.0.0.1",8000), Handler).serve_forever()
