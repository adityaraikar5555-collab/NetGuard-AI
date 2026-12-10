"""
NetGuard AI — Complete End-to-End Documentation PDF Generator
Generates `NetGuard_AI_Complete_End_to_End_Documentation.pdf` covering:
1. Plain-English Overview & System Architecture
2. Every Tool, Library, Model & Protocol Used (and why)
3. Step-by-Step "Baby Steps" Guide to Real-Time Detection & Auto-IP Blocking
4. Separate End-to-End Documentation for All 21 Sidebar Features
5. Complete Up-to-Date REST & WebSocket API Reference
6. Local Windows (Npcap), Remote Sensor (`sensor_agent.py`), and AWS EC2 Deployment Guide
"""

from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas rendering clean running headers and 'Page X of Y' footers."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(num_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, page_count: int):
        if self._pageNumber == 1:
            return
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        self.drawString(50, 11 * inch - 34, "NETGUARD AI v2.0 — COMPLETE END-TO-END DOCUMENTATION")
        self.drawRightString(8.5 * inch - 50, 11 * inch - 34, "REAL-TIME NIPS & AUTONOMOUS SOC PLATFORM")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(50, 11 * inch - 40, 8.5 * inch - 50, 11 * inch - 40)
        self.line(50, 44, 8.5 * inch - 50, 44)
        self.drawString(50, 31, "NetGuard AI | B.E. CSE Major Project — Aditya Raikar")
        self.drawRightString(8.5 * inch - 50, 31, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def build_complete_pdf(output_path: str = "NetGuard_AI_Complete_End_to_End_Documentation.pdf"):
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=50,
        rightMargin=50,
        topMargin=52,
        bottomMargin=54,
    )

    styles = getSampleStyleSheet()
    PRIMARY = colors.HexColor("#0f172a")
    ACCENT = colors.HexColor("#0284c7")
    TEAL = colors.HexColor("#0d9488")
    DARK = colors.HexColor("#1e293b")
    MUTED = colors.HexColor("#475569")
    BG_LIGHT = colors.HexColor("#f8fafc")
    BG_BLUE = colors.HexColor("#eff6ff")
    BORDER = colors.HexColor("#cbd5e1")

    title_st = ParagraphStyle("TitleSt", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=24, leading=30, textColor=PRIMARY, spaceAfter=8)
    sub_st = ParagraphStyle("SubSt", parent=styles["Normal"], fontName="Helvetica", fontSize=12, leading=17, textColor=ACCENT, spaceAfter=18)
    h1_st = ParagraphStyle("H1St", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=15, leading=20, textColor=PRIMARY, spaceBefore=14, spaceAfter=6)
    h2_st = ParagraphStyle("H2St", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=12, leading=16, textColor=ACCENT, spaceBefore=10, spaceAfter=4)
    body_st = ParagraphStyle("BodySt", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=14, textColor=DARK, spaceAfter=5)
    bullet_st = ParagraphStyle("BulletSt", parent=body_st, leftIndent=14, bulletIndent=4, spaceAfter=3)
    code_st = ParagraphStyle("CodeSt", parent=styles["Normal"], fontName="Courier", fontSize=8.3, leading=11.5, textColor=PRIMARY, backColor=BG_LIGHT)
    td_st = ParagraphStyle("TdSt", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=DARK)
    th_st = ParagraphStyle("ThSt", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11.5, textColor=colors.white)

    def make_table(rows, col_widths):
        formatted = []
        for idx, r in enumerate(rows):
            st = th_st if idx == 0 else td_st
            formatted.append([Paragraph(str(c), st) if not isinstance(c, Paragraph) else c for c in r])
        t = Table(formatted, colWidths=col_widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        return t

    def callout(title: str, text: str, bg=BG_BLUE, border=ACCENT):
        p = Paragraph(f"<b>{title}</b><br/>{text}", body_st)
        t = Table([[p]], colWidths=[doc.width])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), bg),
            ("LINEBEFORE", (0, 0), (0, -1), 3.5, border),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        return t

    story = []

    # =========================================================================
    # COVER PAGE
    # =========================================================================
    story.append(Spacer(1, 0.7 * inch))
    story.append(Paragraph("NETGUARD AI (v2.0)", ParagraphStyle("Tag", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=10, textColor=TEAL, spaceAfter=6)))
    story.append(Paragraph("Complete End-to-End System &amp; Feature Documentation", title_st))
    story.append(Paragraph(
        "Real-Time Network Anomaly Detection, Unsupervised Zero-Day Autoencoder, "
        "Active IPS Firewall Blocking &amp; 21-Console Autonomous SOC Platform",
        sub_st,
    ))
    story.append(HRFlowable(width="100%", thickness=1.5, color=ACCENT, spaceAfter=18))

    meta_rows = [
        ["Document Scope", "Complete End-to-End Architecture, Tools Stack, Baby-Steps Guide & All 21 Consoles"],
        ["Project Title", "NetGuard AI — AI-Powered Network Intrusion Prevention & SOC Platform"],
        ["Author / Developer", "Aditya Raikar (Bachelor of Engineering — Computer Science & Engineering)"],
        ["Core AI Models", "CICIDS-2017 Random Forest (78D), NSL-KDD Random Forest (41D), PyTorch Zero-Day Autoencoder (78->12->78)"],
        ["Live Ingestion Modes", "Wi-Fi/Ethernet NIC Sniffer (Npcap/libpcap), Remote Sensor Agent (sensor_agent.py), HTTP Telemetry Middleware, Live PCAP Replay, CSV/PCAP Upload"],
        ["Active Containment", "FastAPI Edge HTTP 403 Gatekeeper + SQLite WAL Blocklist + Windows Firewall / Linux iptables"],
        ["Automated Tests", "102 Automated Tests Passing (17 Test Suites via pytest)"],
        ["Updated On", datetime.now().strftime("%B %d, %Y")],
    ]
    story.append(make_table([["Specification", "Details"]] + meta_rows, [1.85 * inch, doc.width - 1.85 * inch]))
    story.append(Spacer(1, 0.3 * inch))
    story.append(callout(
        "What Is New in This Updated Edition?",
        "This updated manual replaces all earlier PDFs. It reflects the fully server-wired live detection pipeline: "
        "background 1-second flow-expiry reaper in <b>src/live_monitor.py</b>, honest Npcap/driver diagnostics, "
        "Npcap-free <b>Live HTTP Telemetry</b> (<b>src/http_telemetry.py</b>), standalone <b>sensor_agent.py</b>, "
        "<b>POST /detection/ingest-flow</b> &amp; <b>/detection/replay-pcap</b>, Zero-Day Autoencoder risk scaling for automatic IPS blocking, "
        "live Threat Map + Network Topology + War-Room integration, and 2-second auto-refreshing Streamlit fragments."
    ))
    story.append(PageBreak())

    # =========================================================================
    # SECTION 1: PLAIN-ENGLISH OVERVIEW & ARCHITECTURE
    # =========================================================================
    story.append(Paragraph("1. System Overview &amp; How Everything Connects", h1_st))
    story.append(Paragraph(
        "NetGuard AI works like a 24/7 digital security guard for your computer and server. "
        "Instead of waiting until an attack is over and reading old log files, NetGuard AI watches network conversations "
        "in real time, turns each conversation into 78 mathematical measurements, scores it using Machine Learning + Deep Learning, "
        "explains <i>why</i> it looks suspicious, plots it on a 3D map, and automatically blocks dangerous IP addresses.",
        body_st,
    ))
    story.append(Spacer(1, 4))

    arch_rows = [
        ["Layer", "Key Files", "Plain-English Role"],
        ["1. User Interface (Frontend)", "frontend/dashboard.py\nfrontend/api.py\nfrontend/auth_client.py", "21-page dark cyber SOC web console built in Streamlit (port 8501) with 2-second live auto-refresh, 3D Three.js WebGL globes, and Plotly charts."],
        ["2. API Server (Backend)", "frontend/app.py\nbackend/detection_routes.py\nbackend/monitor_routes.py\nbackend/auth_routes.py\nbackend/notification_routes.py", "FastAPI server (port 8000) serving ML inference, file analysis, live capture control, WebSocket streaming (/ws/live-stream), RAG chat, and Active IPS HTTP 403 middleware."],
        ["3. Live Capture & Sensors", "src/live_monitor.py\nsensor_agent.py\nsrc/http_telemetry.py\nsrc/pcap_extractor.py", "Captures real IPv4 packets via Scapy/Npcap or libpcap, runs a 1s flow reaper, accepts remote flows via X-API-Key, monitors live HTTP bursts, and parses Wireshark PCAP files."],
        ["4. AI Detection Engines", "src/prediction_engine.py\nsrc/zero_day_engine.py\nsrc/multiclass_engine.py\nsrc/realtime_detector.py", "Runs supervised Random Forests (CICIDS-2017 &amp; NSL-KDD) + unsupervised PyTorch Autoencoder (Zero-Day) + multi-class MITRE ATT&amp;CK categorization."],
        ["5. Active IPS &amp; SOAR", "src/firewall_enforcer.py\nsrc/soar_engine.py\nsrc/forensic_packager.py", "Auto-blocks high-risk IPs (Risk >= 90, Conf >= 90%) at FastAPI edge (HTTP 403) and optionally OS firewall (Windows Firewall / iptables), plus SHA-256 ZIP case export."],
        ["6. Agentic AI &amp; RAG", "src/agents/soc_agent.py\nsrc/agents/drift_hunter_agent.py\nsrc/agents/multi_agent_swarm.py\nbackend/rag/", "Autonomous ReAct Tier-2 investigator, Concept Drift (PSI) threat hunter, 4-agent swarm (STIX 2.1), and TF-IDF + LLM cybersecurity chatbot."],
        ["7. Storage &amp; Mobile", "src/database.py\ndata/netguard_users.db\nandroid/", "SQLite WAL multi-tenant database (users, API keys, tenant alerts, IPS blocklist, audit logs) + Native Android WebView app."],
    ]
    story.append(make_table(arch_rows, [1.35 * inch, 2.05 * inch, doc.width - 3.4 * inch]))
    story.append(Spacer(1, 10))

    # =========================================================================
    # SECTION 2: TOOLS, LIBRARIES & TECHNOLOGIES USED
    # =========================================================================
    story.append(Paragraph("2. Complete Tools, Libraries &amp; Technologies Used", h1_st))
    story.append(Paragraph(
        "Below is every major tool, framework, driver, and AI component used across NetGuard AI and why it exists:",
        body_st,
    ))
    tools_rows = [
        ["Category", "Tool / Library", "How It Is Used in NetGuard AI"],
        ["Backend &amp; API", "FastAPI + Uvicorn + Pydantic", "High-speed async ASGI server powering all REST endpoints, WebSocket streaming (/ws/live-stream), and HTTP middleware."],
        ["Web Console", "Streamlit + Plotly + Three.js", "Builds the 21 interactive SOC consoles, 2-second live auto-refresh fragments (@st.fragment), 3D WebGL Earth globe, and 3D network graph."],
        ["Supervised ML", "Scikit-Learn + Joblib + Pandas + NumPy", "Runs pre-trained 100-tree Random Forest models on 78 CICIDS-2017 flow features and 41 NSL-KDD attributes in &lt; 2.5 ms."],
        ["Deep Learning", "PyTorch + NumPy Fallback", "Unsupervised Autoencoder (78-&gt;48-&gt;24-&gt;12-&gt;24-&gt;48-&gt;78) trained on benign traffic only; flags novel zero-day exploits via MSE &gt; 0.2618."],
        ["Live Packet Capture", "Scapy + Npcap (Windows) / libpcap (Linux)", "Sniffs real IPv4 TCP/UDP/ICMP packets from Wi-Fi or Ethernet adapters and reconstructs 5-tuple bidirectional flows."],
        ["PCAP Parser", "Pure-Python struct Parser (src/pcap_extractor.py)", "Reads Wireshark .pcap/.pcapng binary captures without external tools for both offline upload and live replay."],
        ["Active IPS &amp; Firewall", "SQLite Cache + Windows New-NetFirewallRule + Linux iptables/UFW", "Enforces sub-ms HTTP 403 rejection at the server edge and optional OS kernel packet dropping with anti-lockout guardrails."],
        ["Explainable AI", "TreeSHAP / Feature Attribution (src/xai_engine.py)", "Explains which exact flow features (e.g., SYN Flag Count, Flow Bytes/s) caused an alert."],
        ["Threat Framework", "MITRE ATT&amp;CK v14.1 + STIX 2.1", "Maps detections across 14 enterprise tactics and exports standardized STIX 2.1 threat intelligence JSON."],
        ["Agentic AI &amp; RAG", "Groq / Gemini / OpenAI / Ollama + TF-IDF", "Powers autonomous ReAct SOC investigations, PSI drift hunting, multi-agent swarm triage, and grounded RAG Q&amp;A with offline fallback."],
        ["Security &amp; Auth", "Bcrypt (12 rounds) + PyJWT (HS256) + X-API-Key", "Secures user login, multi-tenant alert isolation, and remote sensor_agent.py authentication."],
        ["Forensics &amp; Reports", "hashlib (SHA-256/512) + zipfile + ReportLab", "Generates tamper-evident ISO/IEC 27037 incident bundles (.zip) and vector PDF manuals."],
        ["Mobile &amp; Testing", "Android WebView (Java/Gradle) + Pytest + Ruff", "Android client for mobile monitoring + 102 automated tests + static undefined-name linting."],
    ]
    story.append(make_table(tools_rows, [1.2 * inch, 1.8 * inch, doc.width - 3.0 * inch]))
    story.append(PageBreak())

    # =========================================================================
    # SECTION 3: BABY STEPS — HOW LIVE DETECTION & AUTO-IP BLOCKING WORK
    # =========================================================================
    story.append(Paragraph("3. Baby-Steps Guide: Real-Time Detection &amp; Auto-IP Blocking", h1_st))
    story.append(Paragraph(
        "Follow these exact steps to watch real-time network detection and automatic IP blocking work from start to finish:",
        body_st,
    ))

    baby_steps = [
        ("Step 1: Start Both Servers",
         "On Windows, open Command Prompt or PowerShell (right-click -> <b>Run as administrator</b> if you want whole-laptop Windows Firewall blocking; normal mode still works for detection and HTTP 403 blocking). Run <b>.\\run_soc.bat</b>. This starts the FastAPI backend on port 8000 and the Streamlit dashboard on port 8501."),
        ("Step 2: Open Dashboard &amp; Sign In",
         "Open <b>http://localhost:8501</b> in your browser and click <b>Sign In as SOC Analyst</b> (or your account). Look at the left sidebar — all 21 SOC consoles are listed there."),
        ("Step 3: Turn On Live Wi-Fi / Ethernet Sniffing (Live Traffic)",
         "Click <b>Live Traffic</b> in the left sidebar. Keep <b>Live Network Interface Sensor (Phase 2)</b> selected. Verify the top status says <b>CONNECTED TO FASTAPI SERVER (http://127.0.0.1:8000)</b>. Pick your active adapter (<b>Wi-Fi</b> or <b>Ethernet</b>), click <b>Authorize &amp; Lock Interface</b>, then click <b>Start Live Packet Sniffing</b>. Note: On Windows, <b>Npcap</b> (installed in WinPcap API-compatible Mode) must be installed to capture raw adapter packets; on Linux/EC2, <b>libpcap</b> + <b>sudo</b>/<b>CAP_NET_RAW</b> is required."),
        ("Step 4: Understand How Packets Become Detections",
         "Packets arriving at or leaving your chosen Wi-Fi/Ethernet adapter are grouped into 5-tuple conversations (Source IP, Destination IP, Source Port, Destination Port, Protocol). When a connection finishes (FIN/RST flag) or goes quiet for 15 seconds (reaped automatically by a 1-second background reaper thread), all <b>78 CICIDS statistical features</b> are extracted and sent to <b>RealTimeDetector</b>. Note: Raw NIC sniffing inspects <b>IPv4</b> traffic (TCP/UDP/ICMP) touching that machine's adapter; to monitor other PCs on a LAN, run <b>sensor_agent.py</b> on those PCs."),
        ("Step 5: No-Npcap Ways to Feed Live Traffic",
         "Even without Npcap (such as on cloud hosts), two live paths work immediately: (a) <b>Live HTTP Telemetry Middleware</b> watches incoming HTTP request bursts and suspicious paths (/wp-login.php, /.env) hitting FastAPI in real time; (b) Click <b>Replay Sample PCAP Live</b> (or run <b>python sensor_agent.py --replay data/test/sample_capture.pcap</b>) to stream real packet flows through the live detector."),
        ("Step 6: Watch Live Predictions &amp; Auto-Blocking (Threat Detection)",
         "Click <b>Threat Detection</b> in the sidebar and stay on Tab 1 (<b>Real-Time WebSocket Detection Stream</b>) with <b>Auto 2s</b> enabled. Every flow appears automatically with its Source, Prediction (BENIGN/ATTACK), Risk Score (0-100), Zero-Day Autoencoder MSE, and Active IPS column. Whenever an external/non-protected attacker IP scores <b>Risk &gt;= 90 AND Confidence &gt;= 90%</b>, Active IPS automatically changes its status to <b>LOCKED / BLOCKED</b>."),
        ("Step 7: Understand App Edge vs Whole-PC Blocking (Red vs Blue War-Room)",
         "Go to <b>Red vs Blue War-Room</b> and scroll to <b>Active IPS Enforcement &amp; Persistent Quarantine Registry</b>. In <b>App Edge (app_only)</b> mode, blocked IPs receive instant <b>HTTP 403 Forbidden</b> from FastAPI. In <b>Full OS Kernel Firewall (os_enforce)</b> mode (when running as Admin/root), NetGuard also adds a real Windows Defender Firewall or Linux iptables DROP rule. Safety guardrails ensure 127.0.0.1, ::1, 169.254.0.0/16, and your own PC's IP are never blocked."),
    ]
    for title, desc in baby_steps:
        story.append(KeepTogether([
            Paragraph(title, h2_st),
            Paragraph(desc, body_st),
        ]))

    story.append(Spacer(1, 6))
    story.append(Paragraph("3A. The 5 Ways Threats Enter NetGuard AI", h2_st))
    ingest_rows = [
        ["Ingestion Path", "Who Captures Packets?", "Best For"],
        ["1. Wi-Fi / Ethernet NIC Sniffing", "Scapy + Npcap / libpcap inside src/live_monitor.py", "Watching live IPv4 packets directly hitting your laptop or EC2 server adapter."],
        ["2. Remote Sensor Agent", "Standalone sensor_agent.py posting via X-API-Key", "Monitoring other PCs/servers on your LAN and streaming to AWS EC2 backend."],
        ["3. Live HTTP Telemetry", "FastAPI middleware in src/http_telemetry.py", "No-Npcap live detection of HTTP floods, brute-force, and scanner probes on port 8000."],
        ["4. Offline Upload &amp; Live Replay", "Pure-Python parser in src/pcap_extractor.py &amp; /analyze/*", "Wireshark .pcap/.pcapng and CICIDS/NSL-KDD .csv/.gz/.zip captures (or 1-click Live PCAP Replay)."],
        ["5. Built-In Simulators &amp; War-Room", "src/attack_simulator.py &amp; /detection/simulate-event", "Repeatable live demos (SYN Flood, Mirai, Zero-Day) triggering RealTimeDetector &amp; Active IPS."],
    ]
    story.append(make_table(ingest_rows, [1.65 * inch, 2.15 * inch, doc.width - 3.8 * inch]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("3B. Auto-Blocking Decision Thresholds (Active IPS Guardrails)", h2_st))
    ips_rows = [
        ["Outcome", "Condition", "Action Taken Automatically"],
        ["Normal Monitoring", "Attack Risk &lt; 90 or Confidence &lt; 90%", "Logged in RealTimeDetector &amp; SQLite tenant alert table; no automatic block."],
        ["AUTO_BLOCKED", "Attack Risk &gt;= 90 AND Confidence &gt;= 90% (or Zero-Day MSE spike)", "IP immediately added to Active IPS SQLite cache -&gt; HTTP 403 at edge (+ OS firewall drop in os_enforce mode)."],
        ["Protected (Never Blocked)", "127.0.0.1, ::1, 169.254.0.0/16, Host NIC IPs, Admin Allowlist", "Anti-lockout safety shield forces IPS_PROTECTED so demos/cloud SSH never break."],
    ]
    story.append(make_table(ips_rows, [1.5 * inch, 2.2 * inch, doc.width - 3.7 * inch]))
    story.append(PageBreak())

    # =========================================================================
    # SECTION 4: ALL 21 SIDEBAR FEATURES — END-TO-END BABY-STEPS REFERENCE
    # =========================================================================
    story.append(Paragraph("4. End-to-End Guide to All 21 Sidebar Features", h1_st))
    story.append(Paragraph(
        "Every console listed in the left sidebar of <b>frontend/dashboard.py</b> is documented below with what it does, "
        "exact baby steps to operate it, and how it works under the hood.",
        body_st,
    ))

    features_21 = [
        ("1. Overview", "Executive SOC home cockpit showing KPI summary cards, backend health, ML/RAG readiness, and quick launch cards.",
         "1) Open Overview after signing in. 2) Check API status &amp; latency strip at top. 3) Click any quick CTA (Try Demo / Live Traffic / Threat Detection) to jump into analysis.",
         "Calls GET /health, GET /api/status, and reads current session_state analysis_result + prediction history."),
        ("2. Live Traffic", "Dual-mode ingestion hub: Mode A controls live server packet sniffing, HTTP telemetry &amp; PCAP replay; Mode B uploads offline CSV/GZ/ZIP/PCAP files with built-in 100MB+ compression.",
         "Mode A: Select Wi-Fi/Ethernet -> Authorize &amp; Lock -> Start Live Packet Sniffing (or click Replay Sample PCAP Live / Inject Test Packet Flow). Click Run Real-Time Detection on Emitted Flows to score buffered rows. Mode B: Switch to Offline Capture Ingestion, drop a .csv/.pcap file (use Smart CSV Optimizer if &gt;25MB), and click RUN CYBER INTRUSION DETECTION.",
         "Mode A calls /monitor/interfaces, /monitor/authorize, /detection/start, /detection/stop, /monitor/status, /monitor/flows/recent, /detection/replay-pcap, /detection/http-telemetry/*, and /predict/cicids. Mode B calls /analyze/cicids, /analyze/nsl-kdd, /analyze/pcap, and /optimizer/*."),
        ("3. Traffic Analytics", "Exploratory Data Analysis (EDA) dashboard showing protocol mix, top destination ports, flow duration histograms, and packet byte statistics.",
         "1) First analyze a file in Live Traffic or Dataset Analysis. 2) Open Traffic Analytics to inspect Protocol Distribution, Port Charts, and Outlier Boxplots.",
         "Computes pandas aggregations and renders interactive dark-themed Plotly charts over session_state.explore_df / predictions_df."),
        ("4. Threat Detection (Threat Alert Center)", "4-tab live &amp; batch triage workstation: (1) Real-Time WebSocket Detection Stream (auto-refreshes every 2s), (2) Alert Workstation &amp; Per-Alert Investigation Dialog, (3) MITRE Heatmap, (4) Cryptographic Case Bundle Export.",
         "1) Watch Tab 1 with Auto 2s ON for live detections, Risk Score, Zero-Day MSE, and Active IPS LOCKED / BLOCKED badges. 2) Open Tab 2 after running an analysis, filter by severity, update triage status (New -> Investigating -> Confirmed/False Positive), or click Investigate to run XAI, SOAR, Geo-IP, Webhook, Agent, or 1-click Active IPS block.",
         "Tab 1 polls GET /detection/stats &amp; GET /detection/latest every 2s (synced with /ws/live-stream). Dialog invokes /explain, /soar/remediation, /threat-intel/lookup, /alerts/webhook, /mlops/feedback, /agent/investigate, and /ips/block."),
        ("5. Global Threat Map", "Interactive 3D Three.js Earth globe + 2D Plotly map showing animated missile arcs from attacker countries to SOC Defense HQ.",
         "1) Open Global Threat Map. 2) Filter by Severity or switch between 3D Globe and 2D Radar. 3) Click Pulse Global Threat Stream for demo bursts, or let live attacks from RealTimeDetector automatically appear as [LIVE] arcs. 4) Hover pins for attacker intel or export CSV/JSON.",
         "Calls GET /threat-map/telemetry and POST /threat-map/pulse. RealTimeDetector.evaluate_flow() automatically translates live attack source IPs via threat_intel_engine into geodesic arcs."),
        ("6. Zero-Day Deep Engine", "Unsupervised PyTorch Autoencoder (78-&gt;48-&gt;24-&gt;12-&gt;24-&gt;48-&gt;78) trained only on normal traffic to catch unknown zero-day attacks.",
         "1) Choose a profile (Corporate Benign, Known Attack, Novel Stealth Zero-Day, or Custom Sliders). 2) Run Dual-Engine Fusion to compare Random Forest vs Autoencoder MSE against threshold tau = 0.2618 and inspect Top-5 residual features. Note: Every live flow in RealTimeDetector also runs this engine automatically.",
         "Uses src/zero_day_engine.py (models/zero_day_autoencoder.pt or pure-NumPy zero_day_weights.npz fallback) and /detection/zero-day/* endpoints."),
        ("7. Red vs Blue War-Room", "Live cyber battleground + Active IPS Quarantine Control Center.",
         "1) Pick an attack (SYN Flood, Mirai, Cobalt Strike C2, PortScan, etc.), set intensity/target IP, and click LAUNCH CYBER ATTACK CAMPAIGN. 2) Inspect the 5-phase kill-chain timeline, XAI explanation, and generated iptables/PowerShell/Snort rules. 3) Scroll down to Active IPS Registry to switch App Edge vs Full OS Firewall, manually block/unblock IPs, or click Verify Live Block (HTTP 403 Probe).",
         "Calls POST /simulator/launch (feeding live into RealTimeDetector &amp; Threat Map) and /ips/status, /ips/block, /ips/unblock, /ips/mode, /ips/probe."),
        ("8. MITRE ATT&amp;CK Matrix", "Interactive 14-tactic Enterprise Kill Chain matrix with live session heatmap and remediation playbooks.",
         "1) Open after any live or uploaded detection. 2) Red glowing tiles show triggered techniques with hit counts. 3) Click any technique to read threat actor intel and copy iptables/Snort mitigation rules.",
         "Maps session predictions and attack families against src/mitre_database.py (14 tactics) and soar_engine.py."),
        ("9. Agentic SOC Copilot", "3-tab Autonomous AI War-Room: (1) Native ReAct Tier-2 Investigator, (2) Threat Hunter &amp; PSI Concept Drift Monitor, (3) 4-Agent Hierarchical Swarm.",
         "1) On Tab 1, pick a scenario or live flow and click Run Autonomous Investigation to watch Thought -> Action -> Observation steps. 2) On Tab 2, check PSI drift score and Splunk/Elastic hunting queries. 3) On Tab 3, launch Supervisor + Forensics + ThreatIntel + Remediation swarm and view STIX 2.1 output.",
         "Calls POST /agent/investigate, POST /agent/hunt, and POST /agent/swarm (Groq/Gemini/OpenAI with deterministic rule-based failover if offline)."),
        ("10. Network Topology", "3D WebGL spatial graph connecting internal/external IPs colored by severity (green = safe, red = attack).",
         "1) Open Network Topology. 2) If you uploaded a CSV/PCAP, it maps that file; if no file is loaded, it automatically pulls live flows from /detection/latest; if no live flows exist yet, it shows a clearly labeled simulation topology. 3) Toggle 3D War-Room, 3D Sphere, or 2D Matrix and filter Threats Only.",
         "Reads session_state.explore_df / predictions_df or polls GET /detection/latest to construct Three.js / Plotly network nodes and edges."),
        ("11. ML Insights", "Model evaluation diagnostics: accuracy, precision, recall, F1, confusion matrix, ROC curve, Gini feature importance, plus embedded Adversarial Tester.",
         "1) Open ML Insights to inspect CICIDS-2017 and NSL-KDD training metrics and saved evaluation plots from reports/. 2) Switch to the Adversarial tab to test robustness under perturbations.",
         "Reads models/, reports/*.png, reports/*_model_metrics.txt, and GET /model-info."),
        ("12. Adversarial Red-Team", "Evasion resilience tester checking how well the Random Forest resists Header Padding, Low-and-Slow, TCP Chameleon, and Feature Noise.",
         "1) Select evasion attack vector and perturbation strength (epsilon slider). 2) Click Run Evasion Audit to measure Robustness Index and read recommended tree hardening playbooks.",
         "Calls POST /adversarial/simulate backed by src/adversarial_tester.py."),
        ("13. SOC AI Assistant", "Grounded Retrieval-Augmented Generation (RAG) cybersecurity chatbot.",
         "1) Type any question about NetGuard AI, CICIDS/NSL-KDD models, or mitigation steps (e.g., How to stop a SYN flood?). 2) Read the grounded answer and cited knowledge-base sources.",
         "Calls POST /chat -> backend/rag/retriever.py (TF-IDF persistent vector store) + generator.py (Groq/Gemini/OpenAI/Ollama or local KB fallback)."),
        ("14. Dataset Analysis", "Fast inspector for raw benchmark CSV datasets before or independent of ML classification.",
         "1) Upload a CSV (up to 20MB) or load a sample. 2) Inspect class imbalance, column data types, null counts, and memory footprint.",
         "Calls POST /analyze/dataset (backend/dataset_analyzer.py) and computes pandas schema diagnostics."),
        ("15. Data Visualization Explorer", "Interactive custom chart studio (Scatter, Violin, Correlation Heatmap, Bar, Pie) with outlier inspection.",
         "1) Load any dataset in Live Traffic or Dataset Analysis. 2) Choose chart type, X/Y axes, and color grouping to inspect anomalous feature clusters.",
         "Uses Plotly Express / Graph Objects over cached DataFrames."),
        ("16. Prediction History", "Chronological log of all detection runs in your session with side-by-side Run Comparison and HTML/CSV report export.",
         "1) Run two or more analyses. 2) Open Prediction History to compare total flows, attack rates, and download a dark-themed printable HTML Incident Report.",
         "Persisted locally under frontend/.session_store/netguard_store.json via frontend/persistence.py."),
        ("17. User Alert History", "Multi-tenant SQLite alert ledger + Sensor API Key manager + Phase 4 Notification Deduplication &amp; SMTP Email tester.",
         "1) View alerts saved specifically for your logged-in user (admins can view all tenants) and click Acknowledge/Delete. 2) Expand Live Monitoring Agent Credentials to copy your X-API-Key and exact sensor_agent.py command. 3) Expand Notification Engine to check storm suppression rate or test email delivery.",
         "Calls /alerts, /alerts/stats, /auth/api-key/regenerate, /notifications/suppression-stats, and /notifications/test-email."),
        ("18. Incident Timeline", "Chronological audit trail of key SOC actions (logins, analyses, War-Room campaigns, quarantine blocks).",
         "1) Perform detections or blocks across the console. 2) Open Incident Timeline to review timestamped milestones for viva/audit reporting.",
         "Reads session_state.session_timeline persisted via frontend/persistence.py."),
        ("19. System Status", "Live diagnostic screen showing FastAPI server health, loaded ML models, RAG chunk count, and subsystem readiness.",
         "1) Open System Status before a demo to verify ML Engine, XAI, SOAR, Zero-Day, and RAG Knowledge Base all show Ready.",
         "Calls GET /health, GET /api/status, and GET /detection/zero-day/status."),
        ("20. Settings", "Connection &amp; security control panel to switch Backend URL (Local 127.0.0.1:8000 vs AWS/Render), test latency, or lock console.",
         "1) Open Settings to inspect or override the active Backend API URL and ping /health latency. 2) Toggle console auth lock or sign out.",
         "Updates st.session_state.custom_api_url and frontend/api.py / auth_client.py base URL."),
        ("21. About", "Project credits, academic specifications, architectural summary, and quick links.",
         "Open About for project metadata, version summary, and compliance notes.",
         "Static/metadata presentation panel in frontend/dashboard.py."),
    ]

    for title, what, steps, under in features_21:
        block = KeepTogether([
            Paragraph(title, h2_st),
            Paragraph(f"<b>What It Does:</b> {what}", body_st),
            Paragraph(f"<b>Baby Steps to Use:</b> {steps}", body_st),
            Paragraph(f"<b>Under the Hood:</b> {under}", ParagraphStyle("UnderSt", parent=body_st, textColor=MUTED, spaceAfter=6)),
        ])
        story.append(block)

    story.append(PageBreak())

    # =========================================================================
    # SECTION 5: COMPLETE UP-TO-DATE API REFERENCE
    # =========================================================================
    story.append(Paragraph("5. Up-to-Date FastAPI REST &amp; WebSocket API Reference", h1_st))
    api_rows = [
        ["Method", "Endpoint", "Purpose"],
        ["GET", "/health, /api/status, /model-info", "Health probe, subsystem readiness, and loaded Random Forest schemas."],
        ["POST / GET", "/auth/register, /auth/login, /auth/me, /auth/api-key/regenerate", "User onboarding, JWT login, profile, and X-API-Key rotation."],
        ["GET / POST / DEL", "/alerts, /alerts/stats, /alerts/{id}/acknowledge, /alerts/{id}", "Tenant-isolated alert CRUD backed by SQLite WAL."],
        ["POST", "/predict/cicids, /predict/nsl-kdd", "Single-vector ML classification (78D CICIDS or 41D NSL-KDD)."],
        ["POST", "/analyze/cicids, /analyze/nsl-kdd, /analyze/pcap, /analyze/dataset", "Batch file analysis (.csv, .csv.gz, .zip, .pcap, .pcapng)."],
        ["GET / POST", "/monitor/interfaces, /authorize, /start, /stop, /status, /flows/recent, /simulate-packet-stream", "Authenticated live capture interface control &amp; 78-feature flow buffer."],
        ["WS", "/ws/live-stream", "Bidirectional WebSocket pushing sub-second flow_detection JSON events."],
        ["GET / POST", "/detection/start, /stop, /latest, /stats, /simulate-event", "Real-time detection pipeline lifecycle &amp; recent event feed."],
        ["POST", "/detection/ingest-flow", "Remote sensor_agent.py ingestion endpoint (X-API-Key / Bearer JWT)."],
        ["POST", "/detection/replay-pcap", "Replays .pcap packets live through 78-feature flow builder &amp; RealTimeDetector."],
        ["GET / POST", "/detection/http-telemetry/status, /detection/http-telemetry/toggle", "Control &amp; inspect Npcap-free FastAPI HTTP burst telemetry middleware."],
        ["GET / POST", "/detection/zero-day/status, /score, /fuse", "Autoencoder threshold, MSE residual scoring, and Dual-Engine Fusion."],
        ["GET / POST", "/threat-map/telemetry, /pulse (/detection/threat-map/state, /pulse)", "3D Threat Map live arcs, summary KPIs, and synthetic pulse."],
        ["GET / POST", "/simulator/arsenal, /launch, /quarantine, /quarantine/release", "Red vs Blue War-Room attack emulation &amp; host quarantine."],
        ["GET / POST", "/ips/status, /block, /unblock, /mode, /policy, /allowlist, /audit, /probe", "Active IPS management, allowlist guardrails, and HTTP 403 ASGI probe."],
        ["POST", "/notifications/dispatch, /test-email &amp; GET /suppression-stats", "Sliding-window alert deduplication, Slack/Discord/Teams &amp; SMTP email."],
        ["POST", "/explain, /soar/remediation, /threat-intel/lookup, /alerts/webhook, /mlops/feedback", "TreeSHAP XAI, firewall script generation, Geo-IP, webhooks, and feedback."],
        ["POST", "/agent/investigate, /agent/hunt, /agent/swarm, /chat", "ReAct Tier-2 agent, PSI Drift Hunter, Multi-Agent Swarm, and RAG chatbot."],
        ["POST / GET", "/adversarial/simulate, /forensics/export-package, /optimizer/compress, /downsample, /estimate", "Adversarial evasion audit, SHA-256 ZIP export, and GZIP/downsample optimizer."],
    ]
    story.append(make_table(api_rows, [0.95 * inch, 2.75 * inch, doc.width - 3.7 * inch]))
    story.append(Spacer(1, 12))

    # =========================================================================
    # SECTION 6: DEPLOYMENT & RUNNING GUIDE (WINDOWS LOCAL + REMOTE + AWS EC2)
    # =========================================================================
    story.append(Paragraph("6. Deployment &amp; Quick-Start Operations Guide", h1_st))
    story.append(Paragraph("<b>A. Running Locally on Windows (With Real Wi-Fi/Ethernet Sniffing):</b>", h2_st))
    story.append(Paragraph(
        "1. Install <b>Npcap</b> (https://npcap.com/) with <i>Install Npcap in WinPcap API-compatible Mode</i> checked.<br/>"
        "2. Double-click or run <b>.\\run_soc.bat</b> (run PowerShell/CMD <i>as Administrator</i> if enabling OS Windows Firewall mode).<br/>"
        "3. Open <b>http://localhost:8501</b> -&gt; Live Traffic -&gt; select Wi-Fi/Ethernet -&gt; Authorize -&gt; Start Live Packet Sniffing.",
        body_st,
    ))
    story.append(Paragraph("<b>B. Monitoring Other PCs / Laptop-to-AWS Cloud Streaming:</b>", h2_st))
    story.append(Paragraph(
        "Copy your <b>X-API-Key</b> from User Alert History and run on any monitored laptop or PC:<br/>",
        body_st,
    ))
    story.append(Paragraph("python sensor_agent.py --server https://YOUR_AWS_BACKEND --api-key ng_live_xxx --iface \"Wi-Fi\"", code_st))
    story.append(Spacer(1, 5))
    story.append(Paragraph("<i>(Or without Npcap: python sensor_agent.py --server http://127.0.0.1:8000 --replay data/test/sample_capture.pcap)</i>", body_st))

    story.append(Paragraph("<b>C. AWS EC2 Ubuntu Backend Deployment:</b>", h2_st))
    story.append(Paragraph(
        "1. Pull latest code on EC2: <b>git pull</b><br/>"
        "2. Install system pcap library if sniffing EC2 interface: <b>sudo apt-get install -y libpcap-dev</b><br/>"
        "3. Start FastAPI on port 8000 (use <b>sudo</b> if enabling EC2 NIC sniffing and <b>os_enforce</b> iptables rules):<br/>",
        body_st,
    ))
    story.append(Paragraph("sudo .venv/bin/python -m uvicorn frontend.app:app --host 0.0.0.0 --port 8000", code_st))
    story.append(Spacer(1, 5))
    story.append(Paragraph(
        "4. Point your Streamlit frontend environment variable / secret <b>NETGUARD_API_URL</b> to your AWS backend URL and open port 8000 (or HTTPS 443 via Nginx/Caddy) in the EC2 Security Group.",
        body_st,
    ))

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Generated: {Path(output_path).resolve()}")


if __name__ == "__main__":
    build_complete_pdf()
