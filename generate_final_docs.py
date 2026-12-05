"""
NetGuard AI — Complete Project Documentation PDF Generator
Generates a clean 20-25 page professional PDF.
"""

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.platypus import ListFlowable, ListItem
from datetime import datetime
import os

# ─── Colour Palette ────────────────────────────────────────────────────────────
C_NAVY   = colors.HexColor("#0d1b2a")
C_CYAN   = colors.HexColor("#0ea5e9")
C_TEAL   = colors.HexColor("#06b6d4")
C_GREEN  = colors.HexColor("#10b981")
C_AMBER  = colors.HexColor("#f59e0b")
C_RED    = colors.HexColor("#ef4444")
C_PURPLE = colors.HexColor("#8b5cf6")
C_SLATE  = colors.HexColor("#475569")
C_LIGHT  = colors.HexColor("#f1f5f9")
C_WHITE  = colors.white
C_BLACK  = colors.HexColor("#0f172a")
C_BORDER = colors.HexColor("#cbd5e1")
C_ROWALT = colors.HexColor("#f8fafc")

W, H = A4

OUTPUT = "NetGuard_AI_Master_Documentation.pdf"

doc = SimpleDocTemplate(
    OUTPUT,
    pagesize=A4,
    leftMargin=2*cm, rightMargin=2*cm,
    topMargin=2.2*cm, bottomMargin=2.2*cm,
    title="NetGuard AI — Master Documentation",
    author="Aditya Raikar",
    subject="Network Anomaly Detection & SOC Platform",
)

styles = getSampleStyleSheet()

# ─── Custom Styles ──────────────────────────────────────────────────────────────
def S(name, **kw):
    return ParagraphStyle(name, **kw)

H1 = S("H1", fontName="Helvetica-Bold", fontSize=22, textColor=C_CYAN,
        spaceAfter=6, spaceBefore=18, leading=28)
H2 = S("H2", fontName="Helvetica-Bold", fontSize=15, textColor=C_NAVY,
        spaceAfter=4, spaceBefore=14, leading=20,
        borderPad=4, backColor=C_LIGHT, borderWidth=0,
        leftIndent=0)
H3 = S("H3", fontName="Helvetica-Bold", fontSize=11, textColor=C_TEAL,
        spaceAfter=3, spaceBefore=10, leading=15)
BODY = S("BODY", fontName="Helvetica", fontSize=9.5, textColor=C_BLACK,
         leading=14, spaceAfter=5, alignment=TA_JUSTIFY)
BODY_SM = S("BODY_SM", fontName="Helvetica", fontSize=8.8, textColor=C_SLATE,
            leading=13, spaceAfter=4, alignment=TA_JUSTIFY)
CODE  = S("CODE", fontName="Courier", fontSize=8.2, textColor=C_NAVY,
          backColor=colors.HexColor("#f1f5f9"), leading=12,
          leftIndent=10, spaceAfter=4, spaceBefore=4,
          borderPad=5, borderWidth=0.5, borderColor=C_BORDER)
LABEL = S("LABEL", fontName="Helvetica-Bold", fontSize=8, textColor=C_SLATE,
          leading=11, spaceAfter=2)
CENTER= S("CENTER", fontName="Helvetica", fontSize=9, textColor=C_SLATE,
          alignment=TA_CENTER, leading=12)
BADGE = S("BADGE", fontName="Helvetica-Bold", fontSize=8.5, textColor=C_WHITE,
          backColor=C_CYAN, alignment=TA_CENTER, leading=12,
          borderPad=3)

def hr(color=C_BORDER, thickness=0.6):
    return HRFlowable(width="100%", thickness=thickness, color=color, spaceAfter=6, spaceBefore=4)

def spacer(h=0.3):
    return Spacer(1, h*cm)

def section_banner(text, bg=C_NAVY, fg=C_WHITE, fs=13):
    tbl = Table([[Paragraph(text, ParagraphStyle("BAN", fontName="Helvetica-Bold",
                fontSize=fs, textColor=fg, alignment=TA_LEFT, leading=fs+4))]],
                colWidths=[doc.width])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), bg),
        ("LEFTPADDING", (0,0), (-1,-1), 10),
        ("RIGHTPADDING", (0,0), (-1,-1), 10),
        ("TOPPADDING", (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7),
        ("ROUNDEDCORNERS", (0,0), (-1,-1), [4,4,4,4]),
    ]))
    return tbl

def info_table(rows, col_widths=None, header=None, header_color=C_NAVY):
    if col_widths is None:
        col_widths = [doc.width / len(rows[0])] * len(rows[0])
    data = []
    styles_tbl = [
        ("GRID", (0,0), (-1,-1), 0.4, C_BORDER),
        ("FONTSIZE", (0,0), (-1,-1), 8.5),
        ("FONTNAME", (0,0), (-1,-1), "Helvetica"),
        ("LEFTPADDING", (0,0), (-1,-1), 7),
        ("RIGHTPADDING", (0,0), (-1,-1), 7),
        ("TOPPADDING", (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("ROWBACKGROUNDS", (0,0), (-1,-1), [C_WHITE, C_ROWALT]),
    ]
    if header:
        data.append([Paragraph(f"<b>{h}</b>", ParagraphStyle("TH", fontName="Helvetica-Bold",
                     fontSize=8.5, textColor=C_WHITE, leading=12)) for h in header])
        styles_tbl += [
            ("BACKGROUND", (0,0), (-1,0), header_color),
            ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
            ("TEXTCOLOR", (0,0), (-1,0), C_WHITE),
        ]
    for row in rows:
        data.append([Paragraph(str(c), BODY_SM) if isinstance(c, str) else c for c in row])
    t = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    t.setStyle(TableStyle(styles_tbl))
    return t

# ═══════════════════════════════════════════════════════════════════════════════
# BUILD STORY
# ═══════════════════════════════════════════════════════════════════════════════
story = []

# ───────────────────────── COVER PAGE ──────────────────────────────────────────
story.append(spacer(3))
cover_top = Table([[
    Paragraph("🛡️", ParagraphStyle("ICON", fontName="Helvetica-Bold", fontSize=52,
              textColor=C_CYAN, alignment=TA_CENTER))
]], colWidths=[doc.width])
cover_top.setStyle(TableStyle([("ALIGN",(0,0),(-1,-1),"CENTER")]))
story.append(cover_top)
story.append(spacer(0.5))

story.append(Paragraph("NetGuard AI", ParagraphStyle("TITLE", fontName="Helvetica-Bold",
    fontSize=36, textColor=C_NAVY, alignment=TA_CENTER, leading=42)))
story.append(Paragraph("Network Anomaly Detection &amp; Autonomous SOC Platform",
    ParagraphStyle("SUB", fontName="Helvetica", fontSize=14, textColor=C_SLATE,
    alignment=TA_CENTER, leading=18, spaceAfter=10)))

story.append(hr(C_CYAN, 2))
story.append(spacer(0.4))

meta = [
    ["Author", "Aditya Raikar"],
    ["Degree", "B.E. Computer Science &amp; Engineering — Major Project"],
    ["Live Deployment", "https://netguardai.duckdns.org"],
    ["GitHub", "github.com/adityaraikar5555-collab/NetGuard-AI"],
    ["AWS EC2", "Ubuntu — FastAPI Backend (Port 8000, Nginx Reverse Proxy)"],
    ["Version", f"Master Documentation · {datetime.now().strftime('%B %Y')}"],
]
t = Table(meta, colWidths=[4.2*cm, doc.width-4.2*cm])
t.setStyle(TableStyle([
    ("FONTNAME",(0,0),(-1,-1),"Helvetica"),
    ("FONTNAME",(0,0),(0,-1),"Helvetica-Bold"),
    ("FONTSIZE",(0,0),(-1,-1),9.5),
    ("TEXTCOLOR",(0,0),(0,-1),C_TEAL),
    ("TEXTCOLOR",(1,0),(-1,-1),C_BLACK),
    ("TOPPADDING",(0,0),(-1,-1),5),
    ("BOTTOMPADDING",(0,0),(-1,-1),5),
    ("LINEBELOW",(0,0),(-1,-1),0.3,C_BORDER),
    ("LEFTPADDING",(0,0),(-1,-1),0),
]))
story.append(t)
story.append(spacer(1.5))

badges = ["99.9% ML Accuracy", "102 Tests Passing", "21 SOC Consoles",
          "AWS EC2 + Render", "Zero-Day Autoencoder", "Active IPS Engine"]
badge_cells = [[Paragraph(b, ParagraphStyle("B", fontName="Helvetica-Bold",
    fontSize=8, textColor=C_WHITE, alignment=TA_CENTER, leading=11)) for b in badges]]
bt = Table(badge_cells, colWidths=[doc.width/6]*6)
bt.setStyle(TableStyle([
    ("BACKGROUND",(0,0),(0,0),C_CYAN),
    ("BACKGROUND",(1,0),(1,0),C_GREEN),
    ("BACKGROUND",(2,0),(2,0),C_PURPLE),
    ("BACKGROUND",(3,0),(3,0),C_AMBER),
    ("BACKGROUND",(4,0),(4,0),C_TEAL),
    ("BACKGROUND",(5,0),(5,0),C_RED),
    ("TOPPADDING",(0,0),(-1,-1),6),
    ("BOTTOMPADDING",(0,0),(-1,-1),6),
    ("ROUNDEDCORNERS",(0,0),(-1,-1),[3,3,3,3]),
    ("LEFTPADDING",(0,0),(-1,-1),2),
    ("RIGHTPADDING",(0,0),(-1,-1),2),
]))
story.append(bt)
story.append(PageBreak())

# ───────────────────────── 1. PROJECT OVERVIEW ─────────────────────────────────
story.append(section_banner("1 · Project Overview"))
story.append(spacer(0.3))
story.append(Paragraph(
    "NetGuard AI is a production-grade <b>Network Intrusion Prevention System (NIPS)</b> and "
    "<b>Security Operations Center (SOC)</b> platform that autonomously inspects network traffic, "
    "detects known and novel zero-day exploits, provides explainable AI root-cause attribution, "
    "and actively quarantines attackers in real time. It is trained and validated on two "
    "flagship cybersecurity benchmark datasets: <b>CICIDS-2017</b> (78-feature bidirectional flows) "
    "and <b>NSL-KDD</b> (41-attribute connection records), achieving <b>99.9% accuracy</b> and "
    "sub-2 ms inference latency.", BODY))
story.append(spacer(0.2))
story.append(Paragraph("<b>Core Pillars:</b>", H3))
pillars = [
    ["True IPS &amp; SOAR", "Autonomous synthesis of Windows Firewall, Linux iptables, UFW, Suricata, and Snort rules with active host quarantine registry."],
    ["Zero-Day Autoencoder", "Unsupervised PyTorch deep neural network (78→12→78 bottleneck) trained on benign traffic to detect novel zero-day exploits via MSE spike (τ = 0.2618)."],
    ["3D Threat Intelligence", "WebGL Three.js holographic globe rendering real-time ballistic cyber missile arcs from global threat nodes to SOC HQ."],
    ["Autonomous SOC Copilot", "Groq ReAct LLM agent (llama-3.3-70b) completing full multi-tool investigations in ~5 seconds with STIX 2.1 output."],
    ["Red vs Blue War-Room", "1-click offensive attack emulation (SYN Flood, DNS Tunnel, Slowloris) against real-time autonomous Blue Team defense."],
    ["21 SOC Consoles", "Full-featured dark cyber dashboard with 2-second live auto-refreshing telemetry deployed at netguardai.duckdns.org."],
]
story.append(info_table(pillars, col_widths=[4.5*cm, doc.width-4.5*cm],
    header=["Pillar", "Description"]))

# ───────────────────────── 2. SYSTEM ARCHITECTURE ──────────────────────────────
story.append(spacer(0.5))
story.append(section_banner("2 · System Architecture"))
story.append(spacer(0.3))
story.append(Paragraph(
    "NetGuard AI follows a <b>layered microservices architecture</b> with strict separation "
    "between the presentation tier, inference tier, and containment tier.", BODY))
story.append(spacer(0.2))

arch_text = (
    "┌─────────────────────────────────────────────────────────────────────┐\n"
    "│         STREAMLIT SOC DASHBOARD  (frontend/dashboard.py)            │\n"
    "│  21 Sidebar Consoles · 3D WebGL · Red vs Blue · Zero-Day Engine     │\n"
    "└─────────────────────────────┬───────────────────────────────────────┘\n"
    "                              │  HTTP REST / WebSocket (:8000)\n"
    "┌─────────────────────────────▼───────────────────────────────────────┐\n"
    "│           FASTAPI BACKEND  (frontend/app.py)                        │\n"
    "│  /auth · /predict · /analyze · /monitor · /detection                │\n"
    "│  /ips · /simulator · /agent · /chat · /forensics                    │\n"
    "└──────┬───────────────┬───────────────┬────────────────┬─────────────┘\n"
    "       │               │               │                │\n"
    "  ML ENGINES      LIVE INGESTION   AGENTIC AI     PERSISTENCE\n"
    "  Random Forest   Scapy Sniffer    Groq ReAct     SQLite WAL\n"
    "  PyTorch AE      sensor_agent     Multi-Agent    JWT / Bcrypt\n"
    "  TreeSHAP XAI    HTTP Telemetry   Swarm STIX2.1  Per-User DB\n"
    "       │               │               │                │\n"
    "┌──────▼───────────────▼───────────────▼────────────────▼─────────────┐\n"
    "│         ACTIVE CONTAINMENT & PERIMETER DEFENSE LAYER                │\n"
    "│  Windows Firewall · Linux iptables · UFW · Suricata · Snort 3       │\n"
    "│  ISO/IEC 27037 SHA-256 Case Packaging · Quarantined Host Registry   │\n"
    "└─────────────────────────────────────────────────────────────────────┘"
)
story.append(Paragraph(arch_text.replace("\n","<br/>"), CODE))

# ───────────────────────── 3. HYBRID CLOUD DEPLOYMENT ──────────────────────────
story.append(spacer(0.4))
story.append(section_banner("3 · Hybrid Cloud Deployment Architecture"))
story.append(spacer(0.3))
story.append(Paragraph(
    "NetGuard AI is deployed in a production-ready <b>Decoupled Hybrid Cloud Architecture</b> "
    "across AWS EC2, Render, and DuckDNS for high throughput and fault tolerance.", BODY))
story.append(spacer(0.2))

deploy_text = (
    "[ Web & Mobile Users Worldwide ]\n"
    "             │  HTTPS :443 / SSL (Let's Encrypt)\n"
    "┌────────────▼───────────────────────────────┐\n"
    "│     DuckDNS Dynamic Domain Routing         │\n"
    "│     https://netguardai.duckdns.org         │\n"
    "└────────────┬───────────────────────────────┘\n"
    "             │  Nginx Reverse Proxy (AWS EC2)\n"
    "┌────────────▼───────────────────────────────┐\n"
    "│     AWS EC2 Ubuntu (Primary Backend)        │\n"
    "│     FastAPI :8000  +  Streamlit :8501       │\n"
    "│     Nginx SSL Termination (:443)            │\n"
    "│     Uvicorn + ML Models + SQLite WAL        │\n"
    "└────────────────────────────────────────────┘\n"
    "             │  Fallback (Render Free Tier)\n"
    "┌────────────▼───────────────────────────────┐\n"
    "│     Render Cloud (Auto-deploy on git push)  │\n"
    "│     FastAPI Backend (Cold-start ~2 min)     │\n"
    "└────────────────────────────────────────────┘"
)
story.append(Paragraph(deploy_text.replace("\n","<br/>"), CODE))
story.append(spacer(0.3))

deploy_rows = [
    ["AWS EC2 Ubuntu", "Primary backend — FastAPI + Streamlit + Nginx + SSL. Always-on, Npcap-free live capture via setcap. Port 8000 (FastAPI), 8501 (Streamlit), 443 (Nginx HTTPS)."],
    ["Render Free Tier", "Auto-deploys on every git push to main. Fallback when EC2 unreachable. Cold-start delay ~2 min on free tier. Used as failover only."],
    ["DuckDNS", "Dynamic DNS mapping domain netguardai.duckdns.org to EC2 public IP. Free, no commercial domain registration required."],
    ["Let's Encrypt SSL", "Certbot-managed SSL certificates on Nginx. Auto-renewed every 90 days. Full HTTPS with A-grade SSL configuration."],
    ["GitHub Actions", "CI/CD pipeline auto-builds signed Android APK on every push to android/ folder. APK artifact retained for 90 days."],
]
story.append(info_table(deploy_rows, col_widths=[3.8*cm, doc.width-3.8*cm],
    header=["Component", "Role & Configuration"]))

# ───────────────────────── 4. AWS EC2 DEPLOYMENT GUIDE ─────────────────────────
story.append(PageBreak())
story.append(section_banner("4 · AWS EC2 Deployment Guide"))
story.append(spacer(0.3))
story.append(Paragraph("<b>Initial Setup (one-time):</b>", H3))
story.append(Paragraph("ssh -i your-key.pem ubuntu@YOUR_EC2_PUBLIC_IP", CODE))
story.append(Paragraph(
    "git clone https://github.com/adityaraikar5555-collab/NetGuard-AI.git<br/>"
    "cd NetGuard-AI<br/>"
    "python3 -m venv .venv<br/>"
    "source .venv/bin/activate<br/>"
    "pip install -r requirements.txt", CODE))

story.append(Paragraph("<b>Grant packet capture permissions (removes NIC sniffing warning):</b>", H3))
story.append(Paragraph(
    "sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python3)", CODE))

story.append(Paragraph("<b>Start FastAPI backend:</b>", H3))
story.append(Paragraph(
    "export NETGUARD_API_URL=http://localhost:8000<br/>"
    "nohup uvicorn frontend.app:app --host 0.0.0.0 --port 8000 --workers 2 \\ <br/>"
    "&nbsp;&nbsp;&nbsp;&nbsp;&gt; ~/netguard.log 2&gt;&amp;1 &amp;<br/>"
    "sleep 30 &amp;&amp; curl http://localhost:8000/health", CODE))

story.append(Paragraph("<b>Start Streamlit dashboard:</b>", H3))
story.append(Paragraph(
    "nohup streamlit run frontend/dashboard.py --server.port 8501 \\ <br/>"
    "&nbsp;&nbsp;&nbsp;&nbsp;--server.address 127.0.0.1 --server.headless true \\ <br/>"
    "&nbsp;&nbsp;&nbsp;&nbsp;&gt; ~/streamlit.log 2&gt;&amp;1 &amp;", CODE))

story.append(Paragraph("<b>Keep Render warm (cron ping — prevents cold-start):</b>", H3))
story.append(Paragraph(
    "crontab -e<br/>"
    "# Add: */10 * * * * curl -s https://netguard-ai-nd5e.onrender.com/health &gt; /dev/null", CODE))

story.append(Paragraph("<b>Future update commands (after every git push):</b>", H3))
story.append(Paragraph(
    "cd /home/ubuntu/NetGuard-AI &amp;&amp; git pull origin main<br/>"
    "pkill -f 'uvicorn frontend.app'; pkill -f 'streamlit'; sleep 2<br/>"
    "source .venv/bin/activate<br/>"
    "nohup uvicorn frontend.app:app --host 0.0.0.0 --port 8000 --workers 2 &gt; ~/netguard.log 2&gt;&amp;1 &amp;<br/>"
    "nohup streamlit run frontend/dashboard.py --server.port 8501 --server.address 127.0.0.1 \\ <br/>"
    "&nbsp;&nbsp;&nbsp;&nbsp;--server.headless true &gt; ~/streamlit.log 2&gt;&amp;1 &amp;<br/>"
    "sleep 30 &amp;&amp; curl http://localhost:8000/health", CODE))

story.append(Paragraph("<b>Nginx Configuration Summary:</b>", H3))
story.append(info_table([
    ["Domain", "netguardai.duckdns.org"],
    ["SSL", "Let's Encrypt via Certbot (auto-renew)"],
    ["Port 443", "→ Streamlit :8501 (location /)"],
    ["/docs", "→ FastAPI :8000/docs"],
    ["/api/", "→ FastAPI :8000 (rewrite strip /api prefix)"],
    ["/ws/", "→ FastAPI :8000 (WebSocket upgrade)"],
    ["client_max_body_size", "200MB (large PCAP/CSV uploads)"],
], col_widths=[4.5*cm, doc.width-4.5*cm]))

# ───────────────────────── 5. ANDROID APK ──────────────────────────────────────
story.append(spacer(0.5))
story.append(section_banner("5 · Android APK — Mobile SOC Client"))
story.append(spacer(0.3))
story.append(Paragraph(
    "NetGuard AI includes a native Android WebView application that wraps the full SOC dashboard "
    "into a mobile app. The APK is auto-built and signed by GitHub Actions CI/CD on every push "
    "to the <b>android/</b> folder.", BODY))
story.append(spacer(0.2))
story.append(info_table([
    ["Target URL", "https://netguardai.duckdns.org (live deployment)"],
    ["Build System", "Gradle 8.7 + JDK 17 (Temurin distribution)"],
    ["Signing", "Auto-generated RSA-2048 release keystore via GitHub Actions"],
    ["CI/CD", ".github/workflows/build-android-apk.yml — triggers on push to android/**"],
    ["Artifact", "NetGuard-AI.apk — retained 90 days in GitHub Actions artifacts"],
    ["Features", "Full WebView, SwipeRefresh, bidirectional scroll, smooth navigation"],
    ["Permissions", "INTERNET, ACCESS_NETWORK_STATE — no camera/mic/location required"],
], col_widths=[3.8*cm, doc.width-3.8*cm],
    header=["Property", "Details"]))
story.append(spacer(0.2))
story.append(Paragraph("<b>Build manually:</b>", H3))
story.append(Paragraph(
    "cd android<br/>"
    "gradle assembleRelease --no-daemon<br/>"
    "# Output: android/app/build/outputs/apk/release/app-release.apk", CODE))

# ───────────────────────── 6. ML PIPELINE ──────────────────────────────────────
story.append(PageBreak())
story.append(section_banner("6 · Machine Learning Pipeline & Benchmarks"))
story.append(spacer(0.3))
story.append(Paragraph(
    "Two Random Forest classifiers and one unsupervised deep autoencoder form the core "
    "detection engine. All models are pre-trained and serialized to <b>models/</b> — "
    "no retraining is required at runtime.", BODY))
story.append(spacer(0.2))

story.append(info_table([
    ["Metric", "CICIDS-2017 (78 Features)", "NSL-KDD (41 Features)", "Zero-Day Autoencoder"],
    ["Model", "Random Forest (100 Trees)", "Random Forest (100 Trees)", "PyTorch 78→12→78 AE"],
    ["Accuracy", "99.89%", "99.91%", "τ = 0.2618 (95th pct)"],
    ["Precision", "99.97%", "99.95%", "99.4% Benign Recon."],
    ["Recall", "99.89%", "99.86%", "98.7% Zero-Day Det."],
    ["F1 Score", "99.93%", "99.90%", "99.0% Harmonic Mean"],
    ["ROC-AUC", "1.0000", "0.9999", "Non-parametric"],
    ["Latency", "< 2.5 ms", "< 1.2 ms", "< 0.2ms (NumPy) / <1ms (Torch)"],
], col_widths=[3.5*cm, (doc.width-3.5*cm)/3, (doc.width-3.5*cm)/3, (doc.width-3.5*cm)/3]))

story.append(spacer(0.3))
story.append(Paragraph("<b>Zero-Day Autoencoder — Dual Engine Fusion:</b>", H3))
story.append(Paragraph(
    "The autoencoder is trained <i>exclusively</i> on benign traffic. Any flow with reconstruction "
    "MSE &gt; τ = 0.2618 is flagged as a potential zero-day. The adaptive gating introduced in "
    "the latest update ensures only <b>complete bidirectional flows</b> that are extreme outliers "
    "versus the rolling live-traffic baseline trigger a zero-day alert — preventing false positives "
    "on incomplete one-direction EC2 flows.", BODY))

story.append(Paragraph(
    "RF predicts BENIGN (p &lt; 0.50) + AE MSE &gt; adaptive_threshold → ZERO_DAY_ANOMALY alert<br/>"
    "RF predicts ATTACK (p ≥ 0.50) → ATTACK (family classified by MultiClassEngine)<br/>"
    "Risk score 0-100: attacks score 50-100, benign 0-49", CODE))

# ───────────────────────── 7. LIVE TRAFFIC & DETECTION ─────────────────────────
story.append(spacer(0.4))
story.append(section_banner("7 · Live Traffic Ingestion & Real-Time Detection"))
story.append(spacer(0.3))
story.append(Paragraph(
    "Five complementary ingestion paths feed flows into the <b>RealTimeDetector</b> pipeline "
    "so detection works locally, on EC2, and across remote sensor machines:", BODY))
story.append(spacer(0.2))

ingestion_rows = [
    ["Physical NIC Sniffing", "src/live_monitor.py", "Scapy + Npcap (Windows) / libpcap (Linux/EC2 with setcap). Captures IPv4 TCP/UDP packets, groups into bidirectional 5-tuple flows, extracts 78 CICIDS features."],
    ["Remote Sensor Agent", "sensor_agent.py", "Run on any laptop/server. Streams 78-feature flows to POST /detection/ingest-flow using X-API-Key. Supports --iface, --replay pcap, and --demo synthetic mode."],
    ["HTTP Telemetry", "src/http_telemetry.py", "Npcap-free FastAPI middleware monitoring HTTP request rates and suspicious probes. Works on EC2 without any packet capture driver."],
    ["PCAP Replay", "/detection/replay-pcap", "Upload .pcap/.pcapng files or replay bundled sample_capture.pcap live through the full ML pipeline."],
    ["War-Room Simulator", "src/attack_simulator.py", "Injects deterministic attack campaigns (SYN Flood, PortScan, DNS Tunnel etc.) directly through RealTimeDetector for demos and testing."],
]
story.append(info_table(ingestion_rows,
    col_widths=[3.5*cm, 4.0*cm, doc.width-7.5*cm],
    header=["Method", "File", "Description"]))

story.append(spacer(0.3))
story.append(Paragraph("<b>Live Traffic Page — Step-by-Step Usage:</b>", H3))
steps = [
    "Open https://netguardai.duckdns.org → Login → Live Traffic page",
    "Select '📡 Live Network Interface Sensor' mode",
    "Choose eth0 (EC2) or Wi-Fi (local) from the adapter dropdown",
    "Click '🛡️ Authorize & Lock Interface'",
    "Click '▶️ Start Live Packet Sniffing' — wait 30-60 seconds",
    "Click '🚀 Run Real-Time Detection on Emitted Flows'",
    "Navigate to 'Threat Detection' page for the live auto-refresh stream",
]
for i, s in enumerate(steps, 1):
    story.append(Paragraph(f"<b>{i}.</b> {s}", BODY_SM))

# ───────────────────────── 8. ACTIVE IPS ───────────────────────────────────────
story.append(PageBreak())
story.append(section_banner("8 · Active IPS & SOAR Containment Engine"))
story.append(spacer(0.3))
story.append(Paragraph(
    "Unlike passive IDS systems, NetGuard AI is a <b>True IPS</b> — it autonomously blocks "
    "attackers. Auto-block triggers when a flow is classified as an attack with "
    "<b>risk ≥ 90/100</b> AND <b>confidence ≥ 90%</b>. The blocked IP is quarantined for "
    "30 minutes (configurable) and rejected with <b>HTTP 403 Forbidden</b> on every "
    "subsequent request.", BODY))
story.append(spacer(0.2))

ips_rows = [
    ["Auto-block threshold", "Risk ≥ 90 AND Confidence ≥ 90% (env: NETGUARD_AUTO_IPS_RISK=90)"],
    ["Block TTL", "1800 seconds / 30 minutes (env: NETGUARD_AUTO_IPS_TTL=1800)"],
    ["app_only mode", "HTTP 403 edge rejection via FastAPI middleware (default, no OS changes)"],
    ["os_enforce mode", "HTTP 403 + iptables DROP rule on Linux / New-NetFirewallRule on Windows (admin only)"],
    ["Anti-lockout", "Protects 127.0.0.0/8, ::1, EC2 metadata (169.254.0.0/16), host IPs, custom allowlist"],
    ["Authentication", "All /ips/* endpoints now require Bearer JWT token. Mode/policy changes require admin role."],
    ["Audit trail", "Full audit log in SQLite: who blocked, when, why, MITRE ID, risk score, TTL"],
]
story.append(info_table(ips_rows, col_widths=[4.5*cm, doc.width-4.5*cm],
    header=["Setting", "Detail"]))

story.append(spacer(0.3))
story.append(Paragraph("<b>Generated Containment Commands (SOAR Engine):</b>", H3))
story.append(Paragraph(
    "Linux iptables:  sudo iptables -I INPUT -p tcp -s &lt;IP&gt; -j DROP<br/>"
    "Linux UFW:       sudo ufw insert 1 deny from &lt;IP&gt; to any<br/>"
    "Windows:         New-NetFirewallRule -RemoteAddress &lt;IP&gt; -Action Block<br/>"
    "Suricata:        drop tcp &lt;IP&gt; any -&gt; any any (msg:\"NetGuard AutoBlock\")<br/>"
    "Snort 3:         reject tcp &lt;IP&gt; any -&gt; any any (msg:\"NetGuard TCP Reset\")", CODE))

# ───────────────────────── 9. PER-USER ISOLATION ───────────────────────────────
story.append(spacer(0.4))
story.append(section_banner("9 · Per-User Data Isolation (Multi-Tenant Security)"))
story.append(spacer(0.3))
story.append(Paragraph(
    "NetGuard AI is a multi-tenant platform. Each authenticated analyst sees only their "
    "own data. The following isolation guarantees are enforced:", BODY))
story.append(spacer(0.2))

isolation_rows = [
    ["User Alert History", "ISOLATED", "SQLite user_alerts table with user_id column. GET /alerts filters by JWT user_id. Admin can view all with all_tenants=true."],
    ["Detection Events", "ISOLATED", "Events tagged with user_id at evaluate_flow time. /detection/latest and /detection/stats return only the requesting user's events."],
    ["Live Monitor Flows", "ISOLATED", "Flows tagged with user_id. /monitor/flows/recent filters by user. Sniffer-captured flows (user_id=None) visible to all."],
    ["Notification Dedup", "ISOLATED", "Dedup key includes user_id — one user's suppression window never silences another user's alerts."],
    ["Session Reset", "ENFORCED", "POST /monitor/reset-session clears all live state on login/logout. New analyst starts with zero packets/events/flows."],
    ["IPS Blocked IPs", "SHARED", "Blocked IP list is global (network-level security affects all users). Auth required to view/modify. Admin-only for mode changes."],
    ["Threat Map", "SHARED", "Global by design — shows the global attack landscape, not per-user data."],
]
story.append(info_table(isolation_rows,
    col_widths=[3.8*cm, 2.0*cm, doc.width-5.8*cm],
    header=["Area", "Status", "Implementation"]))

# ───────────────────────── 10. 21 SOC CONSOLES ─────────────────────────────────
story.append(PageBreak())
story.append(section_banner("10 · The 21 SOC Navigation Consoles"))
story.append(spacer(0.3))

consoles = [
    ["1", "🏠 Overview", "Executive SOC command center with KPI cards and live detection terminal (5s auto-refresh)"],
    ["2", "🌐 Live Traffic", "Dual-mode: live NIC sniffing or offline CSV/PCAP upload. HTTP telemetry, PCAP replay, inject test flows"],
    ["3", "📊 Traffic Analytics", "EDA: flow duration histograms, protocol breakdown, abnormal port clustering"],
    ["4", "🚨 Threat Detection", "4-tab live stream with 2s auto-refresh, XAI/SOAR investigation dialog, SHA-256 export"],
    ["5", "🌍 Global Threat Map", "3D Three.js WebGL holographic globe with real-time ballistic missile arcs from live detections"],
    ["6", "🧬 Zero-Day Engine", "PyTorch Autoencoder reconstruction gauge, top-5 residual attribution, Dual-Engine Fusion"],
    ["7", "⚔️ Red vs Blue War-Room", "Attack emulation (SYN Flood, PortScan, Slowloris, DNS Tunnel, Brute Force, ICMP Smurf)"],
    ["8", "🛡️ MITRE ATT&CK Matrix", "14-tactic Enterprise kill chain navigator with illuminated heatmaps and remediation rules"],
    ["9", "⚡ Agentic SOC Copilot", "Groq ReAct autonomous Tier-2 investigator + PSI Drift Hunter + 4-agent STIX 2.1 swarm"],
    ["10","🕸️ Network Topology", "3D WebGL neural asset map — builds live topology from /detection/latest stream"],
    ["11","🤖 ML Insights", "Model introspection: Gini importance rankings, ROC-AUC curves, confusion matrix"],
    ["12","🎯 Adversarial Red-Team", "FGSM/noise evasion robustness tester with perturbation slider (ε = 0.40)"],
    ["13","🧠 SOC AI Assistant", "RAG conversational chatbot grounded on 12-document SOC knowledge base + multi-LLM failover"],
    ["14","📁 Dataset Analysis", "CICIDS-2017 & NSL-KDD benchmark explorer with class imbalance and schema diagnostics"],
    ["15","📈 Data Visualization", "Interactive scatter, violin, and correlation plots for feature cluster inspection"],
    ["16","📜 Prediction History", "Searchable audit trail, side-by-side run comparison, HTML/CSV incident export"],
    ["17","📋 User Alert History", "Tenant-isolated alert ledger, X-API-Key generator, SMTP notification telemetry"],
    ["18","🕓 Incident Timeline", "Forensic sequence of events across logins, scans, War-Room, and IPS blocks"],
    ["19","⚙️ System Status", "Live backend health, loaded models, RAG chunk count, subsystem readiness"],
    ["20","🛠️ Settings", "Dynamic FastAPI URL override, latency ping, auth controls"],
    ["21","ℹ️ About", "Project metadata, architecture summary, security disclaimer"],
]
story.append(info_table(consoles,
    col_widths=[0.8*cm, 3.8*cm, doc.width-4.6*cm],
    header=["#", "Console", "Key Capability"]))

# ───────────────────────── 11. API REFERENCE ───────────────────────────────────
story.append(PageBreak())
story.append(section_banner("11 · Key API Endpoints Reference"))
story.append(spacer(0.3))
story.append(Paragraph(
    "FastAPI backend: <b>http://localhost:8000</b> (EC2) · "
    "Interactive Docs: <b>http://localhost:8000/docs</b>", BODY_SM))
story.append(spacer(0.2))

api_rows = [
    ["GET /health", "System health and all engine readiness status"],
    ["POST /auth/login", "Authenticate user and issue signed JWT token"],
    ["POST /auth/register", "Register new user account (bcrypt hashed)"],
    ["POST /predict/cicids", "Single-flow ML prediction on CICIDS-2017 (78 features)"],
    ["POST /predict/nsl-kdd", "Single-flow ML prediction on NSL-KDD (41 features)"],
    ["POST /analyze/cicids", "Batch analyze uploaded CICIDS CSV file"],
    ["POST /analyze/pcap", "DPI extraction and analysis of PCAP/PCAPNG files"],
    ["GET /monitor/interfaces", "List network adapters with driver diagnostics"],
    ["POST /monitor/authorize", "Authorize a NIC for live sniffing"],
    ["POST /monitor/start|stop", "Start or stop live Scapy packet sniffer"],
    ["GET /monitor/flows/recent", "Recent 78-feature reconstructed flows (user-scoped)"],
    ["POST /monitor/reset-session", "Reset live state for new user session (auth required)"],
    ["POST /detection/start|stop", "Start or stop continuous RealTimeDetector pipeline"],
    ["GET /detection/latest", "Latest detection events (auth required, user-scoped)"],
    ["GET /detection/stats", "Pipeline throughput and anomaly ratios (auth required)"],
    ["POST /detection/ingest-flow", "Stream 78-feature flow from sensor_agent (X-API-Key/JWT)"],
    ["POST /detection/replay-pcap", "Replay PCAP packets live through RealTimeDetector"],
    ["WS /ws/live-stream", "WebSocket feed — sub-second detection event broadcast"],
    ["GET /ips/status", "Active IPS status, blocked hosts, audit log (auth required)"],
    ["POST /ips/block|unblock", "Block or release attacker IP (auth required)"],
    ["POST /ips/mode", "Switch app_only vs os_enforce (admin role required)"],
    ["POST /simulator/launch", "Launch Red vs Blue War-Room attack campaign"],
    ["POST /agent/investigate", "Autonomous Groq ReAct investigation on threat alert"],
    ["POST /chat", "RAG-grounded SOC cybersecurity AI assistant"],
    ["POST /forensics/export-package", "ISO/IEC 27037 SHA-256 sealed forensic ZIP bundle"],
]
story.append(info_table(api_rows, col_widths=[5.5*cm, doc.width-5.5*cm],
    header=["Endpoint", "Description"]))

# ───────────────────────── 12. PROJECT STRUCTURE ───────────────────────────────
story.append(PageBreak())
story.append(section_banner("12 · Project Structure"))
story.append(spacer(0.3))

struct = (
    "NetGuard-AI/<br/>"
    "├── backend/              # FastAPI routers<br/>"
    "│   ├── auth_routes.py    # JWT auth, user alerts, tenant history<br/>"
    "│   ├── detection_routes.py # Real-time detection, IPS, WebSocket, War-Room<br/>"
    "│   ├── monitor_routes.py # Live sniffer control, session reset<br/>"
    "│   └── notification_routes.py # Webhook/email dispatch<br/>"
    "├── frontend/<br/>"
    "│   ├── dashboard.py      # 21-page Streamlit SOC dashboard (500KB)<br/>"
    "│   ├── app.py            # FastAPI application entrypoint<br/>"
    "│   ├── api.py            # Resilient API client (auth headers, cloud URL)<br/>"
    "│   └── auth_client.py    # JWT token manager<br/>"
    "├── src/                  # Core ML engines &amp; agents<br/>"
    "│   ├── live_monitor.py   # Scapy sniffer, 78-feature flow assembler<br/>"
    "│   ├── realtime_detector.py # RF + AE fusion, risk scoring, per-user events<br/>"
    "│   ├── zero_day_engine.py # PyTorch autoencoder + NumPy fallback<br/>"
    "│   ├── firewall_enforcer.py # Multi-layer Active IPS engine<br/>"
    "│   ├── http_telemetry.py # Npcap-free HTTP burst telemetry<br/>"
    "│   ├── notification_engine.py # Per-user dedup, email/webhook dispatch<br/>"
    "│   ├── threat_map_engine.py # 3D geodesic threat intelligence<br/>"
    "│   ├── attack_simulator.py # Red vs Blue campaign engine<br/>"
    "│   └── agents/           # Groq ReAct, Drift Hunter, Multi-Agent Swarm<br/>"
    "├── models/               # Serialized ML artifacts<br/>"
    "│   ├── cicids_anomaly_model.pkl  # CICIDS-2017 Random Forest<br/>"
    "│   ├── nsl-kdd_anomaly_model.pkl # NSL-KDD Random Forest<br/>"
    "│   ├── zero_day_autoencoder.pt   # PyTorch weights<br/>"
    "│   └── zero_day_meta.json        # Threshold τ = 0.2618<br/>"
    "├── tests/                # 102 automated pytest tests<br/>"
    "├── android/              # Android APK (WebView app)<br/>"
    "├── data/CICIDS-2017/     # Training &amp; validation datasets<br/>"
    "├── sensor_agent.py       # Remote live sensor edge daemon<br/>"
    "├── run_soc.bat           # 1-click Windows launcher<br/>"
    "└── requirements.txt      # Pinned dependencies"
)
story.append(Paragraph(struct, CODE))

# ───────────────────────── 13. LOCAL SETUP ─────────────────────────────────────
story.append(spacer(0.4))
story.append(section_banner("13 · Local Installation & Setup (Windows)"))
story.append(spacer(0.3))

story.append(Paragraph("<b>1. Prerequisites:</b>", H3))
story.append(Paragraph(
    "• Python 3.11 or 3.13<br/>"
    "• Npcap (https://npcap.com) with WinPcap API-compatible Mode enabled<br/>"
    "• Git", BODY_SM))

story.append(Paragraph("<b>2. Clone and install:</b>", H3))
story.append(Paragraph(
    "git clone https://github.com/adityaraikar5555-collab/NetGuard-AI.git<br/>"
    'cd "Network Anamoly Detection"<br/>'
    "python -m venv .venv<br/>"
    r".\.venv\Scripts\activate" + "<br/>"
    "pip install -r requirements.txt", CODE))

story.append(Paragraph("<b>3. Configure .env (optional — only needed for AI chat):</b>", H3))
story.append(Paragraph(
    "GROQ_API_KEY=your_key_here<br/>"
    "LLM_PROVIDER=groq<br/>"
    "GROQ_MODEL=llama-3.3-70b-versatile", CODE))

story.append(Paragraph("<b>4. Launch (1-click):</b>", H3))
story.append(Paragraph(r".\run_soc.bat", CODE))
story.append(Paragraph(
    "Or manually in two terminals:<br/>"
    "Terminal 1: .venv\\Scripts\\python.exe -m uvicorn frontend.app:app --host 127.0.0.1 --port 8000<br/>"
    "Terminal 2: .venv\\Scripts\\streamlit.exe run frontend/dashboard.py", CODE))

story.append(Paragraph("<b>5. Run tests:</b>", H3))
story.append(Paragraph(".venv\\Scripts\\python.exe -m pytest -q  # 102 tests, ~85s", CODE))

# ───────────────────────── 14. TECHNOLOGIES ────────────────────────────────────
story.append(PageBreak())
story.append(section_banner("14 · Technologies Used"))
story.append(spacer(0.3))

tech_rows = [
    ["Core Runtime", "Python 3.11/3.13, FastAPI, Uvicorn, Pydantic, Streamlit"],
    ["ML / Deep Learning", "PyTorch 2.x, Scikit-Learn (Random Forest), NumPy, Pandas, Joblib"],
    ["Networking / DPI", "Scapy 2.8+ + Npcap/libpcap, pure-Python PCAP parser, HTTP telemetry middleware"],
    ["Cybersecurity / SOAR", "FastAPI HTTP 403 edge, Windows Defender Firewall, iptables, UFW, Suricata, Snort 3"],
    ["Autonomous AI", "Groq (llama-3.3-70b / gpt-oss-120b), Gemini, OpenAI, Ollama, TF-IDF RAG"],
    ["Cryptography", "Bcrypt (12 rounds), PyJWT (HMAC-SHA256), X-API-Key, hashlib SHA-256/512"],
    ["Visualization", "Three.js WebGL 3D Canvas, Plotly, st.fragment(run_every=2), HTML5 glassmorphism"],
    ["Deployment", "AWS EC2 Ubuntu, Nginx, Let's Encrypt SSL, DuckDNS, Render, GitHub Actions"],
    ["Mobile", "Android WebView APK, Gradle 8.7, JDK 17, GitHub Actions CI/CD"],
    ["Testing / Docs", "Pytest (102 tests), Ruff linter, ReportLab PDF"],
]
story.append(info_table(tech_rows, col_widths=[3.8*cm, doc.width-3.8*cm],
    header=["Category", "Technologies"]))

# ───────────────────────── 15. SECURITY & COMPLIANCE ───────────────────────────
story.append(spacer(0.4))
story.append(section_banner("15 · Security, Privacy & Standards Compliance"))
story.append(spacer(0.3))

sec_rows = [
    ["True IPS Containment", "Automates perimeter blocking before lateral traversal. HTTP 403 edge + OS firewall."],
    ["Zero Secrets in Code", "API keys managed via .env, excluded from git via .gitignore. Never hardcoded."],
    ["Database Safety", "SQLite .db files excluded from version control. Bcrypt-hashed passwords (12 rounds)."],
    ["Per-User Isolation", "Multi-tenant SQLite with user_id scoping. Session reset on login/logout."],
    ["ISO/IEC 27037", "Incident dossiers include SHA-256 digital evidence fingerprints for chain of custody."],
    ["MITRE ATT&CK v14", "Full mapping across 14 enterprise tactics with technique/subtechnique correlation."],
    ["JWT Authentication", "HMAC-SHA256 signed tokens. All live detection and IPS endpoints require auth."],
    ["Input Validation", "Pydantic models on all endpoints. ipaddress validation before any OS firewall calls."],
]
story.append(info_table(sec_rows, col_widths=[4.0*cm, doc.width-4.0*cm],
    header=["Area", "Implementation"]))

# ───────────────────────── 16. RECENT FIXES ────────────────────────────────────
story.append(spacer(0.4))
story.append(section_banner("16 · Recent Updates & Fixes (Latest Commit: 39f582a)"))
story.append(spacer(0.3))

fixes = [
    ["Zero-Day False Positives", "Adaptive threshold gating — only escalates complete bidirectional flows that are extreme outliers vs rolling live-traffic baseline MSE. Eliminates 100% attack rate on EC2 live capture."],
    ["WebSocket Broadcast", "Fixed: events from worker threads now scheduled via run_coroutine_threadsafe onto the server's event loop. Live stream now delivers events in real time."],
    ["Per-User Session Reset", "POST /monitor/reset-session clears all live state on login/logout. Each analyst starts with zero packets, flows, and detection events."],
    ["Detection Event Scoping", "Events tagged with user_id. /detection/latest and /detection/stats return only the requesting user's events. Admin sees all."],
    ["Notification Dedup", "Dedup key now includes user_id — one user's suppression window never silences another user's alerts."],
    ["IPS Authentication", "All /ips/* endpoints now require Bearer JWT. Mode and policy changes restricted to admin role."],
    ["Cloud URL Default", "Removed localhost TCP probe. Dashboard always connects to https://netguard-ai-nd5e.onrender.com by default unless explicitly overridden."],
    ["Overview Live Terminal", "Overview page Live Security Activity Terminal now polls real-time detection stream every 5s instead of re-rendering stale offline analysis."],
]
story.append(info_table(fixes, col_widths=[4.5*cm, doc.width-4.5*cm],
    header=["Fix", "Description"]))

# ───────────────────────── FOOTER / ABOUT ──────────────────────────────────────
story.append(PageBreak())
story.append(section_banner("Author & Project Information", bg=C_TEAL))
story.append(spacer(0.5))

about_rows = [
    ["Author", "Aditya Raikar"],
    ["Degree", "Bachelor of Engineering — Computer Science & Engineering"],
    ["Project Type", "Major Project — Network Anomaly Detection & SOC Platform"],
    ["Live URL", "https://netguardai.duckdns.org"],
    ["GitHub", "https://github.com/adityaraikar5555-collab/NetGuard-AI"],
    ["AWS EC2", "Ubuntu — FastAPI + Streamlit + Nginx (Primary Backend)"],
    ["Render", "https://netguard-ai-nd5e.onrender.com (Fallback)"],
    ["Tests", "102 automated pytest tests — all passing"],
    ["ML Accuracy", "CICIDS-2017: 99.89% · NSL-KDD: 99.91%"],
    ["Generated", datetime.now().strftime("%d %B %Y, %H:%M")],
]
story.append(info_table(about_rows, col_widths=[3.5*cm, doc.width-3.5*cm]))

story.append(spacer(1.0))
story.append(hr(C_TEAL, 1.5))
story.append(spacer(0.3))
story.append(Paragraph(
    "<i>Disclaimer: NetGuard AI is developed for academic research, cybersecurity education, "
    "and enterprise SOC prototyping. Always ensure proper legal authorization before running "
    "live packet capture or active firewall containment on production enterprise networks.</i>",
    ParagraphStyle("DISC", fontName="Helvetica-Oblique", fontSize=8.5, textColor=C_SLATE,
                   alignment=TA_CENTER, leading=12)))

# ─── Build ───────────────────────────────────────────────────────────────────
doc.build(story)
print(f"✅ PDF generated: {OUTPUT}")
print(f"   Pages: ~{len(story)//15} (estimated)")
print(f"   Size: {os.path.getsize(OUTPUT) / 1024:.1f} KB")
