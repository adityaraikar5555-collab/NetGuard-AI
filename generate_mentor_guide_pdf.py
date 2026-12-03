"""
NetGuard AI — Simple Step-by-Step Mentor Presentation & Safe Viva Playbook
=========================================================================
Generates an easy-to-follow, plain-English presentation handbook designed so
you can explain your entire Major Project clearly to mentors tomorrow, run a
confident 3-minute live demo, and answer hard/tricky questions safely without
getting trapped or overclaiming.
"""

from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


class MentorCanvas(canvas.Canvas):
    """Two-pass canvas rendering clean running headers, footers, and page counts."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_decorations(total)
            super().showPage()
        super().save()

    def draw_decorations(self, page_count: int):
        if self._pageNumber == 1:
            return
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        self.drawString(50, 11 * inch - 34, "NETGUARD AI — SIMPLE MENTOR PRESENTATION & SAFE VIVA PLAYBOOK")
        self.drawRightString(8.5 * inch - 50, 11 * inch - 34, "MAJOR PROJECT DEFENSE GUIDE")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(50, 11 * inch - 40, 8.5 * inch - 50, 11 * inch - 40)

        self.line(50, 44, 8.5 * inch - 50, 44)
        self.drawString(50, 31, "B.E. Computer Science Major Project  |  Live App: https://netguardai.duckdns.org/")
        self.drawRightString(8.5 * inch - 50, 31, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def build_mentor_playbook_pdf(filename: str) -> None:
    doc = SimpleDocTemplate(
        filename,
        pagesize=letter,
        leftMargin=50,
        rightMargin=50,
        topMargin=52,
        bottomMargin=52,
    )

    styles = getSampleStyleSheet()

    NAVY = colors.HexColor("#0f172a")
    SKY = colors.HexColor("#0284c7")
    TEAL = colors.HexColor("#0d9488")
    AMBER_BG = colors.HexColor("#fffbeb")
    AMBER_BORDER = colors.HexColor("#d97706")
    BLUE_BG = colors.HexColor("#f0f9ff")
    GREEN_BG = colors.HexColor("#f0fdf4")
    GREEN_BORDER = colors.HexColor("#16a34a")
    SLATE_TEXT = colors.HexColor("#1e293b")
    MUTED = colors.HexColor("#475569")
    LIGHT_ROW = colors.HexColor("#f8fafc")
    BORDER = colors.HexColor("#cbd5e1")

    title_style = ParagraphStyle(
        "TitleCustom", parent=styles["Normal"],
        fontName="Helvetica-Bold", fontSize=23, leading=28,
        textColor=NAVY, spaceAfter=8,
    )
    subtitle_style = ParagraphStyle(
        "SubCustom", parent=styles["Normal"],
        fontName="Helvetica", fontSize=11, leading=16,
        textColor=SKY, spaceAfter=18,
    )
    h1_style = ParagraphStyle(
        "H1Custom", parent=styles["Normal"],
        fontName="Helvetica-Bold", fontSize=14.5, leading=19,
        textColor=NAVY, spaceBefore=12, spaceAfter=5, keepWithNext=True,
    )
    h2_style = ParagraphStyle(
        "H2Custom", parent=styles["Normal"],
        fontName="Helvetica-Bold", fontSize=11, leading=15,
        textColor=SKY, spaceBefore=9, spaceAfter=4, keepWithNext=True,
    )
    body_style = ParagraphStyle(
        "BodyCustom", parent=styles["Normal"],
        fontName="Helvetica", fontSize=9, leading=13.5,
        textColor=SLATE_TEXT, spaceAfter=5,
    )
    quote_style = ParagraphStyle(
        "QuoteCustom", parent=styles["Normal"],
        fontName="Helvetica", fontSize=9, leading=14,
        textColor=NAVY,
    )
    th_style = ParagraphStyle(
        "THCustom", parent=styles["Normal"],
        fontName="Helvetica-Bold", fontSize=8.5, leading=11.5,
        textColor=colors.white,
    )
    td_style = ParagraphStyle(
        "TDCustom", parent=styles["Normal"],
        fontName="Helvetica", fontSize=8.3, leading=12,
        textColor=SLATE_TEXT,
    )
    code_style = ParagraphStyle(
        "CodeCustom", parent=styles["Normal"],
        fontName="Courier", fontSize=8, leading=11,
        textColor=NAVY,
    )

    def make_callout(html_text: str, bg=BLUE_BG, border=SKY):
        tbl = Table([[Paragraph(html_text, quote_style)]], colWidths=[512])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), bg),
            ("BOX", (0, 0), (-1, -1), 1, border),
            ("LINEBEFORE", (0, 0), (0, -1), 4, border),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ]))
        return tbl

    def styled_table(rows, col_widths, header_bg=NAVY):
        t = Table(rows, colWidths=col_widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), header_bg),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_ROW]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ]))
        return t

    story = []

    # =========================================================================
    # COVER PAGE
    # =========================================================================
    story.append(Spacer(1, 24))
    story.append(Paragraph("NETGUARD AI  |  MAJOR PROJECT DEFENSE PLAYBOOK", ParagraphStyle(
        "BrandTag", fontName="Helvetica-Bold", fontSize=11, textColor=SKY, spaceAfter=6
    )))
    story.append(Paragraph("Simple Step-by-Step Mentor Explanation &amp; Trap-Proof Viva Guide", title_style))
    story.append(Paragraph(
        "Plain-English walkthrough of how the entire project works from start to finish, "
        "a golden 3-minute live demo script, and safe, honest answers to hard mentor questions.",
        subtitle_style,
    ))
    story.append(HRFlowable(width="100%", thickness=2, color=SKY, spaceAfter=14))

    snapshot = [
        [Paragraph("Project Snapshot", th_style), Paragraph("Exact Facts You Can Quote With Confidence", th_style)],
        [Paragraph("<b>Project Name</b>", td_style), Paragraph("NetGuard AI — Network Anomaly Detection, Autonomous SOC &amp; Active IPS Platform", td_style)],
        [Paragraph("<b>Live Web URL</b>", td_style), Paragraph("https://netguardai.duckdns.org/ (Works on Laptop, Desktop &amp; Mobile)", td_style)],
        [Paragraph("<b>Mobile Android App</b>", td_style), Paragraph("Native Android APK (v2.5.1, built via GitHub Actions, package com.netguard.ai)", td_style)],
        [Paragraph("<b>Cloud Setup</b>", td_style), Paragraph("Hybrid Cloud: AWS EC2 (FastAPI Backend + ML + Active IPS) + Render (Frontend) + DuckDNS (SSL Domain)", td_style)],
        [Paragraph("<b>Two AI Brains</b>", td_style), Paragraph("1) Supervised Random Forest (CICIDS-2017 &amp; NSL-KDD) for known attacks<br/>2) Unsupervised Autoencoder (PyTorch + NumPy fallback) for unseen Zero-Day anomalies", td_style)],
        [Paragraph("<b>Explainability + AI Copilot</b>", td_style), Paragraph("TreeSHAP feature attribution + ReAct Agent &amp; RAG Security Assistant (Groq / Gemini failover)", td_style)],
        [Paragraph("<b>Active Attack Blocking</b>", td_style), Paragraph("Multi-Layer Active IPS: Persistent SQLite Blocklist + FastAPI HTTP 403 Gatekeeper + Opt-In OS Firewall (iptables / PowerShell)", td_style)],
        [Paragraph("<b>Testing &amp; Verification</b>", td_style), Paragraph("97 Automated Pytest Unit &amp; Integration Tests Passing (100% Pass Rate)", td_style)],
        [Paragraph("<b>Prepared For</b>", td_style), Paragraph(f"Aditya Raikar — Major Project Mentor Review ({datetime.now().strftime('%B %d, %Y')})", td_style)],
    ]
    story.append(styled_table(snapshot, [145, 367], header_bg=NAVY))
    story.append(Spacer(1, 14))

    story.append(make_callout(
        "<b>The Golden Rule for Tomorrow (How Never to Get Trapped):</b><br/>"
        "Mentors only try to trap students who exaggerate (e.g. claiming <i>'our AI detects 100% of every cyberattack ever created'</i> "
        "or <i>'it blocks the whole internet'</i>). Real senior engineers gain instant respect when they state <b>exact scope</b> calmly: "
        "explain what NetGuard AI <b>does</b> (network flow classification + statistical zero-day anomaly detection + HTTP 403 / OS firewall blocking), "
        "why safety guardrails exist (so it never locks out your own server), and what future enterprise upgrades look like.",
        bg=GREEN_BG, border=GREEN_BORDER,
    ))

    story.append(PageBreak())

    # =========================================================================
    # SECTION 1: 30-SECOND ELEVATOR PITCH + SIMPLE ANALOGY
    # =========================================================================
    story.append(Paragraph("1. How to Start: Your 30-Second Opening Script", h1_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))

    story.append(Paragraph(
        "When your mentor asks <i>'Explain what your project is in simple words'</i>, speak these 4 sentences calmly:",
        body_style,
    ))
    story.append(make_callout(
        "<b>Say This Out Loud:</b><br/>"
        "\"Sir/Ma'am, traditional firewalls are like security guards who only check a static list of bad names — if a hacker uses a "
        "new method, they walk right through. <b>NetGuard AI</b> is an intelligent Security Operations Center that solves this in four steps: "
        "<b>First</b>, it reads network traffic statistics; <b>Second</b>, it uses two Machine Learning brains (a Random Forest for known attacks "
        "and a Deep Autoencoder for unseen zero-day behavior); <b>Third</b>, it explains in plain English <i>why</i> the traffic was flagged and uses "
        "an AI Assistant to suggest fixes; and <b>Fourth</b>, its Active IPS automatically blocks malicious IPs at the backend edge and generates "
        "OS firewall rules. We deployed it on AWS EC2 + Render at netguardai.duckdns.org along with our own Android APK.\"",
        bg=BLUE_BG, border=SKY,
    ))
    story.append(Spacer(1, 10))

    story.append(Paragraph("Simple Real-World Analogy (If a Mentor Wants Even Simpler Terms)", h2_style))
    analogy_rows = [
        [Paragraph("Project Component", th_style), Paragraph("Simple Real-World Analogy", th_style), Paragraph("What Code Actually Does", th_style)],
        [Paragraph("<b>Live Sensor / PCAP</b>", td_style), Paragraph("Airport Baggage Scanner", td_style), Paragraph("Reads packet size, speed, ports, and TCP flags (78 numbers per flow).", td_style)],
        [Paragraph("<b>Brain 1: Random Forest</b>", td_style), Paragraph("Wanted-Poster Officer", td_style), Paragraph("Recognizes known attack patterns like DDoS, Port Scan, Brute Force, Botnets.", td_style)],
        [Paragraph("<b>Brain 2: Autoencoder</b>", td_style), Paragraph("Behavioral Detective", td_style), Paragraph("Knows what 'normal' looks like; triggers alert if weird unknown Zero-Day appears.", td_style)],
        [Paragraph("<b>TreeSHAP XAI</b>", td_style), Paragraph("Detective's Written Reason", td_style), Paragraph("Shows exact clues: e.g. 'SYN Flag Count and Packets/sec caused this alert'.", td_style)],
        [Paragraph("<b>Active IPS + SOAR</b>", td_style), Paragraph("Automatic Door Lock", td_style), Paragraph("Saves bad IP to SQLite DB, blocks API access (HTTP 403), and creates iptables/Windows rules.", td_style)],
        [Paragraph("<b>AI Copilot (RAG + LLM)</b>", td_style), Paragraph("24/7 Senior Security Mentor", td_style), Paragraph("Reads security guides locally (RAG) + summarizes incident &amp; steps using Groq/Gemini.", td_style)],
    ]
    story.append(styled_table(analogy_rows, [120, 135, 257], header_bg=TEAL))

    # =========================================================================
    # SECTION 2: HOW THE WHOLE PROJECT WORKS STEP BY STEP
    # =========================================================================
    story.append(Spacer(1, 10))
    story.append(Paragraph("2. How the Whole Project Works — Step by Step", h1_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))

    steps_rows = [
        [Paragraph("Stage", th_style), Paragraph("What Happens (Plain English)", th_style), Paragraph("Modules &amp; Safety Fallback", th_style)],
        [
            Paragraph("<b>Step 1:<br/>Data Enters</b>", td_style),
            Paragraph(
                "Network traffic enters in one of 3 ways:<br/>"
                "1) Uploading a <b>.csv</b> or <b>.pcap</b> capture file.<br/>"
                "2) Clicking <b>Inject Synthetic Traffic Burst</b> or launching an attack in the War-Room.<br/>"
                "3) Live packet sniffing on an authorized network adapter (via Scapy on the backend host).",
                td_style,
            ),
            Paragraph("<code>src/live_monitor.py</code><br/><code>src/pcap_extractor.py</code><br/><code>src/attack_simulator.py</code>", code_style),
        ],
        [
            Paragraph("<b>Step 2:<br/>Flow Summary</b>", td_style),
            Paragraph(
                "Instead of reading private message content inside packets, NetGuard groups packets between "
                "a Source IP and Destination IP and calculates <b>78 statistical measurements</b> "
                "(duration, packet count, bytes/sec, average size, SYN/ACK/FIN flags, and timing delays).",
                td_style,
            ),
            Paragraph("Exact <b>CICIDS-2017</b> 78-feature schema (or 41-feature <b>NSL-KDD</b> schema).", td_style),
        ],
        [
            Paragraph("<b>Step 3:<br/>Dual-Brain AI</b>", td_style),
            Paragraph(
                "<b>Brain 1 (Supervised Random Forest):</b> Checks against learned signatures from CICIDS-2017 &amp; NSL-KDD in under 3 ms.<br/>"
                "<b>Brain 2 (Unsupervised Autoencoder):</b> Compresses the 78 numbers down to 12 and rebuilds them back to 78. "
                "Because it only trained on clean normal traffic, weird unknown attacks fail to rebuild cleanly (error &gt; 0.2618), catching Zero-Days.",
                td_style,
            ),
            Paragraph("<code>src/prediction_engine.py</code><br/><code>src/zero_day_engine.py</code><br/><i>Fallback:</i> Runs pure-NumPy matrix math even if PyTorch isn't loaded.", code_style),
        ],
        [
            Paragraph("<b>Step 4:<br/>Explain Why (XAI)</b>", td_style),
            Paragraph(
                "Instead of just saying 'Attack Detected', TreeSHAP measures which top features pushed the score up "
                "(for example: 'Destination Port = 80, Flow Packets/s too high'), maps it to the official "
                "<b>MITRE ATT&amp;CK</b> technique ID (e.g., T1498), and shows it on the UI.",
                td_style,
            ),
            Paragraph("<code>src/xai_engine.py</code><br/><code>src/mitre_database.py</code>", code_style),
        ],
        [
            Paragraph("<b>Step 5:<br/>AI Investigation</b>", td_style),
            Paragraph(
                "The <b>SOC AI Assistant</b> searches our local curated security documents first (RAG via TF-IDF), "
                "then calls a fast LLM to write clear remediation advice. The <b>Autonomous ReAct Copilot</b> runs 6 tools "
                "automatically in ~5 seconds to produce a downloadable JSON/forensic dossier.",
                td_style,
            ),
            Paragraph("<code>backend/rag/</code> + <code>src/agents/soc_agent.py</code><br/><i>Failover:</i> Groq &rarr; Gemini Flash &rarr; Offline RAG Knowledge Base.", td_style),
        ],
        [
            Paragraph("<b>Step 6:<br/>Active Blocking (IPS)</b>", td_style),
            Paragraph(
                "When an attack IP is confirmed or quarantined:<br/>"
                "&bull; Saved persistently in <b>SQLite WAL</b> (<code>blocked_ips</code>) with an expiry timer (TTL).<br/>"
                "&bull; <b>FastAPI Gatekeeper Middleware</b> rejects any request from that IP immediately with <b>HTTP 403 Forbidden</b>.<br/>"
                "&bull; Optional <b>OS Firewall mode</b> runs <code>iptables</code> (Linux EC2) or <code>New-NetFirewallRule</code> (Windows), "
                "protected by an anti-lockout allowlist.",
                td_style,
            ),
            Paragraph("<code>src/firewall_enforcer.py</code><br/><code>src/soar_engine.py</code><br/><code>frontend/app.py</code>", code_style),
        ],
    ]
    story.append(styled_table(steps_rows, [75, 292, 145], header_bg=NAVY))

    story.append(PageBreak())

    # =========================================================================
    # SECTION 3: CLOUD + MOBILE DEPLOYMENT & GOLDEN 3-MINUTE DEMO
    # =========================================================================
    story.append(Paragraph("3. Architecture You Deployed &amp; How to Demo in 3 Minutes", h1_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))

    story.append(Paragraph(
        "You are NOT showing a toy localhost-only script. You deployed a real 3-part cloud system plus mobile app:",
        body_style,
    ))
    arch_rows = [
        [Paragraph("Tier", th_style), Paragraph("Where It Runs", th_style), Paragraph("Why Mentors Love This Architecture", th_style)],
        [Paragraph("<b>1. Backend Brain</b>", td_style), Paragraph("AWS EC2 (Ubuntu Linux, FastAPI port 8000)", td_style), Paragraph("Runs heavy ML models, Zero-Day Autoencoder, SQLite DB, and Active IPS 403 Gatekeeper.", td_style)],
        [Paragraph("<b>2. Web Frontend</b>", td_style), Paragraph("Render Cloud + DuckDNS HTTPS (netguardai.duckdns.org)", td_style), Paragraph("Clean dark SOC UI accessible on any laptop/projector over encrypted HTTPS.", td_style)],
        [Paragraph("<b>3. Mobile Client</b>", td_style), Paragraph("Android App APK v2.5.1 (GitHub Actions CI/CD)", td_style), Paragraph("Lightweight native Android shell with custom cyber icon, splash screen, file upload &amp; download.", td_style)],
    ]
    story.append(styled_table(arch_rows, [95, 195, 222], header_bg=SKY))

    story.append(Spacer(1, 10))
    story.append(Paragraph("The Golden 5-Click Live Demo Order (Follow This Exact Path Tomorrow!)", h2_style))
    story.append(Paragraph(
        "Do not click random pages blindly. Lead the mentors smoothly through these <b>5 high-impact pages</b> in order:",
        body_style,
    ))

    demo_rows = [
        [Paragraph("Click Order", th_style), Paragraph("Sidebar Page", th_style), Paragraph("Exact Action to Take &amp; What to Say", th_style)],
        [Paragraph("<b>Click 1</b><br/>(20 sec)", td_style), Paragraph("<b>Overview</b>", td_style), Paragraph("Show the Online status cards, loaded CICIDS-2017 &amp; NSL-KDD models, and ~2ms latency. <i>Say: 'Everything here is live and connected.'</i>", td_style)],
        [Paragraph("<b>Click 2</b><br/>(30 sec)", td_style), Paragraph("<b>Global Threat Map</b>", td_style), Paragraph("Rotate the 3D WebGL globe, hover over a red pin for the HUD popup, and click <b>Pulse Global Threat Stream</b>. <i>Say: 'Live geospatial visualization of attack origins and severity.'</i>", td_style)],
        [Paragraph("<b>Click 3</b><br/>(40 sec)", td_style), Paragraph("<b>Zero-Day Deep Engine</b>", td_style), Paragraph("Pick the <b>Stealth Zero-Day Bypass</b> scenario. Show Random Forest misses it, but the Autoencoder MSE spikes past 0.2618 and catches it. <i>Say: 'This is how we catch unseen attacks.'</i>", td_style)],
        [Paragraph("<b>Click 4</b><br/>(50 sec)", td_style), Paragraph("<b>Red vs Blue War-Room</b>", td_style), Paragraph("Launch a <b>Mirai Botnet</b> or <b>SYN Flood</b> campaign. Scroll to the Quarantine Registry and click <b>Verify Live Block (HTTP 403 Probe)</b> to prove real <b>HTTP 403 Forbidden</b> rejection &amp; rising Blocked Hits!", td_style)],
        [Paragraph("<b>Click 5</b><br/>(40 sec)", td_style), Paragraph("<b>SOC AI Assistant / Agentic Copilot</b>", td_style), Paragraph("Ask <i>'How do I stop a SYN Flood?'</i> or run 1 autonomous agent scan. Show the grounded answer + downloadable report. Then show the <b>NetGuard AI Android app</b> on your phone!", td_style)],
    ]
    story.append(styled_table(demo_rows, [65, 125, 322], header_bg=NAVY))

    story.append(Spacer(1, 10))
    story.append(Paragraph("Quick 1-Line Summary of All 20 Sidebar Pages (If Mentor Asks About Any Page)", h2_style))
    all20 = [
        [Paragraph("Sidebar Page", th_style), Paragraph("1-Sentence Simple Explanation", th_style)],
        [Paragraph("1. Overview", td_style), Paragraph("Main control room showing system health, active datasets, and quick shortcuts.", td_style)],
        [Paragraph("2. Live Traffic", td_style), Paragraph("Reads live packets (Scapy), synthetic bursts, or uploaded .pcap captures.", td_style)],
        [Paragraph("3. Traffic Analytics", td_style), Paragraph("Visual charts of flow speed, ports, packet sizes, and TCP/UDP breakdown.", td_style)],
        [Paragraph("4. Threat Detection", td_style), Paragraph("Lists detected threats by Critical/High/Medium with 1-click deep investigation &amp; IPS blocking.", td_style)],
        [Paragraph("5. Global Threat Map", td_style), Paragraph("Interactive 3D Earth globe plotting attack trajectories and origin country stats.", td_style)],
        [Paragraph("6. Zero-Day Deep Engine", td_style), Paragraph("Unsupervised Autoencoder catching brand-new attacks using reconstruction error (MSE).", td_style)],
        [Paragraph("7. Red vs Blue War-Room", td_style), Paragraph("Simulates attacks vs automated Blue Team quarantine, OS rules &amp; live 403 verification.", td_style)],
        [Paragraph("8. MITRE ATT&amp;CK Matrix", td_style), Paragraph("Maps detected behaviors to global MITRE ATT&amp;CK enterprise tactics &amp; techniques.", td_style)],
        [Paragraph("9. Agentic SOC Copilot", td_style), Paragraph("Autonomous AI investigator that calls 6 security tools and writes an incident dossier.", td_style)],
        [Paragraph("10. Network Topology", td_style), Paragraph("3D interactive map of servers, gateways, and highlighted risky nodes.", td_style)],
        [Paragraph("11. ML Insights", td_style), Paragraph("Shows model accuracy, confusion matrix, ROC curves, and top important features.", td_style)],
        [Paragraph("12. Adversarial Red-Team", td_style), Paragraph("Stress-tests whether hackers adding noise or packet jitter can fool our ML model.", td_style)],
        [Paragraph("13. SOC AI Assistant", td_style), Paragraph("Security Q&amp;A chatbot backed by local RAG security docs plus Groq/Gemini LLM.", td_style)],
        [Paragraph("14. Dataset Analysis", td_style), Paragraph("Inspects uploaded CSV datasets for class balance, missing columns, and batch predictions.", td_style)],
        [Paragraph("15. Data Viz Explorer", td_style), Paragraph("Interactive scatter, violin, and correlation plots to spot outlier traffic visually.", td_style)],
        [Paragraph("16. Prediction History", td_style), Paragraph("Log table of predictions run in this session with CSV export.", td_style)],
        [Paragraph("17. User Alert History", td_style), Paragraph("Per-user database-saved alerts isolated cleanly using JWT login authentication.", td_style)],
        [Paragraph("18. Incident Timeline", td_style), Paragraph("Chronological timeline showing detection-to-containment steps.", td_style)],
        [Paragraph("19. System Status", td_style), Paragraph("Checks CPU/RAM and verifies ML, XAI, SOAR, and Database health.", td_style)],
        [Paragraph("20. Settings &amp; About", td_style), Paragraph("Lets operator switch Local vs Cloud API URL and test live ping latency.", td_style)],
    ]
    story.append(styled_table(all20, [140, 372], header_bg=TEAL))

    story.append(PageBreak())

    # =========================================================================
    # SECTION 4: PLAY SAFE — 14 HARD & TRICKY MENTOR QUESTIONS
    # =========================================================================
    story.append(Paragraph("4. Play Safe Guide: 14 Hard Mentor Questions &amp; Trap-Proof Answers", h1_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))

    story.append(make_callout(
        "<b>Why Students Fail Hard Questions:</b> They either guess blindly or say 'Yes, it does everything 100%!'. "
        "Below is the exact honest truth of your project paired with calm, confident answers that protect your marks.",
        bg=AMBER_BG, border=AMBER_BORDER,
    ))
    story.append(Spacer(1, 8))

    qa_pairs = [
        (
            "Q1. Can your project detect EVERY cyberattack in the world?",
            "<b>Safe Honest Answer:</b> \"No single security tool detects 100% of every possible attack. NetGuard AI is built for "
            "<b>network-flow and transport-layer attacks</b> (DDoS, Port Scans, Brute Force, Botnets, Exfiltration) and catches "
            "statistical Zero-Days using our Autoencoder. It does not decrypt private HTTPS payloads or scan USB files on a hard drive — "
            "those belong to endpoint antivirus/WAF layers in defense-in-depth.\""
        ),
        (
            "Q2. Can it actually BLOCK attacks, or is the blocking just dummy UI text?",
            "<b>Safe Honest Answer:</b> \"It genuinely blocks! When an IP is quarantined, three things happen: (1) it is saved in our persistent "
            "SQLite database with a timer; (2) our FastAPI Edge Middleware immediately rejects every request from that IP with <b>HTTP 403 Forbidden</b> "
            "(which I can prove live with the Probe button); and (3) when <code>os_enforce</code> mode is enabled, it executes parameterized "
            "<code>iptables</code> rules on Linux EC2 or <code>New-NetFirewallRule</code> on Windows.\""
        ),
        (
            "Q3. If an attacker spoofs an IP, couldn't auto-blocking lock YOU out of your own AWS EC2 server?",
            "<b>Safe Honest Answer:</b> \"Great point — that's why we designed <b>Anti-Lockout Guardrails</b> in <code>src/firewall_enforcer.py</code>. "
            "First, loopback, AWS metadata, and host IPs are permanently allowlisted and cannot be blocked. Second, auto-blocking only triggers at "
            "very high confidence (&ge;90 risk and &ge;0.90 confidence) with a 30-minute auto-expiry TTL. Medium alerts wait for 1-click human approval.\""
        ),
        (
            "Q4. How do you catch Zero-Day attacks that weren't in your training dataset?",
            "<b>Safe Honest Answer:</b> \"Our supervised Random Forest catches known attack families. Alongside it, our Unsupervised Autoencoder "
            "trained <b>only on normal benign traffic</b> compresses 78 flow numbers into 12 and tries to rebuild them. If a brand-new Zero-Day arrives, "
            "the AI fails to rebuild it cleanly and the reconstruction error (MSE) spikes above 0.2618, triggering an anomaly alert.\""
        ),
        (
            "Q5. Why did you keep BOTH CICIDS-2017 and NSL-KDD models instead of just one?",
            "<b>Safe Honest Answer:</b> \"CICIDS-2017 uses 78 modern bidirectional flow statistics, while NSL-KDD uses 41 connection-level features. "
            "Supporting both proves our pipeline is schema-flexible and lets users benchmark legacy and modern traffic formats side by side.\""
        ),
        (
            "Q6. Isn't Random Forest a 'black box'? How can a security analyst trust it?",
            "<b>Safe Honest Answer:</b> \"We added an Explainable AI layer (<code>src/xai_engine.py</code>). Using TreeSHAP feature attribution "
            "for Random Forest and per-feature squared error for the Autoencoder, the UI highlights the exact features — like abnormal SYN flags or "
            "packet rate — that caused the alert, mapped to MITRE ATT&amp;CK.\""
        ),
        (
            "Q7. What happens if your internet or LLM API key (Groq/Gemini) fails during the demo?",
            "<b>Safe Honest Answer:</b> \"We engineered multi-level fallback so the system never crashes: ML detection and Zero-Day scoring run "
            "100% locally with zero API keys (and Autoencoder even has a pure-NumPy fallback if PyTorch isn't present). For the chatbot, if Groq fails, "
            "it auto-fails over to Gemini, and if offline, falls back to our local TF-IDF RAG knowledge base.\""
        ),
        (
            "Q8. Why is your Android APK a WebView wrapper instead of running PyTorch directly on the phone?",
            "<b>Safe Honest Answer:</b> \"Running 78-feature packet processing, PyTorch tensors, and Random Forests directly inside a smartphone "
            "would drain battery and hit memory limits. Just like enterprise Splunk Mobile or AWS Console, the heavy AI runs on AWS EC2, while our "
            "native Android APK acts as a lightweight SOC client supporting file uploads, downloads, and hardware-accelerated 3D visuals.\""
        ),
        (
            "Q9. Can the Android phone app capture live Wi-Fi packets from my phone?",
            "<b>Safe Honest Answer:</b> \"No — Android blocks non-rooted apps from raw Wi-Fi promiscuous packet capture for OS security. Live Scapy "
            "interface sniffing runs on the backend host sensor, while the Android app lets analysts monitor live alerts, upload .pcap/.csv files, "
            "test zero-days, and trigger Active IPS blocks remotely.\""
        ),
        (
            "Q10. Won't a machine learning model slow down high-speed network traffic?",
            "<b>Safe Honest Answer:</b> \"Inference takes under 2–5 milliseconds per flow, and our FastAPI backend runs asynchronously decoupled "
            "from the Streamlit dashboard, so the UI never freezes even during burst scoring.\""
        ),
        (
            "Q11. How do you ensure multi-user data security in the platform?",
            "<b>Safe Honest Answer:</b> \"User passwords are salted and hashed with Bcrypt (12 rounds), sessions use HMAC-SHA256 JWT tokens, "
            "alerts in SQLite WAL are isolated per user ID, and API keys live in <code>.env</code> excluded from Git.\""
        ),
        (
            "Q12. Why deploy on AWS EC2 + Render + DuckDNS instead of running locally?",
            "<b>Safe Honest Answer:</b> \"Separating compute (AWS EC2 FastAPI + Active IPS) from presentation (Render Web UI) mirrors real cloud "
            "microservices, removes single-laptop dependency, and gives encrypted HTTPS access anywhere via DuckDNS.\""
        ),
        (
            "Q13. How did you verify the code actually works and isn't buggy?",
            "<b>Safe Honest Answer:</b> \"We wrote a comprehensive automated pytest suite of <b>97 unit and integration tests</b> covering auth isolation, "
            "flow reconstruction, zero-day detection, HTTP 403 Active IPS blocking, TTL expiration, and forensic export — all 97 pass 100%.\""
        ),
        (
            "Q14. What are the current limitations and future scope of NetGuard AI?",
            "<b>Safe Honest Answer:</b> \"Three clear next upgrades: (1) adding eBPF/XDP kernel-level packet dropping for multi-gigabit DDoS; "
            "(2) TLS JA3 fingerprinting to inspect encrypted C2 without breaking privacy; and (3) streaming Kafka/SIEM connectors.\""
        ),
    ]

    qa_rows = [[Paragraph("Mentor Question", th_style), Paragraph("Trap-Proof Safe Answer", th_style)]]
    for q, a in qa_pairs:
        qa_rows.append([Paragraph(f"<b>{q}</b>", td_style), Paragraph(a, td_style)])
    story.append(styled_table(qa_rows, [170, 342], header_bg=NAVY))

    story.append(Spacer(1, 12))

    # =========================================================================
    # SECTION 5: WORDS TO AVOID VS POWER WORDS
    # =========================================================================
    story.append(Paragraph("5. Quick Cheat Sheet: Safe Phrasing Rules for Tomorrow", h1_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))

    phrase_rows = [
        [Paragraph("Avoid Saying (Invites Traps!)", th_style), Paragraph("Say This Instead (Sounds Like Senior Engineer)", th_style)],
        [Paragraph("\"Our AI detects 100% of every hack.\"", td_style), Paragraph("\"Random Forest achieves ~99.9% on benchmark flows, and Autoencoder adds statistical Zero-Day detection.\"", td_style)],
        [Paragraph("\"It hacks back or blocks the whole internet.\"", td_style), Paragraph("\"It enforces reversible HTTP 403 edge blocks + opt-in OS firewall rules with anti-lockout allowlists.\"", td_style)],
        [Paragraph("\"We use ChatGPT inside for detection.\"", td_style), Paragraph("\"ML models do the fast <5ms detection; LLMs + RAG only explain alerts and assist incident response.\"", td_style)],
        [Paragraph("\"My phone app does machine learning.\"", td_style), Paragraph("\"The Android APK is a lightweight mobile SOC client talking to our AWS EC2 AI backend.\"", td_style)],
    ]
    story.append(styled_table(phrase_rows, [215, 297], header_bg=SKY))

    story.append(Spacer(1, 12))
    story.append(make_callout(
        "<b>Final 30-Second Checklist Before Stepping Up Tomorrow:</b><br/>"
        "1. Open <b>https://netguardai.duckdns.org/</b> on your laptop AND open the <b>NetGuard AI Android app (v2.5.1)</b> on your phone.<br/>"
        "2. Verify on AWS EC2 that <code>uvicorn</code> is running (<code>curl http://127.0.0.1:8000/ips/status</code> returns HTTP 200).<br/>"
        "3. Follow the <b>5-Click Golden Demo Order</b> (Overview &rarr; 3D Threat Map &rarr; Zero-Day Engine &rarr; War-Room 403 Probe &rarr; SOC Assistant).<br/>"
        "<b>Stay calm, speak plainly, never overclaim — you have a genuinely working, cloud-deployed, well-tested engineering project!</b>",
        bg=GREEN_BG, border=GREEN_BORDER,
    ))

    doc.build(story, canvasmaker=MentorCanvas)
    print(f"OK Mentor Playbook PDF generated at: {filename}")


if __name__ == "__main__":
    out_file = str(Path(__file__).resolve().parent / "NetGuard_AI_Mentor_Presentation_Playbook.pdf")
    build_mentor_playbook_pdf(out_file)
