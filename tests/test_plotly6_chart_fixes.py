"""
test_plotly6_chart_fixes.py
------------------------------------------------------------
Verifies that every chart fixed for Plotly 6 compatibility
no longer raises:
  "Cannot accept list of column references or list of columns
   for both x and y"

Each test replicates the exact DataFrame shape and px.* call
used in frontend/dashboard.py after the fix.
"""

import pandas as pd
import numpy as np
import plotly.express as px
import pytest


# ---------------------------------------------------------------------------
# Helper — assert a figure was produced with at least one trace
# ---------------------------------------------------------------------------
def _has_traces(fig) -> bool:
    return fig is not None and len(fig.data) > 0


# ---------------------------------------------------------------------------
# 1. Threat Detection — Threat Categories bar (vertical)
#    was: px.bar(x=sev_counts.index, y=sev_counts.values, color=sev_counts.index)
# ---------------------------------------------------------------------------
def test_threat_categories_bar():
    sev_counts = pd.Series(
        {"Critical": 5, "High": 12, "Medium": 20, "Low": 8}
    )
    sev_counts_df = sev_counts.reset_index()
    sev_counts_df.columns = ["Severity", "Count"]

    fig = px.bar(sev_counts_df, x="Severity", y="Count", color="Severity")
    assert _has_traces(fig), "Threat Categories bar produced no traces"


# ---------------------------------------------------------------------------
# 2. Threat Detection — Severity Breakdown bar (horizontal)
#    was: px.bar(x=sev_counts_full.values, y=sev_counts_full.index, orientation="h")
# ---------------------------------------------------------------------------
def test_severity_breakdown_bar():
    sev_counts_full = pd.Series(
        {"None": 100, "Low": 8, "Medium": 20, "High": 12, "Critical": 5}
    )
    sev_counts_full_df = sev_counts_full.reset_index()
    sev_counts_full_df.columns = ["Severity", "Count"]

    fig = px.bar(sev_counts_full_df, x="Count", y="Severity", orientation="h", color="Severity")
    assert _has_traces(fig), "Severity Breakdown bar produced no traces"


# ---------------------------------------------------------------------------
# 3. Overview — Normal/Anomaly literal-list bar
#    was: px.bar(x=["Normal","Anomaly"], y=[normal, attack], color=[...])
# ---------------------------------------------------------------------------
def test_normal_anomaly_bar():
    normal, attack = 85, 15
    fig = px.bar(
        pd.DataFrame({
            "Category": ["Normal", "Anomaly"],
            "Flows": [normal, attack],
            "color": ["Normal", "Anomaly"],
        }),
        x="Category", y="Flows", color="color",
        color_discrete_map={"Normal": "#10b981", "Anomaly": "#ef4444"},
    )
    assert _has_traces(fig), "Normal/Anomaly bar produced no traces"


# ---------------------------------------------------------------------------
# 4. Overview — Attack categories horizontal bar
#    was: px.bar(x=counts.values, y=counts.index, orientation="h")
# ---------------------------------------------------------------------------
def test_attack_categories_bar():
    counts = pd.Series({"DDoS": 30, "PortScan": 15, "BruteForce": 7})
    counts_df = counts.reset_index()
    counts_df.columns = ["Category", "Flows"]

    fig = px.bar(counts_df, x="Flows", y="Category", orientation="h")
    assert _has_traces(fig), "Attack categories bar produced no traces"


# ---------------------------------------------------------------------------
# 5. Dataset Analysis — Protocol distribution bar
#    was: px.bar(x=counts.index, y=counts.values, labels={...})
# ---------------------------------------------------------------------------
def test_protocol_distribution_bar():
    counts = pd.Series({"TCP": 500, "UDP": 200, "ICMP": 50})
    counts_df = counts.reset_index()
    counts_df.columns = ["Protocol", "Flows"]

    fig = px.bar(counts_df, x="Protocol", y="Flows")
    assert _has_traces(fig), "Protocol distribution bar produced no traces"


# ---------------------------------------------------------------------------
# 6. Dataset Analysis — Port distribution bar
#    was: px.bar(x=counts.index, y=counts.values, labels={...})
# ---------------------------------------------------------------------------
def test_port_distribution_bar():
    counts = pd.Series({"80": 300, "443": 250, "22": 40, "53": 60})
    counts_df2 = counts.reset_index()
    counts_df2.columns = ["Port", "Flows"]

    fig = px.bar(counts_df2, x="Port", y="Flows")
    assert _has_traces(fig), "Port distribution bar produced no traces"


# ---------------------------------------------------------------------------
# 7. Dataset Analysis — Label/class distribution bar
#    was: px.bar(x=dist.index, y=dist.values, color=[...list comprehension...])
# ---------------------------------------------------------------------------
def test_label_distribution_bar():
    dist = pd.Series({"BENIGN": 800, "DoS": 120, "attack": 80})
    dist_df = dist.reset_index()
    dist_df.columns = ["Label", "Count"]
    dist_df["_color"] = dist_df["Label"].apply(
        lambda v: "ATTACK" if v in ("attack", "anomaly", "Attack") else "count"
    )

    fig = px.bar(dist_df, x="Label", y="Count", color="_color")
    assert _has_traces(fig), "Label distribution bar produced no traces"


# ---------------------------------------------------------------------------
# 8. Data Visualization Explorer — Line Chart single series
#    was: px.line(plot_df, x=x_col_name, y=y_choices)  [list of 1]
# ---------------------------------------------------------------------------
def test_line_chart_single_series():
    df = pd.DataFrame({"index": range(50), "bytes": np.random.randint(100, 5000, 50)})
    fig = px.line(df, x="index", y="bytes")
    assert _has_traces(fig), "Line chart single series produced no traces"


# ---------------------------------------------------------------------------
# 9. Data Visualization Explorer — Line Chart multiple series (melted)
#    was: px.line(plot_df, x=x_col_name, y=y_choices)  [list of 2+]
#    fix: melt first, then y="Value", color="Feature"
# ---------------------------------------------------------------------------
def test_line_chart_multi_series():
    df = pd.DataFrame({
        "index": range(50),
        "bytes": np.random.randint(100, 5000, 50),
        "packets": np.random.randint(1, 100, 50),
        "duration": np.random.uniform(0, 10, 50),
    })
    y_choices = ["bytes", "packets", "duration"]
    x_col_name = "index"

    melted_df = df.melt(
        id_vars=[x_col_name], value_vars=y_choices,
        var_name="Feature", value_name="Value"
    )
    fig = px.line(melted_df, x=x_col_name, y="Value", color="Feature")
    assert _has_traces(fig), "Line chart multi-series produced no traces"
    assert len(fig.data) == len(y_choices), (
        f"Expected {len(y_choices)} traces, got {len(fig.data)}"
    )


# ---------------------------------------------------------------------------
# 10. Threat Detection — Threat Categories pie chart
#     was: px.pie(names=cat_counts.index, values=cat_counts.values)
# ---------------------------------------------------------------------------
def test_threat_categories_pie():
    cat_counts = pd.Series({"DDoS": 30, "PortScan": 15, "BruteForce": 7})
    cat_counts_df = cat_counts.reset_index()
    cat_counts_df.columns = ["Category", "Count"]
    fig = px.pie(cat_counts_df, names="Category", values="Count", hole=0.5)
    assert _has_traces(fig), "Threat categories pie produced no traces"


# ---------------------------------------------------------------------------
# 11. Dataset Analysis — Attack flag pie chart
#     was: px.pie(names=dist.index, values=dist.values, color=dist.index)
# ---------------------------------------------------------------------------
def test_attack_flag_pie():
    dist = pd.Series({True: 120, False: 880}).rename({True: "Anomaly", False: "Normal"})
    dist_pie_df = dist.reset_index()
    dist_pie_df.columns = ["Category", "Count"]
    fig = px.pie(dist_pie_df, names="Category", values="Count", hole=0.5, color="Category",
                 color_discrete_map={"Normal": "#10b981", "Anomaly": "#ef4444"})
    assert _has_traces(fig), "Attack flag pie produced no traces"

