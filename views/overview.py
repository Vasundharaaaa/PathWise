"""Overview: organisation-wide exposure computed with the existing engines."""

from collections import Counter
from html import escape

import plotly.graph_objects as go
import streamlit as st

from src.graph_engine import get_reachable_assets
from src.risk_engine import assess_identity
from src.styles import COLORS, FONT_SANS, SEVERITY, severity_color
from src.ui import render, page_header, panel_head, badge, kpi, entity_label
from views.common import get_context


def exposure_table(data, graph):
    """Run the unchanged risk engine for every identity."""
    rows = []
    for identity in data["identities"]:
        reachable = get_reachable_assets(graph, identity["id"])
        profile = assess_identity(graph, identity["id"])
        rows.append({
            **identity,
            "reachable": reachable,
            "score": profile["score"],
            "level": profile["level"],
            "profile": profile,
        })
    return sorted(rows, key=lambda r: r["score"], reverse=True)


def render_page():
    data, graph = get_context()
    rows = exposure_table(data, graph)

    page_header(
        "Analysis",
        "Overview",
        "Exposure of every identity in the environment if it were compromised",
    )

    # ---------------- KPI strip ----------------
    types = Counter(i["type"] for i in data["identities"])
    sens = Counter(a["sensitivity"] for a in data["assets"])
    critical_ids = sum(1 for r in rows if r["level"] == "Critical")
    top = rows[0] if rows else None
    profiles = [(i, assess_identity(graph, i["id"])) for i in data["identities"]]
    highest_profile = max(profiles, key=lambda pair: pair[1]["score"], default=(None, {"score": 0}))

    render('<div class="kpis">' + "".join([
        kpi("Identities", len(data["identities"]),
            f'{types.get("user", 0)} users, {types.get("service_account", 0)} service accounts'),
        kpi("Roles", len(data["roles"])),
        kpi("Assets", len(data["assets"]),
            ", ".join(f"{n} {s}" for s, n in sens.most_common())),
        kpi("Permission relationships", len(data["relationships"])),
        kpi("Identities at critical risk", f"{critical_ids}<span class='faint' "
            f"style='font-size:15px'> / {len(rows)}</span>",
            color=SEVERITY["critical"] if critical_ids else None),
        kpi("Highest exposure score", top["score"] if top else 0,
            escape(top["name"]) if top else "",
            color=severity_color(top["level"]) if top else None),
        kpi("Highest risk profile", f"{highest_profile[1]['score']}/100",
            escape(highest_profile[0]["name"]) if highest_profile[0] else "",
            color=severity_color(highest_profile[1].get("level")) if highest_profile[0] else None),
    ]) + "</div>")

    left, right = st.columns([1.35, 1], gap="small")

    # ---------------- exposure chart ----------------
    with left:
        with st.container(key="panel_exposure_chart"):
            render(panel_head("Exposure score by identity", "Score if this identity is compromised"))
            ordered = list(reversed(rows))
            fig = go.Figure(go.Bar(
                x=[r["score"] for r in ordered],
                y=[r["name"] for r in ordered],
                orientation="h",
                marker=dict(color=[severity_color(r["level"]) for r in ordered]),
                text=[f'{r["score"]}  {r["level"]}' for r in ordered],
                textposition="outside",
                textfont=dict(color=COLORS["text_2"], size=12),
                hovertemplate="%{y}<br>Score %{x}<extra></extra>",
                width=0.42,
                opacity=0.9,
            ))
            fig.update_layout(
                height=280, margin=dict(l=4, r=40, t=8, b=8),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(family=FONT_SANS, color=COLORS["text_2"], size=12),
                xaxis=dict(gridcolor=COLORS["border"], zeroline=False,
                           range=[0, max([r["score"] for r in rows] + [1]) * 1.25]),
                yaxis=dict(showgrid=False),
                hoverlabel=dict(bgcolor=COLORS["raised"], bordercolor=COLORS["border_strong"]),
            )
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    # ---------------- asset exposure ----------------
    with right:
        with st.container(key="panel_asset_exposure"):
            render(panel_head("Sensitive asset exposure", "Identities that can reach each asset"))
            total = len(rows) or 1
            items = []
            for asset in sorted(data["assets"], key=lambda a: a["id"]):
                n = sum(1 for r in rows if asset["id"] in r["reachable"])
                color = severity_color(asset["sensitivity"])
                items.append(
                    '<div class="row" style="grid-template-columns:1fr 120px auto">'
                    f'<div><div class="row-title">{escape(asset["name"])}</div>'
                    f'<div class="row-sub">{asset["id"]}</div></div>'
                    f'<div style="height:6px;background:var(--border);border-radius:1px">'
                    f'<div style="height:6px;width:{n / total * 100:.0f}%;background:{color};border-radius:1px"></div></div>'
                    f'<div class="mono" style="font-size:12.5px;min-width:42px;text-align:right">{n}/{len(rows)}</div>'
                    '</div>'
                )
            render(f'<div class="rows" style="margin-top:12px">{"".join(items)}</div>')

    # ---------------- identity table ----------------
    with st.container(key="panel_identity_table"):
        render(panel_head("Identity exposure", f"{len(rows)} identities, sorted by score"))
        body = "".join(
            "<tr>"
            f'<td><span style="font-weight:500">{escape(r["name"])}</span></td>'
            f'<td><span class="chip">{r["id"]}</span></td>'
            f'<td class="muted">{entity_label(r["type"])}</td>'
            f'<td class="muted">{", ".join(escape(graph.nodes[a]["name"]) for a in sorted(r["reachable"])) or "None"}</td>'
            f'<td class="num">{len(r["reachable"])}</td>'
            f'<td class="num" style="color:{severity_color(r["level"])}">{r["score"]}</td>'
            f'<td>{badge(r["level"])}</td>'
            "</tr>"
            for r in rows
        )
        render(
            '<table class="dt"><thead><tr><th>Identity</th><th>ID</th><th>Type</th>'
            '<th>Reachable sensitive assets</th><th class="num">Assets</th>'
            '<th class="num">Score</th><th>Risk</th></tr></thead>'
            f"<tbody>{body}</tbody></table>"
        )
