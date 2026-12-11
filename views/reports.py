
"""PDF, JSON and CSV exports for the active PathWise assessment."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

import pandas as pd
import streamlit as st

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

from src.audit_log import record_event
from src.graph_engine import (
    get_reachable_assets,
    get_attack_paths_to_assets,
    get_identity_blast_radius,
)

try:
    from src.risk_engine import assess_identity
except ImportError:
    from src.risk_engine import calculate_risk_profile as assess_identity

from src.ui import page_header
from views.common import get_context


def _safe_text(value) -> str:
    """Escape text before inserting it into a ReportLab Paragraph."""
    return escape(str(value))


def _build_report(data: dict, graph) -> tuple[dict, pd.DataFrame]:
    """Build the complete JSON assessment and identity ranking."""

    generated = datetime.now(timezone.utc)

    dataset_bytes = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False
    ).encode("utf-8")

    report = {
        "report_name": "PathWise Identity Security Assessment",
        "generated_utc": generated.isoformat(),
        "environment": data.get(
            "environment",
            {"classification": "Unspecified"}
        ),
        "dataset_sha256": hashlib.sha256(dataset_bytes).hexdigest(),
        "methodology": {
            "risk_index": (
                "0-100 graph-based heuristic using asset sensitivity, "
                "privilege transitions, blast radius and sensitive path volume."
            ),
            "limitations": (
                "Reachability is a graph-based exposure model, not proof "
                "of compromise or attacker activity. Identity attributes "
                "may be synthetic or user-supplied. No external identity "
                "provider was queried and no remediation action was executed."
            ),
        },
        "identities": [],
    }

    rows = []

    for identity in data.get("identities", []):
        identity_id = identity.get("id", "")

        reachable = get_reachable_assets(graph, identity_id)
        profile = assess_identity(graph, identity_id)
        paths = get_attack_paths_to_assets(graph, identity_id)
        blast = get_identity_blast_radius(graph, identity_id)

        asset_details = [
            {
                "asset_id": asset_id,
                "asset": graph.nodes[asset_id].get("name", asset_id),
                "sensitivity": graph.nodes[asset_id].get(
                    "sensitivity",
                    "unknown"
                ),
            }
            for asset_id in reachable
        ]

        record = {
            "identity": identity,
            "risk_profile": profile,
            "reachable_assets": asset_details,
            "blast_radius": blast,
            "attack_paths": paths,
        }

        report["identities"].append(record)

        rows.append({
            "Identity": identity.get("name", identity_id),
            "ID": identity_id,
            "Type": identity.get("type", "unknown"),
            "Owner": identity.get("owner", "Unassigned"),
            "Reachable assets": len(reachable),
            "Sensitive paths": len(paths),
            "Risk score": profile.get("score", 0),
            "Risk level": profile.get("level", "Low"),
        })

    frame = pd.DataFrame(rows)

    if not frame.empty:
        frame = frame.sort_values(
            ["Risk score", "Identity"],
            ascending=[False, True]
        ).reset_index(drop=True)

    return report, frame


def _pdf_bytes(report: dict, frame: pd.DataFrame) -> bytes:
    """Generate a PDF security assessment in memory."""

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="PathWise Identity Security Assessment",
        author="PathWise",
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="PWTitle",
            parent=styles["Title"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#25213F"),
            spaceAfter=5,
        )
    )

    styles.add(
        ParagraphStyle(
            name="PWSmall",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
        )
    )

    styles.add(
        ParagraphStyle(
            name="PWSection",
            parent=styles["Heading2"],
            textColor=colors.HexColor("#5141A8"),
            spaceBefore=10,
            spaceAfter=6,
        )
    )

    story = []

    env = report.get("environment", {})

    story.append(
        Paragraph("PathWise", styles["PWTitle"])
    )

    story.append(
        Paragraph(
            "IDENTITY SECURITY ASSESSMENT REPORT",
            styles["Heading2"]
        )
    )

    story.append(
        Paragraph(
            f"Environment: {_safe_text(env.get('name', 'Unnamed environment'))}",
            styles["BodyText"]
        )
    )

    story.append(
        Paragraph(
            f"Classification: {_safe_text(env.get('classification', 'Not specified'))}",
            styles["BodyText"]
        )
    )

    story.append(
        Paragraph(
            f"Generated (UTC): {_safe_text(report['generated_utc'])}",
            styles["PWSmall"]
        )
    )

    story.append(Spacer(1, 8))

    # Risk summary
    levels = (
        frame["Risk level"].value_counts().to_dict()
        if not frame.empty
        else {}
    )

    summary = [
        ["Identities", "Critical", "High", "Medium", "Low"],
        [
            str(len(frame)),
            str(levels.get("Critical", 0)),
            str(levels.get("High", 0)),
            str(levels.get("Medium", 0)),
            str(levels.get("Low", 0)),
        ],
    ]

    summary_table = Table(
        summary,
        colWidths=[34 * mm] * 5
    )

    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#29243F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F0EEFA")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5D1E4")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ])
    )

    story.extend([
        summary_table,
        Paragraph("Identity risk ranking", styles["PWSection"]),
    ])

    # Identity ranking table
    table_data = [
        ["Identity", "ID", "Reachable", "Score", "Level"]
    ]

    for _, row in frame.iterrows():
        table_data.append([
            _safe_text(row["Identity"]),
            _safe_text(row["ID"]),
            str(row["Reachable assets"]),
            str(row["Risk score"]),
            _safe_text(row["Risk level"]),
        ])

    ranking = Table(
        table_data,
        repeatRows=1,
        colWidths=[52 * mm, 20 * mm, 24 * mm, 18 * mm, 22 * mm]
    )

    ranking.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#29243F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D8D5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, colors.HexColor("#F7F6FA")]
            ),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ])
    )

    story.append(ranking)

    # Priority identity observations
    story.append(
        Paragraph(
            "Priority identity observations",
            styles["PWSection"]
        )
    )

    for item in report["identities"][:8]:
        ident = item["identity"]
        profile = item["risk_profile"]

        title = (
            f"{ident.get('name', ident.get('id'))} "
            f"({ident.get('id')}) · "
            f"{profile.get('score', 0)}/100 · "
            f"{profile.get('level', 'Low')}"
        )

        lines = [
            f"- {_safe_text(indicator)}"
            for indicator in profile.get("indicators", [])
        ]

        story.append(
            KeepTogether([
                Paragraph(
                    _safe_text(title),
                    styles["Heading4"]
                ),
                Paragraph(
                    "<br/>".join(lines)
                    if lines
                    else "No elevated indicators.",
                    styles["PWSmall"]
                ),
                Spacer(1, 5),
            ])
        )

    # Sensitive attack-path evidence
    story.append(
        Paragraph(
            "Sensitive attack-path evidence",
            styles["PWSection"]
        )
    )

    path_count = 0

    for item in report["identities"]:
        ident_name = item["identity"].get(
            "name",
            item["identity"].get("id")
        )

        for path in item.get("attack_paths", [])[:3]:
            nodes = path.get("path", [])

            label = " → ".join(
                _safe_text(node)
                for node in nodes
            )

            story.append(
                Paragraph(
                    (
                        f"{_safe_text(ident_name)} → "
                        f"{_safe_text(path.get('asset_name', path.get('asset_id')))} "
                        f"({_safe_text(path.get('sensitivity', 'unknown'))}): "
                        f"{label}"
                    ),
                    styles["PWSmall"]
                )
            )

            path_count += 1

            if path_count >= 18:
                break

        if path_count >= 18:
            break

    if path_count == 0:
        story.append(
            Paragraph(
                "No reachable attack paths were found in this graph.",
                styles["PWSmall"]
            )
        )

    # Methodology and limitations
    story.append(
        Paragraph(
            "Methodology and limitations",
            styles["PWSection"]
        )
    )

    story.append(
        Paragraph(
            _safe_text(report["methodology"]["risk_index"]),
            styles["PWSmall"]
        )
    )

    story.append(
        Paragraph(
            _safe_text(report["methodology"]["limitations"]),
            styles["PWSmall"]
        )
    )

    story.append(Spacer(1, 6))

    story.append(
        Paragraph(
            f"Dataset SHA-256: {_safe_text(report['dataset_sha256'])}",
            styles["PWSmall"]
        )
    )

    # Footer on every page
    def footer(canvas, document):
        canvas.saveState()

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#777777"))

        canvas.drawString(
            16 * mm,
            9 * mm,
            "PathWise - Identity Security Intelligence - Synthetic/demo assessment"
        )

        canvas.drawRightString(
            A4[0] - 16 * mm,
            9 * mm,
            f"Page {document.page}"
        )

        canvas.restoreState()

    doc.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    return buffer.getvalue()


def render_page():
    """Render the Reports & Analytics page."""

    data, graph = get_context()

    page_header(
        "Evidence",
        "Reports & analytics",
        "Generate a reproducible assessment snapshot with risk rankings and attack-path evidence."
    )

    report, frame = _build_report(data, graph)

    if frame.empty:
        st.info(
            "There are no identities to include in this assessment."
        )
        return

    # Summary metrics
    levels = frame["Risk level"].value_counts().to_dict()

    a, b, c, d = st.columns(4)

    a.metric("Identities assessed", len(frame))
    b.metric("Critical risk", levels.get("Critical", 0))
    c.metric("High risk", levels.get("High", 0))
    d.metric(
        "Sensitive paths",
        int(frame["Sensitive paths"].sum())
    )

    st.subheader("Identity risk ranking")

    st.dataframe(
        frame,
        use_container_width=True,
        hide_index=True
    )

    # Export section
    st.subheader("Export assessment")

    st.caption(
        "Exports are generated from the active in-session dataset, "
        "not automatically from the bundled file."
    )

    json_bytes = json.dumps(
        report,
        indent=2,
        ensure_ascii=False
    ).encode("utf-8")

    csv_bytes = frame.to_csv(
        index=False
    ).encode("utf-8")

    # Bind the cached PDF to the exact active dataset. This prevents a PDF
    # generated for a previous uploaded environment from being downloaded.
    current_report_hash = report["dataset_sha256"]
    cached_report_hash = st.session_state.get("pathwise_pdf_report_sha256")
    regenerate_pdf = (
        "pathwise_pdf_report" not in st.session_state
        or cached_report_hash != current_report_hash
        or st.button("Regenerate PDF assessment", type="primary")
    )
    if regenerate_pdf:
        try:
            st.session_state["pathwise_pdf_report"] = _pdf_bytes(
                report,
                frame
            )
            st.session_state["pathwise_pdf_report_sha256"] = current_report_hash

            record_event(
                "report_generated",
                "PDF assessment",
                f"{len(frame)} identities; "
                f"{len(data.get('assets', []))} assets"
            )

            st.success(
                "PDF assessment generated successfully."
            )

        except Exception as exc:
            st.error(
                f"PDF generation failed: {exc}"
            )

    # Download PDF
    if st.session_state.get("pathwise_pdf_report"):
        st.download_button(
            "Download PDF assessment",
            st.session_state["pathwise_pdf_report"],
            file_name="pathwise_security_assessment.pdf",
            mime="application/pdf",
            on_click=record_event,
            args=(
                "report_downloaded",
                "PDF assessment",
                "PDF export downloaded"
            )
        )

    # Download JSON
    st.download_button(
        "Download full JSON assessment",
        json_bytes,
        file_name="pathwise_security_assessment.json",
        mime="application/json",
        on_click=record_event,
        args=(
            "report_downloaded",
            "JSON assessment",
            "JSON export downloaded"
        )
    )

    # Download CSV
    st.download_button(
        "Download identity risk CSV",
        csv_bytes,
        file_name="pathwise_identity_risk.csv",
        mime="text/csv",
        on_click=record_event,
        args=(
            "report_downloaded",
            "CSV risk summary",
            "CSV export downloaded"
        )
    )

    st.caption(
        f"Active dataset SHA-256: {report['dataset_sha256']}"
    )

    st.caption(
        "Risk values are heuristic prioritisation indices, "
        "not probabilities of compromise."
    )
