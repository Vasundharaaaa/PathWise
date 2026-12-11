"""Small HTML components rendered with the design system in styles.py."""

from html import escape

import streamlit as st

from src.styles import ENTITY, ENTITY_LABELS, severity_color


def render(html):
    st.html(html)


def page_header(crumb, title, subtitle=""):
    sub = f'<div class="pg-sub">{escape(subtitle)}</div>' if subtitle else ""
    render(
        f'<div class="pg-head"><div class="pg-crumb">{escape(crumb)}</div>'
        f'<h1 class="pg-title">{escape(title)}</h1>{sub}</div>'
    )


def panel_head(title, meta=""):
    return (
        f'<div class="panel-head"><span class="panel-title">{escape(title)}</span>'
        f'<span class="panel-meta">{meta}</span></div>'
    )


def badge(label, level=None):
    color = severity_color(level or label)
    return (
        f'<span class="badge" style="color:{color};border-color:{color}55;'
        f'background:{color}14">{escape(str(label))}</span>'
    )


def entity_glyph(name, node_type):
    color = ENTITY.get(node_type, "#9AA1B0")
    return (
        f'<div class="id-glyph" style="color:{color};border-color:{color}66;'
        f'background:{color}14">{escape(name[:1].upper())}</div>'
    )


def entity_label(node_type):
    return ENTITY_LABELS.get(node_type, node_type.replace("_", " ").capitalize())


def kpi(label, value, foot="", color=None):
    style = f' style="--kpi-color:{color}"' if color else ""
    foot_html = f'<div class="kpi-foot">{foot}</div>' if foot else ""
    return (
        f'<div class="kpi"{style}><div class="kpi-label">{escape(label)}</div>'
        f'<div class="kpi-value">{value}</div>{foot_html}</div>'
    )
