"""
Design system for the Identity Attack Path Analyzer.

Every colour, font and component style used by the UI is defined here so
that pages stay consistent. Business logic never imports from this module.
"""

# --------------------------------------------------
# TOKENS
# --------------------------------------------------

COLORS = {
    "bg": "#0A0C10",          # app canvas
    "surface": "#11141A",     # panels
    "raised": "#181C24",      # rows, inputs, tiles inside panels
    "border": "#232833",
    "border_strong": "#2F3543",
    "text": "#E3E6ED",
    "text_2": "#9AA1B0",
    "text_3": "#646B7A",
    "accent": "#8C7BFF",      # navigation and selection only
}

# Severity scale: used for risk levels, asset sensitivity and badges.
SEVERITY = {
    "critical": "#F0454B",
    "high": "#F28C28",
    "medium": "#E5C147",
    "low": "#3FB68B",
}

# Entity colours: deliberately distinct from the severity scale.
ENTITY = {
    "user": "#A594FF",
    "service_account": "#3CC4D9",
    "role": "#7F93B5",
    "asset": "#C9CED8",       # assets are recoloured by sensitivity
}

ENTITY_LABELS = {
    "user": "User",
    "service_account": "Service account",
    "role": "Role",
    "asset": "Asset",
}

FONT_SANS = "'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif"
FONT_MONO = "'IBM Plex Mono', 'Cascadia Mono', Consolas, monospace"


def severity_color(level):
    return SEVERITY.get(str(level).lower(), COLORS["text_3"])


# --------------------------------------------------
# GLOBAL CSS
# --------------------------------------------------

_FONT_FACES = "".join(
    f"@font-face{{font-family:'{family}';src:url('app/static/fonts/{file}.woff2') "
    f"format('woff2');font-weight:{weight};font-display:swap;}}"
    for family, file, weight in [
        ("IBM Plex Sans", "IBMPlexSans-Regular", 400),
        ("IBM Plex Sans", "IBMPlexSans-Medium", 500),
        ("IBM Plex Sans", "IBMPlexSans-SemiBold", 600),
        ("IBM Plex Mono", "IBMPlexMono-Regular", 400),
        ("IBM Plex Mono", "IBMPlexMono-Medium", 500),
    ]
)

_CSS = """
:root{
  --bg:%(bg)s; --surface:%(surface)s; --raised:%(raised)s;
  --border:%(border)s; --border-strong:%(border_strong)s;
  --text:%(text)s; --text-2:%(text_2)s; --text-3:%(text_3)s;
  --accent:%(accent)s;
  --sans:%(sans)s; --mono:%(mono)s;
}

/* ---------- base ---------- */
.stApp, .stApp p, .stApp label, .stApp input, .stApp button,
.stApp li, .stApp td, .stApp th, .stApp h1, .stApp h2, .stApp h3 { font-family: var(--sans); }
[data-testid="stSidebarNavLink"] span:not([data-testid="stIconMaterial"]){ font-family: var(--sans); }
.stApp { background: var(--bg); color: var(--text); }
[data-testid="stHeader"] { background: transparent; height: 0; }
[data-testid="stMainBlockContainer"],
[data-testid="stAppViewBlockContainer"]{
  max-width: none !important; width: 100%% !important; box-sizing: border-box;
  margin: 0 !important;
  padding: 20px 16px 24px 16px !important;   /* left/right 16px; was 24px */
}
[data-testid="stMain"]{ padding-left: 0 !important; margin-left: 0 !important; }
[data-testid="stVerticalBlock"] { gap: 12px; }

/* ---------- sidebar ---------- */
[data-testid="stSidebar"]{
  background: var(--surface); border-right: 1px solid var(--border);
  min-width: 232px !important; max-width: 232px !important;
  overflow-x: hidden !important;
}
[data-testid="stSidebarNav"] header, [data-testid="stNavSectionHeader"]{
  color: var(--text-3); font-size: 11px; font-weight: 500;
  padding: 14px 16px 6px 16px; letter-spacing: .02em;
}
[data-testid="stSidebarNavLink"]{
  border-radius: 3px; margin: 1px 12px; padding: 6px 10px; width: auto;
  border-left: 2px solid transparent;
}
[data-testid="stSidebarNavLink"] span{ color: var(--text-2); font-size: 13.5px; }
[data-testid="stSidebarNavLink"]:hover{ background: var(--raised); }
[data-testid="stSidebarNavLink"][aria-current="page"]{
  background: rgba(140,123,255,.10); border-left-color: var(--accent);
}
[data-testid="stSidebarNavLink"] [data-testid="stIconMaterial"]{ color: var(--text-3); font-size: 18px; }
[data-testid="stSidebarNavLink"][aria-current="page"] [data-testid="stIconMaterial"]{ color: var(--accent); }
[data-testid="stSidebarNavLink"][aria-current="page"] span:not([data-testid="stIconMaterial"]){ color: var(--text); font-weight: 500; }

/* Align sidebar category headings and navigation with the account section. */
[data-testid="stSidebarNav"] header,
[data-testid="stSidebarNav"] [data-testid="stNavSectionHeader"] {
    padding-left: 0 !important;
    margin-left: 0 !important;
}
[data-testid="stSidebarNavLink"] {
    margin-left: 0 !important;
    margin-right: 0 !important;
    box-sizing: border-box !important;
}
[data-testid="stSidebarContent"] {
    box-sizing: border-box !important;
}
[data-testid="stSidebar"] .sb-foot {
    margin-left: 0 !important;
    padding-left: 0 !important;
}

/* ==========================================================
   PATHWISE BRAND + SIDEBAR TOGGLE  (single source of truth)
   ========================================================== */

/* Hide every Streamlit logo image (sidebar and top header).
   The brand is drawn in CSS on the native toggle buttons instead. */
[data-testid="stSidebarHeader"] a,
[data-testid="stSidebarHeader"] img,
[data-testid="stLogoLink"],
[data-testid="stSidebarLogoLink"],
[data-testid="stSidebarCollapsedControl"] a,
[data-testid="stSidebarCollapsedControl"] img,
[data-testid="stHeaderLogo"],
[data-testid="stHeader"] [data-testid="stLogo"],
[data-testid="stHeader"] img{
  display: none !important;
}

/* ---------- EXPANDED: values identical to the previous final cascade ---------- */

[data-testid="stSidebarHeader"]{
  position: relative !important;
  display: flex !important; flex-direction: row !important; flex-wrap: nowrap;
  justify-content: flex-start !important; align-items: center !important;
  box-sizing: border-box !important; width: 100%% !important; height: auto;
  min-height: 64px !important;
  padding: 14px 16px 14px 36px !important;
  gap: 10px !important;
  overflow: visible !important;
}

/* Native collapse control = the PathWise icon */
[data-testid="stSidebarHeader"] [data-testid="stSidebarCollapseButton"]{
  opacity: 1 !important; visibility: visible !important; z-index: 999 !important;
  position: relative !important; top: 10px !important; left: -46px !important; right: auto !important;
  transform: none !important;
  order: 0; flex: 0 0 40px !important;
  width: 40px !important; min-width: 40px !important; height: 40px !important;
  margin: 0 !important;
  display: flex; align-items: center; justify-content: center;
}
[data-testid="stSidebarHeader"] [data-testid="stSidebarCollapseButton"] button{
  order: 0; flex: 0 0 40px !important; box-sizing: border-box;
  display: flex !important; align-items: center !important; justify-content: center !important;
  width: 40px !important; min-width: 40px !important; height: 40px !important;
  padding: 0 !important; cursor: pointer; opacity: 1 !important;
  color: #B9ADFF !important;
  border: 1px solid #6F5FD6 !important; border-radius: 10px !important;
  background: #191D2B url("data:image/svg+xml;utf8,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none'%%3E%%3Cpath d='M5 19L12 5L19 19' stroke='%%23C4B9FF' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%%3E%%3Ccircle cx='12' cy='5' r='2.6' fill='%%23F0454B'/%%3E%%3Ccircle cx='5' cy='19' r='2.6' fill='%%238C7BFF'/%%3E%%3Ccircle cx='19' cy='19' r='2.6' fill='%%233CC4D9'/%%3E%%3C/svg%%3E") no-repeat center / 24px 24px !important;
  box-shadow: 0 0 12px rgba(140,123,255,.55), 0 0 26px rgba(140,123,255,.25);
  transition: all .2s ease !important;
  animation: pwGlow 3.2s ease-in-out infinite alternate;
}
[data-testid="stSidebarHeader"] [data-testid="stSidebarCollapseButton"] button:hover{
  background-color: #292341 !important; border-color: #9A89FF !important;
  box-shadow: 0 0 18px rgba(140,123,255,.38) !important;
  transform: scale(1.06);
}
[data-testid="stSidebarHeader"] [data-testid="stSidebarCollapseButton"] button:focus-visible{
  outline: 2px solid #A594FF !important; outline-offset: 3px !important;
}
[data-testid="stSidebarHeader"] [data-testid="stSidebarCollapseButton"] button > *{
  display: none !important;
}

/* Wordmark beside the icon (expanded only) */
[data-testid="stSidebarHeader"]::after{
  content: "PathWise";
  position: relative !important; top: 10px !important; left: -46px !important;
  order: 1 !important; flex: 0 0 auto !important; min-width: max-content;
  margin: 0 0 0 5px !important;
  overflow: visible; white-space: nowrap !important;
  font-family: var(--sans); font-size: 22px !important; font-weight: 700 !important;
  letter-spacing: -.01em; line-height: 1 !important;
  color: #FFFFFF; text-shadow: 0 0 18px rgba(140,123,255,.5);
}

@keyframes pwGlow{
  from{ box-shadow: 0 0 10px rgba(140,123,255,.45), 0 0 22px rgba(140,123,255,.20); }
  to{ box-shadow: 0 0 16px rgba(165,148,255,.85), 0 0 34px rgba(140,123,255,.40); }
}

/* ---------- COLLAPSED ---------- */

/* Collapsed state is detected by the native expand button, which Streamlit
   renders only while the sidebar is collapsed. aria-expanded is kept as a
   fallback for versions that set it. */

/* Release the 232px width lock so the sidebar column shrinks to zero and the
   main area takes the full browser width. */
body:has([data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"]) [data-testid="stSidebar"],
[data-testid="stSidebar"][aria-expanded="false"]{
  width: 0 !important; min-width: 0 !important; max-width: 0 !important;
  border-right-width: 0 !important;
}

/* Clear the floating icon so it never sits on top of the page title. */
body:has([data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"]) [data-testid="stMainBlockContainer"],
body:has([data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"]) [data-testid="stAppViewBlockContainer"],
body:has([data-testid="stSidebar"][aria-expanded="false"]) [data-testid="stMainBlockContainer"],
body:has([data-testid="stSidebar"][aria-expanded="false"]) [data-testid="stAppViewBlockContainer"]{
  padding-top: 66px !important;
}

/* Native expand control = the PathWise icon, alone, at the top-left.
   Newer Streamlit: stExpandSidebarButton. Older: stSidebarCollapsedControl. */
[data-testid="stSidebarCollapsedControl"]{
  position: fixed !important; top: 14px !important; left: 14px !important;
  width: 40px !important; height: 40px !important;
  margin: 0 !important; padding: 0 !important;
  background: transparent !important; z-index: 1000000 !important;
}
[data-testid="stSidebarCollapsedControl"]::after{ content: none !important; display: none !important; }

[data-testid="stSidebarCollapsedControl"] button,
button[data-testid="stExpandSidebarButton"],
[data-testid="stExpandSidebarButton"] button{
  position: fixed !important; top: 14px !important; left: 14px !important;
  right: auto !important; bottom: auto !important; z-index: 1000000 !important;
  display: flex !important; align-items: center !important; justify-content: center !important;
  box-sizing: border-box !important;
  width: 40px !important; min-width: 40px !important; height: 40px !important;
  margin: 0 !important; padding: 0 !important;
  opacity: 1 !important; visibility: visible !important; cursor: pointer;
  font-size: 0 !important; color: transparent !important;   /* kills any chevron glyph text */
  border: 1px solid #6F5FD6 !important; border-radius: 10px !important;
  background: #191D2B url("data:image/svg+xml;utf8,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none'%%3E%%3Cpath d='M5 19L12 5L19 19' stroke='%%23C4B9FF' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%%3E%%3Ccircle cx='12' cy='5' r='2.6' fill='%%23F0454B'/%%3E%%3Ccircle cx='5' cy='19' r='2.6' fill='%%238C7BFF'/%%3E%%3Ccircle cx='19' cy='19' r='2.6' fill='%%233CC4D9'/%%3E%%3C/svg%%3E") no-repeat center / 24px 24px !important;
  box-shadow: 0 0 12px rgba(140,123,255,.55), 0 0 26px rgba(140,123,255,.25);
  transition: all .2s ease !important;
  animation: pwGlow 3.2s ease-in-out infinite alternate;
}
[data-testid="stSidebarCollapsedControl"] button:hover,
button[data-testid="stExpandSidebarButton"]:hover,
[data-testid="stExpandSidebarButton"] button:hover{
  background-color: #292341 !important; border-color: #9A89FF !important;
  box-shadow: 0 0 18px rgba(140,123,255,.38) !important;
  transform: scale(1.06);
}
[data-testid="stSidebarCollapsedControl"] button:focus-visible,
button[data-testid="stExpandSidebarButton"]:focus-visible,
[data-testid="stExpandSidebarButton"] button:focus-visible{
  outline: 2px solid #A594FF !important; outline-offset: 3px !important;
}
[data-testid="stSidebarCollapsedControl"] button > *,
button[data-testid="stExpandSidebarButton"] > *,
[data-testid="stExpandSidebarButton"] button > *{
  display: none !important;
}

/* ---------- panels: st.container(key="panel_*") ---------- */
[class*="st-key-panel"]{
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 4px; padding: 14px 16px 16px 16px;
}

/* ---------- inputs ---------- */
.stSelectbox label p{ color: var(--text-3); font-size: 12px; }
div[data-baseweb="select"] > div{
  background: var(--raised); border: 1px solid var(--border-strong);
  border-radius: 3px; min-height: 34px; font-size: 13.5px;
}
div[data-baseweb="select"] > div:focus-within{ border-color: var(--accent); }
[data-baseweb="popover"] ul{ background: var(--raised); }

.stButton > button{
  background: var(--raised); color: var(--text); border: 1px solid var(--border-strong);
  border-radius: 3px; font-size: 13px; font-weight: 500; padding: 4px 14px;
}
.stButton > button:hover{ border-color: var(--accent); color: var(--text); }
.stButton > button[kind="primary"]{ background: var(--accent); border-color: var(--accent); color: #0A0C10; }

/* ---------- components (src/ui.py) ---------- */
.pg-head{ display:flex; flex-direction:column; gap:3px; }
.pg-crumb{ color: var(--text-3); font-size: 12px; }
.pg-title{ color: var(--text); font-size: 20px; font-weight: 600; line-height: 1.25; margin:0; }
.pg-sub{ color: var(--text-2); font-size: 13px; }

.panel-head{ display:flex; justify-content:space-between; align-items:baseline;
  padding-bottom: 10px; margin-bottom: 2px; border-bottom: 1px solid var(--border); }
.panel-title{ color: var(--text); font-size: 14px; font-weight: 600; }
.panel-meta{ color: var(--text-3); font-size: 12px; }

.mono{ font-family: var(--mono); }
.muted{ color: var(--text-2); } .faint{ color: var(--text-3); }

.badge{ display:inline-flex; align-items:center; gap:6px; font-size: 11.5px; font-weight: 500;
  padding: 2px 8px; border-radius: 2px; border: 1px solid; line-height: 1.5; white-space: nowrap; }
.badge::before{ content:""; width:6px; height:6px; border-radius:50%%; background: currentColor; }
.chip{ font-family: var(--mono); font-size: 11.5px; color: var(--text-2);
  background: var(--raised); border: 1px solid var(--border); border-radius: 2px; padding: 1px 6px; }

.kpis{ display:grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.kpi{ background: var(--surface); border: 1px solid var(--border); border-radius: 4px;
  padding: 12px 14px; border-top: 2px solid var(--kpi-color, var(--border-strong)); }
.kpi-label{ color: var(--text-2); font-size: 12.5px; }
.kpi-value{ color: var(--text); font-size: 26px; font-weight: 600; font-family: var(--mono);
  line-height: 1.2; margin-top: 4px; }
.kpi-foot{ color: var(--text-3); font-size: 12px; margin-top: 2px; }

.id-card{ display:flex; gap: 12px; align-items:center; padding: 12px 0; }
.id-glyph{ width: 38px; height: 38px; border-radius: 3px; display:grid; place-items:center;
  font-weight: 600; font-size: 15px; border: 1px solid; }
.id-name{ color: var(--text); font-size: 16px; font-weight: 600; }
.id-meta{ color: var(--text-3); font-size: 12px; display:flex; gap:8px; align-items:center; margin-top:2px; }

.score{ display:grid; grid-template-columns: 1fr auto; gap: 12px; align-items:center;
  background: var(--raised); border: 1px solid var(--border); border-left: 3px solid var(--sev);
  border-radius: 3px; padding: 12px 14px; }
.score-num{ font-family: var(--mono); font-size: 34px; font-weight: 500; color: var(--sev); line-height: 1; }
.score-label{ color: var(--text-2); font-size: 12px; margin-top: 6px; }

.kv{ margin:0; padding-left:0; padding-right:0; display:grid; grid-template-columns: 1fr auto; row-gap: 8px; column-gap: 12px;
  font-size: 13px; padding: 12px 0; border-bottom: 1px solid var(--border); }
.kv dt{ color: var(--text-2); } .kv dd{ margin:0; color: var(--text); font-family: var(--mono); text-align:right; }

.section-label{ color: var(--text-2); font-size: 12.5px; font-weight: 500; margin: 12px 0 8px 0;
  display:flex; justify-content:space-between; }
.rows{ display:flex; flex-direction:column; gap: 6px; }
.row{ display:grid; grid-template-columns: 1fr auto; align-items:center; gap: 10px;
  background: var(--raised); border: 1px solid var(--border); border-radius: 3px; padding: 8px 10px; }
.row-title{ color: var(--text); font-size: 13px; font-weight: 500; }
.row-sub{ color: var(--text-3); font-size: 11.5px; font-family: var(--mono); margin-top: 1px; }

.empty{ color: var(--text-2); font-size: 13px; padding: 14px; border: 1px dashed var(--border-strong);
  border-radius: 3px; text-align:center; }

table.dt{ width:100%%; border-collapse: collapse; font-size: 13px; }
table.dt th{ text-align:left; color: var(--text-3); font-weight: 500; font-size: 12px;
  padding: 8px 10px; border-bottom: 1px solid var(--border); }
table.dt td{ padding: 9px 10px; border-bottom: 1px solid var(--border); color: var(--text); }
table.dt tr:last-child td{ border-bottom: none; }
table.dt td.num{ font-family: var(--mono); text-align:right; }
table.dt th.num{ text-align:right; }

.sb-foot{ margin: 4px 0 0 0; padding-top: 12px; border-top: 1px solid var(--border);
  font-size: 12px; color: var(--text-3); display:grid; grid-template-columns: 1fr auto; row-gap: 4px; }
.sb-foot b{ font-weight: 400; color: var(--text-2); font-family: var(--mono); text-align:right; }
"""


def apply_custom_styles():
    import streamlit as st

    css = _CSS % {**COLORS, "sans": FONT_SANS, "mono": FONT_MONO}
    st.html(f"<style>{_FONT_FACES}{css}</style>")