
"""Identity Analyzer - Biometric Authentication Interface."""

import streamlit as st
import streamlit.components.v1 as components


# ==========================================================
# DEMO AUTHENTICATION ACCOUNTS
# ==========================================================

DEMO_USERS = {
    "admin": "admin123",
    "analyst": "analyst123"
}


# ==========================================================
# MATRIX BACKGROUND
# ==========================================================

def _render_matrix_background():

    components.html(
        """
        <!DOCTYPE html>
        <html>
        <head>
        <style>
        html, body {
            margin: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            background: transparent;
        }

        canvas {
            display: block;
            width: 100%;
            height: 100%;
            opacity: .38;
        }

        .vignette {
            position: absolute;
            inset: 0;
            background:
                radial-gradient(
                    ellipse at center,
                    rgba(5,10,8,.04) 0%,
                    rgba(5,9,8,.38) 58%,
                    rgba(5,8,8,.88) 100%
                );
        }
        </style>
        </head>

        <body>

        <canvas id="matrix"></canvas>
        <div class="vignette"></div>

        <script>
        const canvas = document.getElementById("matrix");
        const ctx = canvas.getContext("2d");

        const glyphs = "010110011010101";

        let w, h;
        let drops = [];
        const font = 15;

        function resize() {

            const dpr = Math.min(
                window.devicePixelRatio || 1,
                1.5
            );

            w = window.innerWidth;
            h = window.innerHeight;

            canvas.width = w * dpr;
            canvas.height = h * dpr;

            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

            const cols = Math.ceil(w / font);

            drops = Array.from(
                {length: cols},
                () => Math.random() * -90
            );
        }

        function draw() {

            ctx.clearRect(0, 0, w, h);

            ctx.font = "12px Consolas, monospace";

            for (let i = 0; i < drops.length; i++) {

                const y = drops[i] * font;

                const ch = glyphs[
                    Math.floor(Math.random() * glyphs.length)
                ];

                ctx.fillStyle =
                    `rgba(73,255,151,${.16 + Math.random() * .38})`;

                ctx.fillText(ch, i * font, y);

                if (y > h && Math.random() > .978) {
                    drops[i] = 0;
                }

                drops[i] += .24 + Math.random() * .34;
            }

            requestAnimationFrame(draw);
        }

        window.addEventListener("resize", resize);

        resize();
        draw();
        </script>

        </body>
        </html>
        """,
        height=1,
        scrolling=False
    )


# ==========================================================
# FINGERPRINT GRAPHIC
# ==========================================================

def _fingerprint_markup():
    """Loop-type fingerprint: nested core ridges plus lower delta arches."""

    import math

    cx = 90
    base_y = 112
    loop_end = 124
    paths = []

    def to_path(points, dash=""):
        d = "M " + " L ".join(
            f"{x:.1f},{y:.1f}" for x, y in points
        )
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        return f'<path d="{d}"{extra}/>'

    # Nested loop ridges
    for k in range(15):

        w = 5 + k * 5.0
        h = 8 + k * 5.6
        c = cx + 1.8 * math.sin(k * 0.5)

        pts = []

        for s in range(9):

            y = loop_end - (loop_end - base_y) * s / 8
            x = (
                c - w - 0.08 * (y - base_y)
                + 0.7 * math.sin(y * 0.15 + k)
            )
            pts.append((x, y))

        for a in range(1, 24):

            ang = math.pi - math.pi * a / 24
            x = c + w * math.cos(ang)
            y = base_y - h * math.sin(ang)

            pts.append((x, y))

        for s in range(9):

            y = base_y + (loop_end - base_y) * s / 8
            x = (
                c + w + 0.08 * (y - base_y)
                + 0.7 * math.sin(y * 0.15 + k + 2)
            )
            pts.append((x, y))

        dash = "46 3 30 4" if k % 3 == 1 else ""
        paths.append(to_path(pts, dash))

    # Lower fingerprint arches
    for j in range(5):

        y0 = 136 + j * 6.4
        amp = 13 - j * 2.0
        pts = []

        for x in range(8, 175, 7):

            t = (x - cx) / 82
            y = (
                y0 - amp * (1 - t * t)
                + 0.6 * math.sin(x * 0.2 + j)
            )
            pts.append((x, y))

        paths.append(to_path(pts))

    ridge_markup = "".join(paths)

    return (
        '<div class="fingerprint-stage">'
        '<div class="fingerprint-halo"></div>'
        '<svg class="fingerprint" viewBox="0 0 180 180" '
        'role="img" aria-label="Biometric fingerprint">'
        '<defs>'
        '<clipPath id="fingerprintClip">'
        '<ellipse cx="90" cy="90" rx="66" ry="78"/>'
        '</clipPath>'
        '<filter id="fingerGlow" x="-50%" y="-50%" '
        'width="200%" height="200%">'
        '<feGaussianBlur stdDeviation="1.2" result="blur"/>'
        '<feMerge><feMergeNode in="blur"/>'
        '<feMergeNode in="SourceGraphic"/></feMerge>'
        '</filter>'
        '</defs>'
        '<circle class="fingerprint-disc" cx="90" cy="90" r="78"/>'
        '<g class="fingerprint-ridges" '
        'clip-path="url(#fingerprintClip)" filter="url(#fingerGlow)">'
        + ridge_markup +
        '</g>'
        '<circle class="fingerprint-ring" cx="90" cy="90" r="79"/>'
        '</svg>'
        '</div>'
    )


def _shield_markup():
    """Blue security shield used on the success screen."""

    return (
        '<div class="shield-wrap">'
        '<div class="shield-orbit orbit-one"></div>'
        '<div class="shield-orbit orbit-two"></div>'
        '<svg class="shield-icon" viewBox="0 0 120 120" '
        'role="img" aria-label="Verified security shield">'
        '<path class="shield-outline" '
        'd="M60 9 L98 24 V53 C98 79 82 99 60 111 '
        'C38 99 22 79 22 53 V24 Z"/>'
        '<path class="shield-check" d="M40 59 L53 72 L81 43"/>'
        '</svg>'
        '</div>'
    )


# ==========================================================
# COMMON LOGIN STYLES
# ==========================================================

def _login_styles():

    st.markdown("""
    <style>

    /* ---------- APPLICATION LAYOUT ---------- */

    [data-testid="stHeader"] {
        background: transparent !important;
    }

    [data-testid="stMainBlockContainer"] {
        max-width: 100% !important;
        min-height: 100vh !important;
        padding: 1rem 1rem !important;
        position: relative;
        z-index: 2;
        display: flex;
        align-items: center;
        justify-content: center;
        box-sizing: border-box !important;
    }

    [data-testid="stMainBlockContainer"] > div {
        width: 100%;
    }

    [data-testid="stCustomComponentV1"],
    [data-testid="stIFrame"] {
        position: fixed !important;
        inset: 0 !important;
        width: 100vw !important;
        height: 100vh !important;
        z-index: 0 !important;
        pointer-events: none !important;
        border: 0 !important;
    }

    [data-testid="stCustomComponentV1"] iframe,
    [data-testid="stIFrame"] iframe {
        width: 100% !important;
        height: 100% !important;
        border: 0 !important;
    }

    [data-testid="stSidebar"],
    [data-testid="stSidebarCollapsedControl"] {
        display: none !important;
    }

    .stApp {
        background:
            radial-gradient(
                ellipse at 50% 44%,
                rgba(13,34,25,.26),
                transparent 52%
            ),
            #070b09 !important;
    }

    /* ---------- LOGIN CARD ---------- */

    .st-key-login_shell {
        width: min(100%, 480px) !important;
        max-width: 480px !important;

        height: auto !important;
        min-height: 0 !important;
        max-height: none !important;

        margin: 0 auto !important;

        padding: 1.6rem 2.1rem 1.3rem !important;

        box-sizing: border-box !important;

        background: rgba(10,15,13,.91) !important;

        border: 1px solid rgba(91,133,108,.27) !important;

        border-radius: 18px !important;

        box-shadow:
            0 24px 90px rgba(0,0,0,.55),
            0 0 42px rgba(37,181,95,.055),
            inset 0 1px 0 rgba(180,255,208,.035) !important;

        backdrop-filter: blur(16px);

        position: relative;
        z-index: 3;

        /* Critical scrollbar fix */
        overflow: visible !important;
        overflow-y: visible !important;
        overflow-x: visible !important;

        scrollbar-width: none !important;
        -ms-overflow-style: none !important;
    }

    .st-key-login_shell::-webkit-scrollbar,
    .st-key-login_shell *::-webkit-scrollbar {
        display: none !important;
        width: 0 !important;
        height: 0 !important;
    }

    /* Prevent nested Streamlit blocks from creating scrollbars */

    .st-key-login_shell > div,
    .st-key-login_shell [data-testid="stVerticalBlock"] {
        max-height: none !important;
        height: auto !important;
        overflow: visible !important;
    }

    /* ---------- BRAND ---------- */

    .login-brand {
        display: inline-block;
        width: 100%;
        padding: 7px 12px;
        border: 1px solid rgba(83,174,122,.16);
        border-radius: 999px;
        background: rgba(32,108,67,.09);

        font-family: 'IBM Plex Mono', Consolas, monospace;
        color: #9aaea0;
        font-size: 10px;
        letter-spacing: .22em;
        text-transform: uppercase;
        text-align: center;
        margin: 8px 0 8px;
        box-sizing: border-box;
    }

    .login-status {
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 7px;
        margin: 9px 0 2px;
        color: #6f8d79;
        font-family: 'IBM Plex Mono', Consolas, monospace;
        font-size: 8px;
        letter-spacing: .13em;
    }

    .status-dot {
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background: #45d987;
        box-shadow: 0 0 9px rgba(69,217,135,.8);
    }

    .status-divider {
        color: #385b45;
        margin: 0 3px;
    }

    /* ---------- HEADINGS ---------- */

    .login-title {
        color: #edf4ef;
        font-size: 31px;
        font-weight: 600;
        text-align: center;
        margin: 0;
        line-height: 1.2;
        letter-spacing: -.045em;
    }

    .login-subtitle {
        color: #8e9b92;
        font-size: 13px;
        text-align: center !important;
        width: 100%;
        max-width: 340px;
        margin: 9px auto 19px;
        line-height: 1.6;
    }

    /* ---------- FINGERPRINT ---------- */

    .fingerprint-stage {
        width: 100%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        margin: 0 auto 10px;
        position: relative;
    }

    .fingerprint-halo {
        position: absolute;
        top: 4px;
        width: 142px;
        height: 142px;
        border-radius: 50%;
        background: radial-gradient(
            circle,
            rgba(32,195,112,.13) 0%,
            rgba(20,125,76,.07) 42%,
            transparent 72%
        );
        border: 1px solid rgba(76,211,137,.13);
        box-shadow: 0 0 35px rgba(31,184,104,.08);
        animation: haloBreathe 4s ease-in-out infinite;
    }

    .fingerprint {
        width: 118px;
        height: 118px;
        position: relative;
        z-index: 1;
        overflow: visible;
        animation: fingerprintPulse 3.4s ease-in-out infinite;
    }

    .fingerprint-ridges path {
        fill: none;
        stroke: #55f39a;
        stroke-width: 1.9;
        stroke-linecap: round;
        stroke-linejoin: round;
        opacity: .94;
    }

    .fingerprint-disc {
        fill: rgba(5,24,15,.78);
        stroke: rgba(71,219,139,.28);
        stroke-width: 1;
    }

    .fingerprint-ring {
        fill: none;
        stroke: rgba(77,229,148,.38);
        stroke-width: 1.2;
    }

    @keyframes fingerprintPulse {
        0%, 100% {
            filter: drop-shadow(0 0 8px rgba(60,255,132,.24));
            opacity: .84;
        }

        50% {
            filter: drop-shadow(0 0 19px rgba(60,255,132,.52));
            opacity: 1;
        }
    }

    @keyframes haloBreathe {
        0%, 100% {
            transform: scale(.96);
            opacity: .65;
        }

        50% {
            transform: scale(1.04);
            opacity: 1;
        }
    }

    /* ---------- LOGIN FORM ---------- */

    .st-key-login_shell [data-testid="stForm"] {
        background: rgba(255,255,255,.015) !important;
        border: 1px solid rgba(115,156,129,.10) !important;
        border-radius: 11px !important;
        padding: 14px 15px 11px !important;

        overflow: visible !important;
        max-height: none !important;
    }

    .st-key-login_shell input {
        background: rgba(14,24,19,.96) !important;
        border: 1px solid #2a4134 !important;
        border-radius: 7px !important;
        color: #e7f2ea !important;
        min-height: 44px !important;
        font-size: 14px !important;
        transition: border-color .2s ease, box-shadow .2s ease;
    }

    .st-key-login_shell input:focus {
        border-color: #42c982 !important;
        box-shadow: 0 0 0 3px rgba(66,201,130,.09) !important;
    }

    .st-key-login_shell label {
        color: #c8d3cb !important;
        font-size: 12px !important;
    }

    .st-key-login_shell [data-testid="stFormSubmitButton"] button {
        width: 100%;
        min-height: 43px;
        border-radius: 7px !important;

        background: linear-gradient(
            110deg,
            #1e9c58,
            #37c878
        ) !important;

        border: 1px solid #48d487 !important;
        color: #04150b !important;
        font-size: 13px !important;
        font-weight: 600 !important;
    }

    .st-key-login_shell [data-testid="stFormSubmitButton"] button:hover {
        box-shadow: 0 0 22px rgba(56,211,119,.23);
        transform: translateY(-1px);
    }

    /* ---------- FOOTER ---------- */

    .login-foot {
        font-family: 'IBM Plex Mono', Consolas, monospace;
        color: #65756a;
        font-size: 9px;
        letter-spacing: .12em;
        text-align: center;
        margin-top: 13px;
    }

    /* ---------- ACCESS GRANTED ---------- */

    .access-granted {
        font-family: 'IBM Plex Mono', Consolas, monospace;
        text-align: center;
        color: #65f59a;
        letter-spacing: .22em;
        font-size: 13px;
        font-weight: 600;
        text-shadow: 0 0 12px rgba(70,255,137,.6);
        animation: grantedIn .7s ease both;
        margin: 10px 0 18px;
    }

    .access-granted .check {
        display: inline-grid;
        place-items: center;
        border: 1px solid #4ce58b;
        width: 24px;
        height: 24px;
        border-radius: 50%;
        margin-right: 9px;
    }

    @keyframes grantedIn {
        from {
            opacity: 0;
            transform: translateY(7px);
        }

        to {
            opacity: 1;
            transform: translateY(0);
        }
    }

    /* ---------- RESPONSIVE ---------- */

    @media (max-width: 600px) {

        [data-testid="stMainBlockContainer"] {
            padding: .75rem !important;
        }

        .st-key-login_shell {
            width: 100% !important;
            max-width: 440px !important;
            padding: 1.3rem 1.1rem !important;
        }

        .login-title {
            font-size: 25px;
        }
    }

    /* Short desktop and laptop screens */

    @media (max-height: 800px) {

        [data-testid="stMainBlockContainer"] {
            padding: .5rem .75rem !important;
        }

        .st-key-login_shell {
            padding: 1.15rem 2rem 1rem !important;
        }

        .fingerprint {
            width: 104px;
            height: 104px;
        }

        .fingerprint-halo {
            width: 124px;
            height: 124px;
        }

        .fingerprint-stage {
            margin-bottom: 7px;
        }

        .login-subtitle {
            margin-bottom: 15px;
        }

        .login-foot {
            margin-top: 10px;
        }
    }

    @media (prefers-reduced-motion: reduce) {
        .fingerprint,
        .fingerprint-halo,
        .access-granted {
            animation: none !important;
        }
    }

    </style>
    """, unsafe_allow_html=True)


# ==========================================================
# BLUE SUCCESS SCREEN STYLES
# ==========================================================

def _success_styles():

    st.markdown("""
    <style>

    .stApp {
        background:
            radial-gradient(
                ellipse at 50% 42%,
                rgba(20,91,190,.19),
                transparent 48%
            ),
            linear-gradient(
                135deg,
                #050b18,
                #091426 55%,
                #050b18
            ) !important;
    }

    .st-key-login_shell {
        width: min(100%, 440px) !important;
        max-width: 440px !important;

        height: auto !important;
        min-height: 0 !important;
        max-height: none !important;

        margin: 0 auto !important;
        padding: 1.5rem 2rem !important;

        box-sizing: border-box !important;

        background: rgba(9,20,39,.94) !important;
        border: 1px solid rgba(65,145,255,.32) !important;
        border-radius: 18px !important;

        box-shadow:
            0 25px 80px rgba(0,0,0,.55),
            0 0 45px rgba(25,112,255,.12) !important;

        overflow: visible !important;
        overflow-y: visible !important;
        overflow-x: visible !important;

        scrollbar-width: none !important;
        -ms-overflow-style: none !important;
    }

    .st-key-login_shell::-webkit-scrollbar,
    .st-key-login_shell *::-webkit-scrollbar {
        display: none !important;
        width: 0 !important;
        height: 0 !important;
    }

    .st-key-login_shell > div,
    .st-key-login_shell [data-testid="stVerticalBlock"] {
        max-height: none !important;
        height: auto !important;
        overflow: visible !important;
    }

    .shield-wrap {
        width: 132px;
        height: 132px;
        margin: 2px auto 18px;
        position: relative;
        display: flex;
        align-items: center;
        justify-content: center;
    }

    .shield-icon {
        width: 82px;
        height: 82px;
        position: relative;
        z-index: 2;
        overflow: visible;
        filter: drop-shadow(0 0 12px rgba(45,145,255,.55));
        animation: shieldPulse 2.8s ease-in-out infinite;
    }

    .shield-outline {
        fill: rgba(23,91,173,.13);
        stroke: #55aaff;
        stroke-width: 3;
        stroke-linejoin: round;
    }

    .shield-check {
        fill: none;
        stroke: #a8d8ff;
        stroke-width: 5;
        stroke-linecap: round;
        stroke-linejoin: round;
        stroke-dasharray: 60;
        stroke-dashoffset: 60;
        animation: checkDraw .8s .2s ease forwards;
    }

    .shield-orbit {
        position: absolute;
        inset: 5px;
        border: 1px solid rgba(64,155,255,.38);
        border-radius: 50%;
        box-shadow: 0 0 18px rgba(35,125,255,.10);
    }

    .orbit-one {
        animation: orbitPulse 2.8s ease-in-out infinite;
    }

    .orbit-two {
        inset: -3px;
        border-color: rgba(64,155,255,.18);
        animation: orbitPulse 2.8s 1.4s ease-in-out infinite;
    }

    @keyframes shieldPulse {
        0%, 100% {
            filter: drop-shadow(0 0 7px rgba(45,145,255,.35));
            transform: scale(1);
        }

        50% {
            filter: drop-shadow(0 0 20px rgba(45,145,255,.8));
            transform: scale(1.035);
        }
    }

    @keyframes orbitPulse {
        0%, 100% {
            transform: scale(.94);
            opacity: .45;
        }

        50% {
            transform: scale(1.04);
            opacity: 1;
        }
    }

    @keyframes checkDraw {
        to {
            stroke-dashoffset: 0;
        }
    }

    .access-granted {
        font-family: 'IBM Plex Mono', Consolas, monospace;
        text-align: center;
        color: #65b8ff !important;
        letter-spacing: .2em;
        font-size: 12px;
        font-weight: 700;
        text-shadow: 0 0 16px rgba(40,145,255,.8);
        animation: grantedIn .7s ease both;
        margin: 4px 0 18px;
    }

    .access-granted .check {
        display: inline-grid;
        place-items: center;
        border: 1px solid #55aaff;
        width: 23px;
        height: 23px;
        border-radius: 50%;
        margin-right: 9px;
        box-shadow: 0 0 12px rgba(40,145,255,.5);
    }

    .login-title {
        color: #edf5ff !important;
        font-size: 27px !important;
        text-align: center !important;
    }

    .login-subtitle {
        color: #8fa8c8 !important;
        text-align: center !important;
        line-height: 1.65 !important;
        margin-bottom: 22px !important;
    }

    .login-foot {
        color: #54749b !important;
    }

    .st-key-enter_workspace button {
        width: 100% !important;
        min-height: 48px !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        text-align: center !important;

        background: linear-gradient(
            110deg,
            #a9142b,
            #ed2945
        ) !important;

        border: 1px solid #ff6478 !important;
        color: #ffffff !important;
        border-radius: 8px !important;
        font-size: 12px !important;
        font-weight: 700 !important;
        letter-spacing: .075em !important;

        box-shadow:
            0 0 12px rgba(239,38,67,.38),
            0 0 28px rgba(239,38,67,.20) !important;

        transition: all .2s ease !important;
    }

    .st-key-enter_workspace button:hover {
        background: linear-gradient(
            110deg,
            #c51d38,
            #ff405b
        ) !important;

        border-color: #ff9aa8 !important;

        box-shadow:
            0 0 18px rgba(239,38,67,.65),
            0 0 38px rgba(239,38,67,.32) !important;

        transform: translateY(-1px);
    }

    @keyframes grantedIn {
        from {
            opacity: 0;
            transform: translateY(7px);
        }

        to {
            opacity: 1;
            transform: translateY(0);
        }
    }

    @media (prefers-reduced-motion: reduce) {
        .shield-icon,
        .shield-orbit,
        .access-granted {
            animation: none !important;
        }
    }

    </style>
    """, unsafe_allow_html=True)


# ==========================================================
# MAIN AUTHENTICATION FUNCTION
# ==========================================================

def require_login():

    # ------------------------------------------------------
    # BLUE ACCESS GRANTED SCREEN
    # ------------------------------------------------------

    if (
        st.session_state.get("authenticated")
        and st.session_state.get("access_granted")
    ):

        _login_styles()
        _success_styles()

        # No green Matrix animation on this screen.

        with st.container(key="login_shell"):

            st.markdown(
                _shield_markup(),
                unsafe_allow_html=True
            )

            st.markdown(
                '<div class="access-granted">'
                '<span class="check">✓</span>'
                'ACCESS GRANTED'
                '</div>',
                unsafe_allow_html=True
            )

            st.markdown(
                '<h1 class="login-title">'
                'Identity verified'
                '</h1>',
                unsafe_allow_html=True
            )

            st.markdown(
                '<p class="login-subtitle">'
                'Authentication successful. '
                'Your secure workspace is ready.'
                '</p>',
                unsafe_allow_html=True
            )

            # Centered button inside success card.

            left_spacer, button_column, right_spacer = st.columns(
                [0.5, 3, 0.5],
                gap="small",
                vertical_alignment="center",
            )

            with button_column:

                if st.button(
                    "ENTER SECURE WORKSPACE",
                    type="primary",
                    key="enter_workspace",
                    use_container_width=True,
                ):

                    st.session_state.pop("access_granted", None)
                    st.rerun()

            st.markdown(
                '<div class="login-foot">'
                'IDENTITY ANALYZER / SECURITY VERIFIED'
                '</div>',
                unsafe_allow_html=True
            )

        return False

    # ------------------------------------------------------
    # ALREADY AUTHENTICATED
    # ------------------------------------------------------

    if st.session_state.get("authenticated"):

        with st.sidebar:

            st.caption(
                f"Signed in as "
                f"**{st.session_state.get('role', 'analyst').title()}**"
            )

            if st.button("Sign out"):

                for key in (
                    "authenticated",
                    "role",
                    "username",
                    "access_granted"
                ):

                    st.session_state.pop(key, None)

                st.rerun()

        return True

    # ------------------------------------------------------
    # INITIAL GREEN LOGIN SCREEN
    # ------------------------------------------------------

    _render_matrix_background()
    _login_styles()

    with st.container(key="login_shell"):

        st.markdown(
            _fingerprint_markup(),
            unsafe_allow_html=True
        )

        st.markdown(
            '<div class="login-brand">'
            'IDENTITY SECURITY PLATFORM'
            '</div>',
            unsafe_allow_html=True
        )

        st.markdown(
            '<div class="login-status">'
            '<span class="status-dot"></span>'
            'SECURE ACCESS GATE <span class="status-divider">/</span> '
            'SYSTEM ONLINE'
            '</div>',
            unsafe_allow_html=True
        )

        st.markdown(
            '<h1 class="login-title">'
            'Identity Analyzer'
            '</h1>',
            unsafe_allow_html=True
        )

        st.markdown(
            '<p class="login-subtitle">'
            'Sign in to access your security workspace.'
            '</p>',
            unsafe_allow_html=True
        )

        with st.form("login_form"):

            username = st.text_input(
                "Username",
                placeholder="Enter your username"
            )

            password = st.text_input(
                "Password",
                type="password",
                placeholder="Enter your password"
            )

            submitted = st.form_submit_button(
                "Authenticate",
                type="primary",
                use_container_width=True
            )

        if submitted:

            if DEMO_USERS.get(username.strip()) == password:

                st.session_state.authenticated = True
                st.session_state.username = username.strip()

                st.session_state.role = (
                    "admin"
                    if username.strip() == "admin"
                    else "analyst"
                )

                st.session_state.access_granted = True

                st.rerun()

            else:

                st.error(
                    "Authentication failed. "
                    "Check your credentials and try again."
                )

        st.markdown(
            '<div class="login-foot">'
            'IDENTITY ANALYZER / SECURE ACCESS'
            '</div>',
            unsafe_allow_html=True
        )

    return False
