"""Dark, cyan-accented visual theme for the CryptaPFA Streamlit interface."""

CSS = """
<style>
#MainMenu, footer, header {visibility: hidden;}

:root {
    --bg: #0b0f14;
    --panel: #111823;
    --panel-border: #1d2834;
    --cyan: #22d3ee;
    --blue: #3b82f6;
    --text: #e5edf5;
    --muted: #8793a3;
}

html, body, [class*="css"] {
    font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
}

.stApp {
    background: radial-gradient(circle at 15% 0%, #10202a 0%, var(--bg) 45%);
    color: var(--text);
}

section[data-testid="stSidebar"] {
    background: #090d12;
    border-right: 1px solid var(--panel-border);
}

section[data-testid="stSidebar"] > div:first-child {
    padding-top: 1.1rem;
}

/* --- Brand block --- */
.cp-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 2px 4px 16px 4px;
    margin-bottom: 10px;
    border-bottom: 1px solid var(--panel-border);
}

.cp-brand-mark {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 38px;
    height: 38px;
    flex-shrink: 0;
    border-radius: 10px;
    background: linear-gradient(145deg, var(--cyan), var(--blue));
    color: #04121a;
    font-weight: 800;
    font-size: 1.05rem;
    letter-spacing: -0.03em;
    box-shadow: 0 0 18px rgba(34, 211, 238, 0.25);
}

.cp-brand-text h3 {
    margin: 0;
    line-height: 1.15;
    font-size: 1.12rem;
}

.cp-brand-text p {
    margin: 2px 0 0 0;
    font-size: 0.72rem;
    color: var(--muted);
    letter-spacing: 0.03em;
    text-transform: uppercase;
}

.cp-nav-label {
    font-size: 0.68rem;
    font-weight: 700;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--muted);
    margin: 4px 4px 8px 4px;
}

/* --- Navigation radio, restyled as a sidebar nav list --- */
section[data-testid="stSidebar"] div[data-testid="stRadio"] div[role="radiogroup"] {
    display: flex;
    flex-direction: column;
    gap: 3px;
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 12px;
    border-radius: 9px;
    border: 1px solid transparent;
    cursor: pointer;
    transition: background 0.15s ease, border-color 0.15s ease;
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label p {
    font-size: 0.88rem;
    color: var(--muted);
    transition: color 0.15s ease;
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label:hover {
    background: rgba(34, 211, 238, 0.06);
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label:hover p {
    color: var(--text);
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] input[type="radio"] {
    accent-color: var(--cyan);
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label:has(input:checked) {
    background: linear-gradient(90deg, rgba(34, 211, 238, 0.16), rgba(59, 130, 246, 0.04));
    border-color: rgba(34, 211, 238, 0.4);
}

section[data-testid="stSidebar"] div[data-testid="stRadio"] label:has(input:checked) p {
    color: var(--cyan);
    font-weight: 600;
}

section[data-testid="stSidebar"] hr {
    margin: 18px 0 14px 0;
}

.cp-sidebar-footer {
    color: var(--muted);
    font-size: 0.72rem;
    padding: 2px 4px;
    line-height: 1.5;
}

h1, h2, h3 {
    font-weight: 700;
    letter-spacing: -0.01em;
}

h1 span.brand-cyan, h2 span.brand-cyan {
    color: var(--cyan);
}

div[data-testid="stMetric"] {
    background: linear-gradient(145deg, var(--panel), #0d131c);
    border: 1px solid var(--panel-border);
    border-radius: 14px;
    padding: 14px 18px;
    box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.03);
}

div[data-testid="stMetricValue"] {
    color: var(--cyan);
}

div[data-testid="stDataFrame"] {
    border: 1px solid var(--panel-border);
    border-radius: 10px;
    overflow: hidden;
}

.stButton>button, .stDownloadButton>button {
    background: linear-gradient(90deg, var(--cyan), var(--blue));
    color: #04121a;
    border: none;
    font-weight: 600;
    border-radius: 8px;
    transition: filter 0.15s ease;
}

.stButton>button:hover, .stDownloadButton>button:hover {
    filter: brightness(1.12);
    color: #04121a;
}

.cp-card {
    background: linear-gradient(160deg, var(--panel), #0d131c);
    border: 1px solid var(--panel-border);
    border-radius: 14px;
    padding: 18px 22px;
    margin-bottom: 12px;
}

.cp-pill {
    display: inline-block;
    padding: 3px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    letter-spacing: 0.02em;
}

.cp-pill-success { background: rgba(34, 211, 238, 0.12); color: #22d3ee; border: 1px solid rgba(34,211,238,0.35); }
.cp-pill-warn { background: rgba(245, 158, 11, 0.12); color: #f59e0b; border: 1px solid rgba(245,158,11,0.35); }
.cp-pill-danger { background: rgba(239, 68, 68, 0.12); color: #ef4444; border: 1px solid rgba(239,68,68,0.35); }

.cp-caption {
    color: var(--muted);
    font-size: 0.85rem;
}

code, pre, .stCodeBlock {
    border-radius: 10px !important;
}

hr {
    border-color: var(--panel-border);
}
</style>
"""


def inject(st):
    st.markdown(CSS, unsafe_allow_html=True)


def pill(label: str, kind: str = "success") -> str:
    return f'<span class="cp-pill cp-pill-{kind}">{label}</span>'
