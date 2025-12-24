import streamlit as st
import pandas as pd
import plotly.express as px
import threading
import time
from firewall_engine import engine
from database import init_db, get_db_connection, add_threat

# Init DB on App Start
init_db()

st.set_page_config(page_title="SOC Firewall & Intel", page_icon="🛡️", layout="wide")

# --- Helper Functions ---
def get_logs():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT * FROM logs ORDER BY id DESC LIMIT 500", conn)
    conn.close()
    return df

def get_threats():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT * FROM threat_intel", conn)
    conn.close()
    return df

# --- Sidebar ---
st.sidebar.header("🛡️ Command Center")
if 'sniffer_active' not in st.session_state:
    st.session_state.sniffer_active = False

def toggle_sniffer():
    if st.session_state.sniffer_active:
        engine.stop_sniffer()
        st.session_state.sniffer_active = False
    else:
        t = threading.Thread(target=engine.start_sniffer, daemon=True)
        t.start()
        st.session_state.sniffer_active = True

status = "RUNNING" if st.session_state.sniffer_active else "STOPPED"
st.sidebar.markdown(f"Status: **{status}**")
if st.sidebar.button("Start/Stop Sniffer"):
    toggle_sniffer()

with st.sidebar.expander("🔧 Network Debugger"):
    import scapy.all as scapy
    try:
        if_list = scapy.get_if_list()
        st.write(f"**Detected Interfaces:** {len(if_list)}")
        st.write(if_list)
        
        from scapy.arch.windows import get_windows_if_list
        win_list = get_windows_if_list()
        st.write("**Windows Adapter Details:**")
        st.json([{ "name": i["name"], "ip": i.get("ips", "N/A") } for i in win_list])
    except Exception as e:
        st.error(f"Scapy Error: {e}")

# --- Main Layout ---
st.title("🔥 Enterprise Firewall & Threat Intel")

# Tabs
tab1, tab2, tab3 = st.tabs(["Traffic Dashboard", "Threat Intelligence", "Database Audit"])

# TAB 1: DASHBOARD
with tab1:
    if st.session_state.sniffer_active:
        time.sleep(1)
        st.rerun()
        
    df = get_logs()
    
    # KPIs
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Packets Captured", len(df))
    blocked = df[df['action'].str.contains("BLOCK")]
    c2.metric("Threats Blocked", len(blocked), delta_color="inverse")
    c3.metric("Allowed Traffic", len(df) - len(blocked))
    
    # Charts
    cl1, cl2 = st.columns(2)
    with cl1:
        if not df.empty:
            st.plotly_chart(px.pie(df, names='protocol', title="Protocol Mix"), use_container_width=True)
    with cl2:
        if not df.empty:
            st.plotly_chart(px.bar(df['action'].value_counts(), title="Action Distribution", 
                                 color_discrete_map={"ALLOW": "green", "BLOCK": "red"}), use_container_width=True)
                                 
    st.subheader("Live Traffic Log")
    st.dataframe(df, use_container_width=True, hide_index=True)

# TAB 2: THREAT INTEL (Database Interaction)
with tab2:
    st.header("🌍 Global Threat Intelligence Database")
    st.info("IPs listed here will be automatically blocked by the firewall engine.")
    
    c1, c2 = st.columns([1, 2])
    with c1:
        with st.form("add_threat"):
            st.subheader("Add Known Threat")
            ip = st.text_input("IP Address")
            score = st.slider("Reputation Score (0-100)", 0, 100, 80)
            notes = st.text_input("Intelligence Notes")
            if st.form_submit_button("Update Database"):
                if add_threat(ip, score, notes):
                    st.success("Database Updated")
                else:
                    st.error("Error updating DB")
                    
    with c2:
        st.subheader("Known Threats Record")
        threats = get_threats()
        st.dataframe(threats, use_container_width=True)

# TAB 3: DB AUDIT
with tab3:
    st.header("📂 Database Viewer")
    st.markdown("Raw view of the SQLite tables for auditing purposes.")
    
    conn = get_db_connection()
    tables = pd.read_sql_query("SELECT name FROM sqlite_master WHERE type='table'", conn)
    
    selected_table = st.selectbox("Select Table", tables['name'])
    raw_data = pd.read_sql_query(f"SELECT * FROM {selected_table}", conn)
    st.dataframe(raw_data)
    conn.close()
