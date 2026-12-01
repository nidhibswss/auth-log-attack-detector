import altair as alt  # to create charts and graphs
import pandas as pd 
import streamlit as st  # to build interactice web dashboard

# ---------------------------------------------------------
# PAGE SETUP
# ---------------------------------------------------------
st.set_page_config(page_title="SOC Log Detector", layout="wide")


# Define the orders in which severity levels should appear
ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Assign colors to each severity level
COLORS = {
    "CRITICAL": "#7f1d1d",
    "HIGH": "#dc2626",
    "MEDIUM": "#f59e0b",
    "LOW": "#3b82f6",
}
severity_scale = alt.Scale(
    domain=ORDER, 
    range=[COLORS[s] for s in ORDER])  # Colors assigned to those categories

st.title("Authentication Log Attack Detector")
st.caption("Security Monitoring Dashboard | Authentication Log Analysis of company AB | by Nidhi Biswas")

# ---------------------------------------------------------
# LOAD DATA
# ---------------------------------------------------------

# Read alerts.csv into a Pandas dataframe
df = pd.read_csv("alerts.csv").dropna(how="all")   # ignore any empty rows
 # ?????
if df.empty:
    st.warning("No alerts found. Run detect.py first.")
    st.stop()

# Convert time to actual datetime value
df["Time_dt"] = pd.to_datetime(df["Time"], format="%H:%M:%S")


# ---------------------------------------------------------
# SIDEBAR FILTER (only for the Attack timeline and All security alerts table)
# ---------------------------------------------------------
st.sidebar.header("Filters")
selected = st.sidebar.multiselect(
    "Severity",
    options=ORDER,
    default=[s for s in ORDER if s in df["Severity"].values],
)
filtered = df[df["Severity"].isin(selected)]

# ---------------------------------------------------------
# KPI ROW (overall picture, ignores the filter)
# ---------------------------------------------------------

# Devide the columns into 6 key metrics 
c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total alerts", len(df))
c2.metric("Critical", int((df["Severity"] == "CRITICAL").sum()))
c3.metric("High", int((df["Severity"] == "HIGH").sum()))
c4.metric("Medium", int((df["Severity"] == "MEDIUM").sum()))
c6.metric("Low", int((df["Severity"] == "LOW").sum()))

# Count the number of different detection types.
c5.metric("Detection types", df["Detection"].nunique())

st.divider()

# ---------------------------------------------------------
# SUMMARY CHARTS
# ---------------------------------------------------------

# Divide this section into two columns:
# left = severity chart
# right = detection chart
left, right = st.columns(2)

# -------------------------
# LEFT CHART: ALERTS BY SEVERITY
# -------------------------

with left:

    st.subheader("Alerts by severity")
    
    sev = (
        df["Severity"].value_counts()
        .reindex(ORDER, fill_value=0)
        .rename_axis("Severity")
        .reset_index(name="Count")
    )
    sev_chart = (
        alt.Chart(sev)
        .mark_bar(cornerRadiusEnd=4)
        .encode(
            x=alt.X("Severity:N", sort=ORDER, title=None, axis=alt.Axis(labelAngle=0)),
            y=alt.Y("Count:Q", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("Severity:N", scale=severity_scale, legend=None),
            
            # Show Severity and Count when the user hovers
            tooltip=["Severity", "Count"],
        )
        .properties(height=300)
    )

    # Display the chart
    st.altair_chart(sev_chart, use_container_width=True)


# -------------------------
# RIGHT CHART: ALERTS BY DETECTION
# -------------------------

with right:
    st.subheader("Alerts by detection")

    det = df["Detection"].value_counts().rename_axis("Detection").reset_index(name="Count")
    
    # Create the detection bar chart.
    det_chart = (
        alt.Chart(det)
        .mark_bar(cornerRadiusEnd=4, color="#0d9488")
        .encode(
            x=alt.X("Count:Q", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("Detection:N", sort="-x", title=None),

            # Show how detection name and count when hovering.
            tooltip=["Detection", "Count"],
        )
        .properties(height=300)
    )

    # Display the detection chart
    st.altair_chart(det_chart, use_container_width=True)

st.divider()

# ---------------------------------------------------------
# ATTACK TIMELINE
# ---------------------------------------------------------

st.subheader("Attack timeline")

## Check whether any alerts remain after applying the sidebar filter
if filtered.empty:
    # If no alerts match, display an informational message
    st.info("No alerts match the selected severity.")
else:
     # Create a timeline chart using ONLY the filtered alerts.
    timeline = (
        alt.Chart(filtered)

        # Draw each alert as a circle
        .mark_circle(size=300, opacity=0.9)
        .encode(
            x=alt.X("Time_dt:T", title="Time of day", axis=alt.Axis(format="%H:%M")),
            y=alt.Y("Detection:N", title=None),

            # Colour each circle according to its severity
            color=alt.Color("Severity:N", scale=severity_scale, legend=alt.Legend(title="Severity")),
           
            # Display these details when hovering over a circle
            tooltip=["Time", "Detection", "Severity", "Source IP", "Target User"],
        )
        .properties(height=220)
    )
    st.altair_chart(timeline, use_container_width=True)

st.divider()
# to divide the sections

# ---------------------------------------------------------
# ALL SECURITY ALERT TABLE
# ---------------------------------------------------------
st.subheader("All security alerts")

# A function that determines the background colour of a severity block
def color_severity(value):
    color = COLORS.get(value, "#6b7280")
    return f"background-color: {color}; color: white; font-weight: bold"

table = filtered.drop(columns="Time_dt")
st.dataframe(
    table.style.map(color_severity, subset=["Severity"]),
    use_container_width=True,
    hide_index=True,
)

st.caption(f"Showing {len(table)} of {len(df)} alerts")

st.download_button(
    "Download these alerts as CSV",
    table.to_csv(index=False),
    file_name="filtered_alerts.csv",
    mime="text/csv",
)