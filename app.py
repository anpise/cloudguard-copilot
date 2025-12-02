"""
CloudGuard Copilot - Streamlit Web Application
AWS Security Scanner with AI-Powered Explanations
"""

import streamlit as st
import boto3
from botocore.exceptions import NoCredentialsError, ClientError
import os
from pathlib import Path
from dotenv import load_dotenv
import json
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import pandas as pd

# Load environment variables
env_path = Path(__file__).parent / '.env'
if env_path.exists():
    load_dotenv(env_path)

# Import CloudGuard modules
from cloudguard_copilot.collectors.aws import S3Collector, IAMCollector, SecurityGroupCollector, LambdaCollector
from cloudguard_copilot.detectors import (
    detect_s3_misconfigurations,
    detect_iam_misconfigurations,
    detect_sg_misconfigurations,
    detect_lambda_misconfigurations
)
from cloudguard_copilot.explainers import explain_finding
from cloudguard_copilot.utils.logger import ScanLogger

# Page configuration
st.set_page_config(
    page_title="CloudGuard Copilot",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS - Dark Theme
st.markdown("""
<style>
    /* Global font size increase - larger */
    html, body, [class*="css"] {
        font-size: 18px !important;
    }

    /* Dark background */
    .main, .stApp {
        background-color: #0E1117 !important;
    }

    .main-header {
        font-size: 3.8rem;
        font-weight: bold;
        color: #FFFFFF;
        text-align: center;
        margin-bottom: 1rem;
    }
    .sub-header {
        font-size: 1.6rem;
        color: #B0B0B0;
        text-align: center;
        margin-bottom: 2rem;
    }

    /* Severity badge colors */
    .severity-critical {
        background-color: #E74C3C;
        color: white;
        padding: 0.5rem 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
    }
    .severity-high {
        background-color: #FF6B35;
        color: white;
        padding: 0.5rem 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
    }
    .severity-medium {
        background-color: #F39C12;
        color: white;
        padding: 0.5rem 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
    }
    .severity-low {
        background-color: #27AE60;
        color: white;
        padding: 0.5rem 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
    }

    /* Dark cards matching background */
    .stExpander {
        background-color: #262730 !important;
        border: 1px solid #3A3B45 !important;
        border-radius: 12px !important;
        margin-bottom: 1rem !important;
        box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3) !important;
    }

    .stExpander > div > div {
        color: #FFFFFF !important;
    }

    .stExpander [data-testid="stMarkdownContainer"] {
        color: #FFFFFF !important;
    }

    /* More visible buttons */
    .stButton>button {
        width: 100%;
        background-color: #4A90E2 !important;
        color: white !important;
        border: none !important;
        padding: 0.85rem 1.75rem !important;
        font-size: 1.25rem !important;
        font-weight: 600 !important;
        border-radius: 8px !important;
        box-shadow: 0 4px 8px rgba(0, 0, 0, 0.3) !important;
        transition: all 0.3s ease !important;
    }

    .stButton>button:hover {
        background-color: #357ABD !important;
        box-shadow: 0 6px 12px rgba(0, 0, 0, 0.4) !important;
        transform: translateY(-2px) !important;
    }

    .stButton>button[kind="primary"] {
        background-color: #5CB85C !important;
    }

    .stButton>button[kind="primary"]:hover {
        background-color: #4CAE4C !important;
    }

    /* Tab styling */
    .stTabs [data-baseweb="tab-list"] {
        background-color: #1A1D24 !important;
        gap: 8px;
    }

    .stTabs [data-baseweb="tab"] {
        background-color: transparent !important;
        color: #A0A0A0 !important;
        border-radius: 8px 8px 0 0 !important;
        padding: 12px 24px !important;
        font-size: 1.1rem !important;
    }

    .stTabs [aria-selected="true"] {
        background-color: #FF6B35 !important;
        color: white !important;
    }

    /* Metrics styling */
    [data-testid="stMetricValue"] {
        color: #FFFFFF !important;
        font-size: 2rem !important;
    }

    [data-testid="stMetricLabel"] {
        color: #B0B0B0 !important;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'scan_complete' not in st.session_state:
    st.session_state.scan_complete = False
if 'resources' not in st.session_state:
    st.session_state.resources = None
if 'findings' not in st.session_state:
    st.session_state.findings = None
if 'enriched_findings' not in st.session_state:
    st.session_state.enriched_findings = {}
if 'scan_timestamp' not in st.session_state:
    st.session_state.scan_timestamp = None
if 'scan_logger' not in st.session_state:
    st.session_state.scan_logger = None
if 'log_files' not in st.session_state:
    st.session_state.log_files = None


def verify_aws_credentials():
    """Verify AWS credentials are valid."""
    try:
        session = boto3.Session()
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        return True, identity
    except (NoCredentialsError, ClientError) as e:
        return False, str(e)


def collect_all_resources(regions=None):
    """Collect all AWS resources."""
    session = boto3.Session()
    resources = {
        "s3_buckets": [],
        "iam_roles": [],
        "security_groups": [],
        "lambda_functions": []
    }

    progress_bar = st.progress(0)
    status_text = st.empty()

    # S3 Buckets
    status_text.text("🪣 Collecting S3 buckets...")
    try:
        s3_collector = S3Collector(session)
        resources["s3_buckets"] = s3_collector.collect()
    except Exception as e:
        st.warning(f"Failed to collect S3 buckets: {e}")
    progress_bar.progress(25)

    # IAM Roles
    status_text.text("👤 Collecting IAM roles...")
    try:
        iam_collector = IAMCollector(session)
        resources["iam_roles"] = iam_collector.collect()
    except Exception as e:
        st.warning(f"Failed to collect IAM roles: {e}")
    progress_bar.progress(50)

    # Security Groups
    status_text.text("🔒 Collecting Security Groups...")
    try:
        sg_collector = SecurityGroupCollector(session, regions=regions)
        resources["security_groups"] = sg_collector.collect()
    except Exception as e:
        st.warning(f"Failed to collect Security Groups: {e}")
    progress_bar.progress(75)

    # Lambda Functions
    status_text.text("⚡ Collecting Lambda functions...")
    try:
        lambda_collector = LambdaCollector(session, regions=regions)
        resources["lambda_functions"] = lambda_collector.collect()
    except Exception as e:
        st.warning(f"Failed to collect Lambda functions: {e}")
    progress_bar.progress(100)

    status_text.text("✅ Resource collection complete!")
    return resources


def detect_all_misconfigurations(resources):
    """Run all detectors."""
    findings = []

    progress_bar = st.progress(0)
    status_text = st.empty()

    status_text.text("🔍 Detecting S3 misconfigurations...")
    findings.extend(detect_s3_misconfigurations(resources.get("s3_buckets", [])))
    progress_bar.progress(25)

    status_text.text("🔍 Detecting IAM misconfigurations...")
    findings.extend(detect_iam_misconfigurations(resources.get("iam_roles", [])))
    progress_bar.progress(50)

    status_text.text("🔍 Detecting Security Group misconfigurations...")
    findings.extend(detect_sg_misconfigurations(resources.get("security_groups", [])))
    progress_bar.progress(75)

    status_text.text("🔍 Detecting Lambda misconfigurations...")
    findings.extend(detect_lambda_misconfigurations(resources.get("lambda_functions", [])))
    progress_bar.progress(100)

    status_text.text("✅ Detection complete!")
    return findings


def get_severity_stats(findings):
    """Get statistics by severity."""
    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = finding.get("severity", "medium").lower()
        if severity in stats:
            stats[severity] += 1
    return stats


def get_resource_stats(findings):
    """Get statistics by resource type."""
    stats = {}
    for finding in findings:
        resource_type = finding.get("resource_type", "unknown")
        stats[resource_type] = stats.get(resource_type, 0) + 1
    return stats


def render_header():
    """Render application header."""
    st.markdown('<div class="main-header">🛡️ CloudGuard Copilot</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">AWS Security Scanner with AI-Powered Explanations</div>', unsafe_allow_html=True)


def render_sidebar():
    """Render sidebar with configuration."""
    st.sidebar.title("⚙️ Configuration")

    # AWS Credentials Status
    st.sidebar.subheader("AWS Credentials")
    valid, info = verify_aws_credentials()

    if valid:
        st.sidebar.success("✅ Credentials Valid")
        st.sidebar.text(f"Account: {info['Account']}")
        st.sidebar.text(f"User: {info['Arn'].split('/')[-1]}")
    else:
        st.sidebar.error("❌ Invalid Credentials")
        st.sidebar.info("💡 Set credentials in .env file or environment variables")
        return False

    # Claude API Status
    st.sidebar.subheader("Claude AI")
    if os.getenv("ANTHROPIC_API_KEY"):
        st.sidebar.success("✅ API Key Configured")
        st.sidebar.info("AI-powered explanations enabled")
    else:
        st.sidebar.warning("⚠️ API Key Not Set")
        st.sidebar.info("Will use template explanations")

    # Region Selection
    st.sidebar.subheader("Scan Configuration")
    scan_all_regions = st.sidebar.checkbox("Scan all AWS regions", value=True)

    selected_regions = None
    if not scan_all_regions:
        regions = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1']
        selected_regions = st.sidebar.multiselect("Select regions", regions, default=['us-east-1'])

    return selected_regions


def render_dashboard():
    """Render main dashboard."""
    render_header()

    # Sidebar configuration
    selected_regions = render_sidebar()
    if selected_regions is False:  # Invalid credentials
        return

    # Main content
    if not st.session_state.scan_complete:
        render_scan_page(selected_regions)
    else:
        render_results_page()


def render_scan_page(regions):
    """Render initial scan page."""
    st.markdown("---")

    col1, col2, col3 = st.columns([1, 2, 1])

    with col2:
        st.markdown("### 🚀 Ready to scan your AWS environment?")
        st.info("This will collect and analyze your AWS resources for security misconfigurations.")

        if st.button("🔍 Start AWS Security Scan", type="primary"):
            with st.spinner("Scanning AWS environment..."):
                # Initialize logger
                st.session_state.scan_logger = ScanLogger()

                # Get AWS identity for logging
                valid, identity = verify_aws_credentials()
                if valid:
                    st.session_state.scan_logger.log_scan_start(identity, regions)

                # Collect resources
                st.session_state.resources = collect_all_resources(regions)

                # Log resources
                st.session_state.scan_logger.log_resources(st.session_state.resources)

                # Calculate totals
                total_resources = sum(len(r) for r in st.session_state.resources.values())

                if total_resources == 0:
                    st.error("❌ No resources found. Check your AWS permissions.")
                    return

                st.success(f"✅ Collected {total_resources} resources!")

                # Detect misconfigurations
                st.session_state.findings = detect_all_misconfigurations(st.session_state.resources)

                # Log findings
                st.session_state.scan_logger.log_findings(st.session_state.findings)

                # Complete logging
                st.session_state.scan_logger.log_scan_complete()
                st.session_state.log_files = st.session_state.scan_logger.get_log_files()

                st.session_state.scan_timestamp = datetime.now()
                st.session_state.scan_complete = True
                st.rerun()


def render_results_page():
    """Render results page with findings."""
    findings = st.session_state.findings
    resources = st.session_state.resources

    # Header with stats
    st.markdown("---")
    st.markdown("### 📊 Scan Results")
    st.caption(f"Scan completed: {st.session_state.scan_timestamp.strftime('%Y-%m-%d %H:%M:%S')}")

    # Summary metrics
    col1, col2, col3, col4, col5 = st.columns(5)

    total_resources = sum(len(r) for r in resources.values())
    severity_stats = get_severity_stats(findings)

    with col1:
        st.metric("Total Resources", total_resources)
    with col2:
        st.metric("🔴 Critical", severity_stats['critical'])
    with col3:
        st.metric("🟠 High", severity_stats['high'])
    with col4:
        st.metric("🟡 Medium", severity_stats['medium'])
    with col5:
        st.metric("🟢 Low", severity_stats['low'])

    # Charts
    st.markdown("---")
    col1, col2 = st.columns(2)

    with col1:
        # Severity distribution pie chart
        severity_data = pd.DataFrame({
            'Severity': ['Critical', 'High', 'Medium', 'Low'],
            'Count': [severity_stats['critical'], severity_stats['high'],
                     severity_stats['medium'], severity_stats['low']],
            'Color': ['#ff4444', '#ff9800', '#ffc107', '#4caf50']
        })

        fig = px.pie(severity_data, values='Count', names='Severity',
                    title='Findings by Severity',
                    color='Severity',
                    color_discrete_map={'Critical': '#ff4444', 'High': '#ff9800',
                                       'Medium': '#ffc107', 'Low': '#4caf50'})
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        # Resource type distribution
        resource_stats = get_resource_stats(findings)
        resource_data = pd.DataFrame({
            'Resource Type': [k.replace('_', ' ').title() for k in resource_stats.keys()],
            'Count': list(resource_stats.values())
        })

        fig = px.bar(resource_data, x='Resource Type', y='Count',
                    title='Findings by Resource Type',
                    color='Count', color_continuous_scale='Reds')
        st.plotly_chart(fig, use_container_width=True)

    # Findings sections
    st.markdown("---")

    if len(findings) == 0:
        st.success("🎉 No security issues detected! Your AWS environment looks secure.")
        if st.button("🔄 Run New Scan"):
            st.session_state.scan_complete = False
            st.session_state.resources = None
            st.session_state.findings = None
            st.session_state.enriched_findings = {}
            st.rerun()
        return

    # Severity filter tabs
    tab1, tab2, tab3, tab4, tab5 = st.tabs(["🔴 Critical", "🟠 High", "🟡 Medium", "🟢 Low", "📋 All Findings"])

    render_severity_tab(tab1, findings, "critical")
    render_severity_tab(tab2, findings, "high")
    render_severity_tab(tab3, findings, "medium")
    render_severity_tab(tab4, findings, "low")
    render_all_findings_tab(tab5, findings)

    # Action buttons
    st.markdown("---")
    col1, col2, col3 = st.columns(3)

    with col1:
        if st.button("💡 Generate AI Explanations for All", type="primary"):
            generate_all_explanations(findings)

    with col2:
        if st.button("📥 Download Markdown Report"):
            download_markdown_report(findings)

    with col3:
        if st.button("🔄 Run New Scan"):
            st.session_state.scan_complete = False
            st.session_state.resources = None
            st.session_state.findings = None
            st.session_state.enriched_findings = {}
            st.session_state.scan_logger = None
            st.session_state.log_files = None
            st.rerun()


def render_severity_tab(tab, findings, severity):
    """Render findings for a specific severity level."""
    with tab:
        severity_findings = [f for f in findings if f.get("severity", "").lower() == severity]

        if len(severity_findings) == 0:
            st.success(f"✅ No {severity} severity issues found!")
            return

        st.markdown(f"### Found {len(severity_findings)} {severity.upper()} severity issue(s)")

        for idx, finding in enumerate(severity_findings, 1):
            render_finding_card(finding, idx, tab_name=severity)


def render_all_findings_tab(tab, findings):
    """Render all findings."""
    with tab:
        st.markdown(f"### All Findings ({len(findings)} total)")

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity", "medium").lower(), 2))

        for idx, finding in enumerate(sorted_findings, 1):
            render_finding_card(finding, idx, tab_name="all")


def render_finding_card(finding, index, tab_name=""):
    """Render individual finding card."""
    finding_id = finding.get("id")
    severity = finding.get("severity", "medium").upper()
    resource_type = finding.get("resource_type", "unknown").replace("_", " ").title()
    resource_id = finding.get("resource_id", "unknown")
    issue = finding.get("issue", "Security issue detected")

    # Severity emoji
    severity_emoji = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢"
    }.get(severity, "⚪")

    with st.expander(f"{severity_emoji} **[{severity}]** {resource_type}: {resource_id}", expanded=False):
        st.markdown(f"**Issue:** {issue}")
        st.markdown(f"**Finding ID:** `{finding_id}`")

        # Generate explanation button (use tab_name + finding_id for unique key)
        if finding_id not in st.session_state.enriched_findings:
            if st.button(f"💡 Generate AI Explanation", key=f"explain_{tab_name}_{finding_id}"):
                with st.spinner("Generating AI-powered explanation..."):
                    explanation = explain_finding(finding)
                    st.session_state.enriched_findings[finding_id] = explanation
                    st.rerun()
        else:
            # Show explanation
            explanation = st.session_state.enriched_findings[finding_id]

            st.markdown("---")
            st.markdown("#### 👨‍💻 Developer Explanation")
            st.info(explanation.get("developer_explanation", "No explanation available"))

            st.markdown("#### 👔 Manager Summary")
            st.warning(explanation.get("manager_summary", "No summary available"))

            st.markdown("#### 🔧 Remediation Steps")
            st.code(explanation.get("remediation_steps", "No remediation steps available"), language="markdown")


def generate_all_explanations(findings):
    """Generate AI explanations for all findings."""
    progress_bar = st.progress(0)
    status_text = st.empty()

    total = len(findings)
    for idx, finding in enumerate(findings, 1):
        finding_id = finding.get("id")
        if finding_id not in st.session_state.enriched_findings:
            status_text.text(f"Generating explanation {idx}/{total}...")
            explanation = explain_finding(finding)
            st.session_state.enriched_findings[finding_id] = explanation
        progress_bar.progress(idx / total)

    # Log explanations
    if st.session_state.scan_logger:
        st.session_state.scan_logger.log_explanations(st.session_state.enriched_findings)
        st.session_state.scan_logger.log_scan_complete()
        st.session_state.log_files = st.session_state.scan_logger.get_log_files()

    status_text.text("✅ All explanations generated!")
    st.success("✅ All AI explanations have been generated!")
    st.rerun()


def download_markdown_report(findings):
    """Download findings and explanations as Markdown."""
    # Build markdown report
    md_report = []

    # Header
    md_report.append("# 🛡️ CloudGuard Copilot - Security Scan Report\n")
    md_report.append(f"**Scan Date:** {st.session_state.scan_timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n")
    md_report.append("---\n\n")

    # Summary Statistics
    md_report.append("## 📊 Summary Statistics\n")
    severity_stats = get_severity_stats(findings)
    total_resources = sum(len(r) for r in st.session_state.resources.values())

    md_report.append(f"- **Total Resources Scanned:** {total_resources}\n")
    md_report.append(f"- **Total Findings:** {len(findings)}\n")
    md_report.append(f"- **🔴 Critical:** {severity_stats['critical']}\n")
    md_report.append(f"- **🟠 High:** {severity_stats['high']}\n")
    md_report.append(f"- **🟡 Medium:** {severity_stats['medium']}\n")
    md_report.append(f"- **🟢 Low:** {severity_stats['low']}\n\n")
    md_report.append("---\n\n")

    # Group findings by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity", "medium").lower(), 2))

    # Findings Details
    md_report.append("## 🔍 Detailed Findings\n\n")

    for idx, finding in enumerate(sorted_findings, 1):
        severity = finding.get("severity", "medium").upper()
        resource_type = finding.get("resource_type", "unknown").replace("_", " ").title()
        resource_id = finding.get("resource_id", "unknown")
        issue = finding.get("issue", "Security issue detected")
        finding_id = finding.get("id")

        # Severity emoji
        severity_emoji = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🟢"
        }.get(severity, "⚪")

        md_report.append(f"### {idx}. {severity_emoji} [{severity}] {resource_type}\n\n")
        md_report.append(f"**Resource ID:** `{resource_id}`\n\n")
        md_report.append(f"**Issue:** {issue}\n\n")
        md_report.append(f"**Finding ID:** `{finding_id}`\n\n")

        # Add explanation if available
        if finding_id in st.session_state.enriched_findings:
            explanation = st.session_state.enriched_findings[finding_id]

            md_report.append("#### 👨‍💻 Developer Explanation\n\n")
            md_report.append(f"{explanation.get('developer_explanation', 'No explanation available')}\n\n")

            md_report.append("#### 👔 Manager Summary\n\n")
            md_report.append(f"{explanation.get('manager_summary', 'No summary available')}\n\n")

            md_report.append("#### 🔧 Remediation Steps\n\n")
            remediation = explanation.get('remediation_steps', 'No remediation steps available')
            md_report.append(f"{remediation}\n\n")
        else:
            md_report.append("*AI explanation not generated for this finding.*\n\n")

        md_report.append("---\n\n")

    # Footer
    md_report.append("## 📝 Notes\n\n")
    md_report.append("- This report was generated by CloudGuard Copilot\n")
    md_report.append("- AI explanations are powered by Claude Sonnet 4.5\n")
    md_report.append("- Please review and validate all findings before taking action\n")

    markdown_content = "".join(md_report)

    st.download_button(
        label="📥 Download Markdown Report",
        data=markdown_content,
        file_name=f"cloudguard_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
        mime="text/markdown"
    )


# Main application
if __name__ == "__main__":
    render_dashboard()
