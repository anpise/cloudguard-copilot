# CloudGuard Copilot

AWS security scanner that finds misconfigurations and explains them using AI.

## What It Does

Scans your AWS account for security issues in:
- S3 buckets (public access, encryption, versioning)
- IAM roles (overly-permissive policies, wildcards)
- Security Groups (exposed ports, risky configurations)
- Lambda functions (public access, secrets in env vars)

## Setup

**Requirements:**
- Python 3.11+
- AWS account with credentials
- Anthropic API key (optional, for AI explanations)

**Install:**

```bash
# Clone and navigate
git clone https://github.com/yourusername/cloudguard-copilot.git
cd cloudguard-copilot

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

**Configure:**

```bash
# AWS credentials (choose one method)
aws configure
# OR set environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY

# API key for AI explanations (optional)
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

See [AWS_SETUP_GUIDE.md](AWS_SETUP_GUIDE.md) for IAM permissions setup.

## How to Run

**Web UI (recommended):**

```bash
streamlit run app.py
```

Opens at http://localhost:8501. Click "Start Scan" and view results with charts and AI explanations.

**Command Line:**

```bash
# Basic scan
python -m cloudguard_copilot.main --scan aws

# Specific AWS profile
python -m cloudguard_copilot.main --scan aws --profile my-profile

# Specific regions
python -m cloudguard_copilot.main --scan aws --regions us-east-1 us-west-2
```

## What to Expect

**During scan:**
- Collects resources from your AWS account (read-only)
- Checks each resource against security rules
- Generates AI explanations if API key is configured
- Creates reports in `output/` directory

**Output files:**
- `output/findings.json` - Machine-readable results
- `output/report.md` - Human-readable report with remediation steps

**Example results:**

```
Total resources scanned: 47
Total findings: 12

Findings by severity:
  Critical: 2
  High: 5
  Medium: 3
  Low: 2
```

Each finding includes:
- Severity level
- Description of the issue
- Affected resource
- Step-by-step remediation
- AI explanation (if enabled)

## Troubleshooting

**No AWS credentials:** Run `aws configure` or set environment variables

**Access denied:** Check IAM permissions using [cloudguard-iam-policy.json](cloudguard-iam-policy.json)

**No AI explanations:** Verify `ANTHROPIC_API_KEY` in `.env` file

**No resources found:** Check AWS region and verify account with `aws sts get-caller-identity`

## License

MIT License - see [LICENSE](LICENSE) file
