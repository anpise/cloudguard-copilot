# AWS IAM User Setup Guide for CloudGuard Copilot

This guide will help you create a dedicated IAM user with the minimum required permissions to run CloudGuard Copilot security scans.

## Option 1: Quick Setup via AWS Console (Recommended for Beginners)

### Step 1: Create IAM User

1. **Log in to AWS Console** as an administrator
2. Navigate to **IAM** service (search for "IAM" in the top search bar)
3. Click **Users** in the left sidebar
4. Click **Create user** button
5. Enter user details:
   - **User name**: `cloudguard-scanner` (or your preferred name)
   - ✅ Check **Provide user access to the AWS Management Console** (optional, for console access)
   - Choose **I want to create an IAM user**
6. Click **Next**

### Step 2: Attach Permissions

1. Select **Attach policies directly**
2. Click **Create policy** (opens in new tab)
3. Click the **JSON** tab
4. **Copy and paste** the policy below (see "IAM Policy JSON" section)
5. Click **Next**
6. Enter policy details:
   - **Policy name**: `CloudGuardCopilotScannerPolicy`
   - **Description**: `Read-only permissions for CloudGuard Copilot security scanner`
7. Click **Create policy**
8. Go back to the user creation tab and click the refresh button
9. Search for `CloudGuardCopilotScannerPolicy` and check the box
10. Click **Next**

### Step 3: Create Access Keys

1. Review the user details and click **Create user**
2. Click on the newly created user (`cloudguard-scanner`)
3. Go to the **Security credentials** tab
4. Scroll down to **Access keys** section
5. Click **Create access key**
6. Select use case: **Command Line Interface (CLI)**
7. Check the confirmation box
8. Click **Next**
9. (Optional) Add a description tag: `CloudGuard Copilot Scanner`
10. Click **Create access key**
11. **IMPORTANT**: Copy both:
    - **Access key ID**: `AKIA...`
    - **Secret access key**: `wJalrXUtn...` (only shown once!)
12. Click **Download .csv file** (recommended for backup)

### Step 4: Configure CloudGuard Copilot

Add the credentials to your `.env` file:

```bash
# Edit .env file
AWS_ACCESS_KEY_ID=AKIA...your-access-key-id...
AWS_SECRET_ACCESS_KEY=wJalrXUtn...your-secret-access-key...
AWS_DEFAULT_REGION=us-east-1
```

---

## Option 2: Automated Setup via AWS CLI (Advanced Users)

If you have AWS CLI installed and configured with admin access:

### Step 1: Create the IAM Policy

```bash
# Save the policy JSON to a file first (see below)
# Then create the policy
aws iam create-policy \
    --policy-name CloudGuardCopilotScannerPolicy \
    --description "Read-only permissions for CloudGuard Copilot security scanner" \
    --policy-document file://cloudguard-policy.json
```

### Step 2: Create IAM User

```bash
aws iam create-user --user-name cloudguard-scanner
```

### Step 3: Attach Policy to User

```bash
# Get your AWS account ID
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# Attach the policy
aws iam attach-user-policy \
    --user-name cloudguard-scanner \
    --policy-arn arn:aws:iam::${ACCOUNT_ID}:policy/CloudGuardCopilotScannerPolicy
```

### Step 4: Create Access Keys

```bash
aws iam create-access-key --user-name cloudguard-scanner
```

**Save the output!** It will look like:
```json
{
    "AccessKey": {
        "AccessKeyId": "AKIA...",
        "SecretAccessKey": "wJalrXUtn...",
        "Status": "Active"
    }
}
```

---

## IAM Policy JSON

Save this as `cloudguard-policy.json` or paste directly in the AWS Console:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudGuardCopilotReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketAcl",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "iam:ListRoles",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "lambda:ListFunctions",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "lambda:GetPolicy",
        "lambda:ListTags"
      ],
      "Resource": "*"
    }
  ]
}
```

### What This Policy Does

✅ **Allows (Read-Only)**:
- ✅ Verify AWS credentials and account identity
- ✅ List and inspect S3 bucket configurations
- ✅ List and analyze IAM roles and policies
- ✅ List and examine Security Group rules
- ✅ List and inspect Lambda function configurations
- ✅ Discover AWS regions

❌ **Does NOT Allow (No Modifications)**:
- ❌ Create, modify, or delete any resources
- ❌ Change S3 bucket settings or upload/delete objects
- ❌ Modify IAM policies or users
- ❌ Change Security Group rules
- ❌ Access EC2 instances or other compute resources

---

## Security Best Practices

### 1. Principle of Least Privilege
This policy grants **read-only** access to only the services CloudGuard Copilot scans. No write permissions are included.

### 2. Protect Your Credentials

**DO:**
- ✅ Store credentials in `.env` file (already in `.gitignore`)
- ✅ Use AWS Secrets Manager or Parameter Store for production
- ✅ Rotate access keys regularly (every 90 days recommended)
- ✅ Download and securely store the CSV file from Step 3

**DON'T:**
- ❌ Never commit `.env` to version control
- ❌ Never share credentials in chat, email, or Slack
- ❌ Never hardcode credentials in your code
- ❌ Never use root account credentials

### 3. Monitor Usage

Enable CloudTrail to monitor API calls made by this user:
```bash
aws cloudtrail lookup-events \
    --lookup-attributes AttributeKey=Username,AttributeValue=cloudguard-scanner \
    --max-results 50
```

### 4. Rotate Access Keys

Set a reminder to rotate keys every 90 days:

```bash
# Create new access key
aws iam create-access-key --user-name cloudguard-scanner

# Update your .env file with new credentials

# Delete old access key (replace ACCESS_KEY_ID with old key)
aws iam delete-access-key \
    --user-name cloudguard-scanner \
    --access-key-id AKIA_OLD_KEY_ID
```

---

## Verification

Test that your credentials work:

```bash
# Method 1: Using AWS CLI
aws sts get-caller-identity

# Expected output:
# {
#     "UserId": "AIDA...",
#     "Account": "123456789012",
#     "Arn": "arn:aws:iam::123456789012:user/cloudguard-scanner"
# }

# Method 2: Run CloudGuard Copilot
python -m cloudguard_copilot.main --scan aws --verbose
```

---

## Troubleshooting

### Error: "No credentials found"

**Solution**: Make sure your `.env` file has:
```
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=wJalrXUtn...
```

### Error: "Access Denied" for certain resources

**Possible causes**:
1. **Policy not attached**: Verify policy is attached to user
   ```bash
   aws iam list-attached-user-policies --user-name cloudguard-scanner
   ```

2. **SCPs (Service Control Policies)**: Your AWS Organization may have restrictions
   - Contact your AWS administrator

3. **Resource-based policies**: Some S3 buckets may deny access via bucket policies
   - This is normal; the scanner will skip those buckets

### Error: "Rate limit exceeded"

**Solution**: AWS has API rate limits. If scanning a large environment:
- Use `--regions` flag to scan specific regions only
- Run scans during off-peak hours
- Contact AWS Support to request limit increases

---

## Alternative: Using IAM Role (For EC2/ECS)

If running CloudGuard Copilot on an EC2 instance or ECS container:

### Create IAM Role

```bash
# Create trust policy
cat > trust-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "ec2.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

# Create role
aws iam create-role \
    --role-name CloudGuardCopilotScannerRole \
    --assume-role-policy-document file://trust-policy.json

# Attach policy
aws iam attach-role-policy \
    --role-name CloudGuardCopilotScannerRole \
    --policy-arn arn:aws:iam::${ACCOUNT_ID}:policy/CloudGuardCopilotScannerPolicy

# Create instance profile
aws iam create-instance-profile \
    --instance-profile-name CloudGuardCopilotScannerProfile

# Add role to instance profile
aws iam add-role-to-instance-profile \
    --instance-profile-name CloudGuardCopilotScannerProfile \
    --role-name CloudGuardCopilotScannerRole
```

Then attach the instance profile to your EC2 instance. No credentials needed in `.env`!

---

## Multi-Account Scanning (Advanced)

To scan multiple AWS accounts, use cross-account roles:

1. Create the scanner user in Account A (primary)
2. Create a role in Account B with the scanner policy
3. Add trust relationship allowing Account A's user to assume the role
4. Use `aws sts assume-role` to get temporary credentials

See [AWS documentation on cross-account access](https://docs.aws.amazon.com/IAM/latest/UserGuide/tutorial_cross-account-with-roles.html).

---

## Summary

You now have:
- ✅ IAM user: `cloudguard-scanner`
- ✅ Read-only policy with minimum required permissions
- ✅ Access key credentials in `.env` file
- ✅ Secure, production-ready setup

**Next steps**: Run your first scan!
```bash
python -m cloudguard_copilot.main --scan aws
```

---

**Questions?** See the main [README.md](README.md) or open an issue.
