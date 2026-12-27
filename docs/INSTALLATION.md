# CloudGuard — Installation and Configuration Guide

## 1. Introduction

This guide explains how to install, configure, and run CloudGuard on a Windows, Linux, or macOS system.

CloudGuard is a Python-based AWS network security assessment tool that supports simulation and AWS operating modes.

## 2. Prerequisites

Before installing CloudGuard, ensure you have:

- Python 3.10 or later.
- Git.
- PowerShell, Command Prompt, or a Unix-based terminal.
- Internet access for installing Python dependencies.

For AWS mode, you additionally need:
- An active AWS account.
- Valid AWS credentials.
- Appropriate IAM permissions.

AWS credentials are not required for simulation mode.

## 3. Clone the Repository

Clone the project:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
```

Navigate into the project directory:

```bash
cd CloudGuard
```

## 4. Create a Virtual Environment

Create an isolated Python environment:

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Windows Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

On Linux or macOS:

```bash
source .venv/bin/activate
```

## 5. Install Dependencies

Upgrade pip:

```bash
python -m pip install --upgrade pip
```

Install CloudGuard and its development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Alternatively, install dependencies from the requirements file:

```bash
python -m pip install -r requirements.txt
```

The main dependencies are:

| Package | Purpose |
|---|---|
| boto3 | AWS service integration |
| pytest | Automated testing |

## 6. Running CloudGuard

### 6.1 Simulation Mode

Simulation mode is the default operating mode.

Run:

```bash
python -m cloudguard.main
```

This mode uses simulated security groups and network interfaces, allowing users to explore CloudGuard without connecting to AWS.

### 6.2 Selecting Report Formats

Generate both supported report formats:

```bash
python -m cloudguard.main --format both
```

Generate JSON only:

```bash
python -m cloudguard.main --format json
```

Generate CSV only:

```bash
python -m cloudguard.main --format csv
```

### 6.3 Configuring Logging

Choose a logging level:

```bash
python -m cloudguard.main --log-level DEBUG
```

Supported levels:

| Level | Description |
|---|---|
| DEBUG | Detailed diagnostic information |
| INFO | General application progress |
| WARNING | Potential problems |
| ERROR | Errors that affect execution |
| CRITICAL | Severe application failures |

## 7. AWS Configuration

AWS mode connects to AWS using Boto3.

### 7.1 Configure the Operating Mode

Windows PowerShell:

```powershell
$env:CLOUDGUARD_MODE = "aws"
$env:AWS_REGION = "us-east-1"
```

### 7.2 Configure an AWS Profile

If you have an AWS CLI profile configured:

```powershell
$env:AWS_PROFILE = "cloudguard"
```

The profile must already exist in your AWS CLI configuration.

### 7.3 Run the Assessment

```powershell
python -m cloudguard.main --format both
```

CloudGuard will:
1. Create an AWS session.
2. Verify the AWS identity using STS.
3. Collect security groups.
4. Collect network interfaces.
5. Analyze network security configurations.
6. Assess security posture.
7. Generate the selected reports.

### 7.4 IAM Security Recommendations

Use a dedicated IAM identity with least-privilege permissions.

CloudGuard's current collection workflow requires permissions to:
- Retrieve the AWS caller identity through STS.
- Describe security groups.
- Describe network interfaces.

Do not store AWS access keys, secret keys, or other credentials in source code or Git repositories.

## 8. Generated Reports

Reports are saved in the project's `reports/` directory.

| Filename | Format |
|---|---|
| `security_report.json` | JSON |
| `security_report.csv` | CSV |

The terminal also displays a summary of findings and the overall security posture.

## 9. Running Automated Tests

CloudGuard uses Pytest.

Run the complete test suite:

```bash
python -m pytest
```

Run tests with detailed output:

```bash
python -m pytest -v
```

Run a specific test module:

```bash
python -m pytest tests/test_main.py -v
```

The current development test suite contains 129 passing tests.

## 10. Troubleshooting

### Python is not recognized

Confirm that Python is installed and available in your system PATH.

Check:

```bash
python --version
```

### Virtual environment activation fails

On Windows PowerShell, you may need to adjust the execution policy for the current process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate the virtual environment again.

### ModuleNotFoundError

Ensure that the virtual environment is active and dependencies are installed.

You can reinstall the project using:

```bash
python -m pip install -e ".[dev]"
```

### AWS identity verification fails

Check:
- AWS credentials are valid.
- The selected profile exists.
- The configured region is correct.
- The IAM identity has the required STS permissions.

### AWS resource collection fails

Check that the IAM identity has permission to describe the required EC2 resources.

## 11. Resetting to Simulation Mode

To return to simulation mode in Windows PowerShell:

```powershell
$env:CLOUDGUARD_MODE = "simulation"
Remove-Item Env:AWS_PROFILE -ErrorAction SilentlyContinue
```

Then run:

```powershell
python -m cloudguard.main
```

## 12. Security Considerations

- Never commit AWS credentials to version control.
- Use least-privilege IAM permissions.
- Review findings before making infrastructure changes.
- Do not assume that an unused security group is safe to delete.
- Treat CloudGuard findings as security assessment indicators requiring further validation.

---

**CloudGuard — Installation, configuration, and operational guide.**