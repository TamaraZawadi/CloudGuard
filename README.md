# CloudGuard

**Automated AWS Network Exposure Detection and Security Assessment Tool**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![AWS](https://img.shields.io/badge/Cloud-AWS-orange)](https://aws.amazon.com/)
[![Testing](https://img.shields.io/badge/Tests-129%20passing-brightgreen)](https://pytest.org/)

CloudGuard is a Python-based cloud security assessment tool designed to identify network exposure risks and evaluate the security posture of AWS environments.

It analyzes security groups and network interfaces, detects potentially dangerous network configurations, assigns risk scores, and generates security assessment reports in JSON and CSV formats.

## Key Features

### Network Security Analysis
- Detects publicly accessible SSH, RDP, MySQL, PostgreSQL, MSSQL, and MongoDB services.
- Identifies unrestricted ingress and egress traffic.
- Detects broad public TCP and UDP port ranges.
- Identifies potentially exposed DNS, NTP, SNMP, and SSDP services.
- Detects exposure involving IPv4 and IPv6.
- Identifies potentially exposed ICMP, GRE, ESP, and AH protocols.
- Provides informational findings for public HTTP and HTTPS exposure.

### Risk Assessment
- Classifies findings by severity.
- Assigns risk scores.
- Considers asset criticality when assessing risk.
- Includes CWE references where applicable.
- Provides remediation recommendations.
- Identifies potentially unused security groups.
- Generates an overall security posture assessment.

### AWS Integration
- AWS session management using Boto3.
- AWS identity verification through STS.
- Security group collection.
- Network interface collection.
- Support for paginated AWS resource collection.

### Reporting
- JSON security assessment reports.
- CSV security assessment reports.
- Findings categorized by severity.
- Overall security posture summaries.

## Architecture

CloudGuard follows a modular architecture that separates resource collection, security analysis, risk assessment, and reporting.

```mermaid
flowchart TD
    A[CLI Entry Point] --> B[Configuration and Logging]
    B --> C{Operating Mode}
    C -->|Simulation| D[Simulated Collectors]
    C -->|AWS| E[AWS Session and STS]
    E --> F[AWS Collectors]
    D --> G[Security Resources]
    F --> G
    G --> H[Network Analyzer]
    G --> I[Unused Group Analyzer]
    H --> J[Findings]
    I --> J
    J --> K[Risk and Posture Assessment]
    K --> L[JSON Reporter]
    K --> M[CSV Reporter]
    L --> N[Security Reports]
    M --> N
```

### Main Modules

| Module | Responsibility |
|---|---|
| `analyzers/` | Network exposure, unused group, and security posture analysis |
| `cli/` | Command-line argument parsing |
| `cloud/` | AWS sessions and resource collection |
| `collectors/` | Simulated resource collection |
| `config/` | Application settings and logging |
| `models/` | Security findings, rules, groups, and interfaces |
| `reporters/` | JSON and CSV report generation |
| `rules/` | Network rules, remediation, and risk scoring |
| `main.py` | Application entry point and workflow orchestration |

## Technology Stack

- Python
- Boto3
- AWS EC2
- AWS STS
- Pytest
- JSON and CSV
- Git and GitHub

## Getting Started

### Prerequisites

- Python 3.10 or later
- Git
- PowerShell or another terminal

### 1. Clone the repository

```bash
git clone https://github.com/TamaraZawadi/CloudGuard.git
cd CloudGuard
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

### 3. Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
python -m pip install -e ".[dev]"
```

Alternatively:

```powershell
python -m pip install -r requirements.txt
```

## Usage

### Simulation Mode

Simulation mode is the default and does not require an AWS account or credentials.

```powershell
python -m cloudguard.main
```

### Select Report Format

Generate both JSON and CSV reports:

```powershell
python -m cloudguard.main --format both
```

Generate only JSON:

```powershell
python -m cloudguard.main --format json
```

Generate only CSV:

```powershell
python -m cloudguard.main --format csv
```

### Configure Logging

CloudGuard supports five logging levels:

```powershell
python -m cloudguard.main --log-level DEBUG
```

Available levels: `DEBUG`, `INFO`, `WARNING`, `ERROR`, and `CRITICAL`.

### AWS Mode

AWS mode requires a valid AWS account, appropriate credentials, and permissions to describe relevant EC2 resources and retrieve caller identity through STS.

Configure the environment:

```powershell
$env:CLOUDGUARD_MODE = "aws"
$env:AWS_REGION = "us-east-1"
```

If using a configured AWS CLI profile:

```powershell
$env:AWS_PROFILE = "cloudguard"
```

Then run:

```powershell
python -m cloudguard.main --format both
```

Use a dedicated AWS identity with least-privilege permissions. Never commit credentials or secrets to the repository.

## Example Simulation Results

A successful sample simulation produced the following findings:

| Severity | Finding |
|---|---|
| HIGH | SSH exposed to the internet |
| INFORMATIONAL | Public HTTPS service |
| MEDIUM | Overly permissive public port range |
| MEDIUM | Unrestricted outbound traffic |
| HIGH | SNMP exposed to the internet |
| LOW | Unused security group |

Sample security posture summary:

```text
Security groups assessed: 4
Total findings: 6

Critical: 0
High: 2
Medium: 2
Low: 1
Informational: 1

Average risk score: 6.6/10
Overall security posture: HIGH RISK
```

**Note:** These are simulated sample results, not findings from a live AWS environment.

## Generated Reports

CloudGuard generates reports in the `reports/` directory.

| File | Description |
|---|---|
| `security_report.json` | Structured security findings |
| `security_report.csv` | Tabular security findings |

The application also displays a scan summary and overall security posture in the terminal.

## Testing

CloudGuard uses Pytest for automated testing.

Run the complete test suite:

```powershell
python -m pytest
```

**Current test status: 129 passing tests.**

Tests cover configuration, CLI arguments, collectors, AWS integration behavior using test doubles, network analysis, risk scoring, reporting, and application workflow error handling.

Simulated and mocked tests do not replace validation against a real AWS environment.

## Limitations

- Simulation mode uses sample resources rather than live AWS infrastructure.
- AWS mode requires valid AWS credentials and appropriate IAM permissions.
- Live AWS environment validation has not yet been completed.
- Network exposure findings identify potentially risky configurations; they do not establish that a service is exploitable.
- Protocol and service detection is based on network rule characteristics and does not prove that a vulnerable service is running.
- Unused security group detection is based on the collected resource inventory and does not establish that a group is safe to delete.
- Risk scores are assessment indicators, not guarantees of actual compromise.

## Future Improvements

Potential areas for further development include:

- Expanded cloud resource coverage.
- Additional AWS security posture checks.
- Improved risk prioritization.
- More detailed reporting and visualization.
- Additional cloud provider integrations.
- Continuous security monitoring.
- CI/CD integration.

## Project Status

Core development and the nine-phase development roadmap are complete.

CloudGuard currently includes network security analysis, AWS collection architecture, risk assessment, reporting, automated tests, configuration validation, error handling, and documentation.

Live AWS validation and additional enhancements remain future work.

---

**CloudGuard — Identify exposure. Assess risk. Improve cloud security.**