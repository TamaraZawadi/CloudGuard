# CloudGuard

**Automated AWS Network Exposure Detection and Security Assessment Tool**

## 1. Overview

CloudGuard is a Python-based cloud security assessment tool designed to identify network exposure risks and evaluate the security posture of AWS environments.

It analyzes security groups and network interfaces, detects potentially dangerous network configurations, assigns risk scores, and generates security assessment reports in JSON and CSV formats.

CloudGuard supports two operating modes:

- **Simulation mode:** Uses simulated cloud resources to demonstrate and test security analysis without requiring an AWS account.
- **AWS mode:** Collects security group and network interface information from an AWS environment using Boto3.

## 2. Key Features

### Network security analysis
- Detects publicly accessible SSH, RDP, MySQL, PostgreSQL, MSSQL, and MongoDB services.
- Identifies unrestricted ingress and egress traffic.
- Detects broad public TCP and UDP port ranges.
- Identifies potentially exposed DNS, NTP, SNMP, and SSDP services.
- Detects exposure involving IPv4 and IPv6.
- Identifies potentially exposed ICMP, GRE, ESP, and AH protocols.
- Provides informational findings for public HTTP and HTTPS exposure.

### Risk assessment
- Classifies findings by severity.
- Assigns risk scores.
- Considers asset criticality when assessing risk.
- Includes CWE references where applicable.
- Provides remediation recommendations.
- Identifies potentially unused security groups.
- Generates an overall security posture assessment.

### Reporting
- JSON security assessment reports.
- CSV security assessment reports.
- Findings categorized by severity.
- Overall security posture summaries.

### AWS integration
- AWS session management using Boto3.
- AWS identity verification through STS.
- Security group collection.
- Network interface collection.
- Support for paginated AWS resource collection.

## 3. Architecture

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

### Main modules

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

## 4. Technology Stack

- Python
- Boto3
- AWS EC2
- AWS STS
- Pytest
- JSON
- CSV
- Git and GitHub

## 5. Installation

### Prerequisites

- Python 3.10 or later
- Git
- PowerShell or another terminal

### Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd CloudGuard
```

### Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
```

### Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### Install dependencies

```powershell
python -m pip install -e ".[dev]"
```

Alternatively:

```powershell
python -m pip install -r requirements.txt
```

## 6. Usage

### Simulation mode

Simulation mode is the default and does not require AWS credentials.

Run:

```powershell
python -m cloudguard.main
```

### Select report format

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

### Configure logging

CloudGuard supports five logging levels:

```powershell
python -m cloudguard.main --log-level DEBUG
```

Available levels:

- DEBUG
- INFO
- WARNING
- ERROR
- CRITICAL

### AWS mode

AWS mode requires a valid AWS account, appropriate credentials, and permissions to describe the relevant EC2 resources and retrieve the caller identity through STS.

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

## 7. Generated Reports

CloudGuard generates reports in the `reports/` directory.

| File | Description |
|---|---|
| `security_report.json` | Structured security findings |
| `security_report.csv` | Tabular security findings |

The application also displays a scan summary and overall security posture in the terminal.

## 8. Testing

CloudGuard uses Pytest for automated testing.

Run the complete test suite:

```powershell
python -m pytest
```

The project currently has **129 passing automated tests**.

The tests cover configuration, CLI arguments, collectors, AWS integration behavior using test doubles, network analysis, risk scoring, reporting, and application workflow error handling.

Simulated and mocked tests do not replace validation against a real AWS environment.

## 9. Limitations

- Simulation mode uses sample resources rather than live AWS infrastructure.
- AWS mode requires valid AWS credentials and appropriate IAM permissions.
- Network exposure findings identify potentially risky configurations; they do not establish that a service is exploitable.
- Protocol and service detection is based on network rule characteristics and does not prove that a vulnerable service is running.
- Unused security group detection is based on the collected resource inventory and does not establish that a group is safe to delete.
- Risk scores are assessment indicators, not guarantees of actual compromise.

## 10. Future Improvements

Potential areas for further development include:

- Expanded cloud resource coverage.
- Additional AWS security posture checks.
- Improved risk prioritization.
- More detailed reporting and visualization.
- Additional cloud provider integrations.
- Continuous security monitoring.
- CI/CD integration.

## 11. Project Status

CloudGuard has completed its core network security analysis, AWS collection architecture, risk assessment, reporting, and automated testing stages.

Production-readiness improvements are ongoing.

---

**CloudGuard — Identify exposure. Assess risk. Improve cloud security.**