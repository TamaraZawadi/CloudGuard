# CloudGuard — System Architecture

## 1. Introduction

CloudGuard uses a modular, layered architecture to assess network security configurations in AWS environments.

The architecture separates resource collection, security analysis, risk assessment, and report generation. This improves maintainability, testability, and extensibility.

## 2. Architectural Layers

### 2.1 Application and CLI Layer

**Location:** `src/cloudguard/main.py` and `src/cloudguard/cli/`

Responsibilities:
- Provides the application entry point.
- Parses command-line arguments.
- Initializes application logging.
- Coordinates the security assessment workflow.
- Handles application-level errors.

### 2.2 Configuration Layer

**Location:** `src/cloudguard/config/`

Responsibilities:
- Loads application configuration.
- Validates operating modes and AWS settings.
- Configures application-wide logging.

### 2.3 Resource Collection Layer

**Locations:**
- `src/cloudguard/collectors/`
- `src/cloudguard/cloud/`

This layer retrieves security resources for assessment.

**Simulation collectors:**
- Generate sample security groups.
- Generate sample network interfaces.
- Allow development and testing without live AWS infrastructure.

**AWS collectors:**
- Establish AWS sessions using Boto3.
- Verify AWS identity using STS.
- Retrieve security groups and network interfaces from EC2.
- Handle paginated resource responses.

### 2.4 Data Model Layer

**Location:** `src/cloudguard/models/`

Defines the structures used throughout the application.

Main models include:
- `finding.py` — Represents a security finding.
- `security_group.py` — Represents an AWS security group.
- `security_rule.py` — Represents a network security rule.
- `network_interface.py` — Represents a network interface.

These models provide a consistent representation of collected resources and analysis results.

### 2.5 Security Analysis Layer

**Location:** `src/cloudguard/analyzers/`

This layer evaluates collected resources.

Main components:

**NetworkAnalyzer**
- Examines security group ingress and egress rules.
- Detects potentially exposed services and network protocols.
- Identifies unrestricted and broad network access.

**UnusedSecurityGroupAnalyzer**
- Examines security group associations with collected network interfaces.
- Identifies potentially unused security groups based on available resource references.

**Asset Context**
- Evaluates resource context and criticality.
- Supports more context-aware risk assessment.

**SecurityPostureAnalyzer**
- Aggregates security findings.
- Calculates severity distributions.
- Produces an overall security posture assessment.

### 2.6 Security Rules and Risk Assessment Layer

**Location:** `src/cloudguard/rules/`

Responsibilities:
- Defines network security detection rules.
- Assigns risk scores.
- Provides severity classifications.
- Associates applicable CWE references.
- Generates remediation recommendations.

### 2.7 Reporting Layer

**Location:** `src/cloudguard/reporters/`

CloudGuard supports two report formats:

- JSON: Structured security assessment data.
- CSV: Tabular security findings suitable for spreadsheet analysis.

Reports are generated in the project's `reports/` directory.

## 3. System Data Flow

The following diagram illustrates the main execution workflow.

```mermaid
flowchart TD
    A[User Executes CLI] --> B[Parse Arguments]
    B --> C[Load and Validate Configuration]
    C --> D{Operating Mode}
    D -->|Simulation| E[Simulated Collectors]
    D -->|AWS| F[AWS Session]
    F --> G[STS Identity Verification]
    G --> H[AWS EC2 Collectors]
    E --> I[Collected Security Resources]
    H --> I
    I --> J[Network Analysis]
    I --> K[Unused Group Analysis]
    J --> L[Security Findings]
    K --> L
    L --> M[Risk Assessment]
    M --> N[Security Posture Assessment]
    N --> O{Report Format}
    O --> P[JSON Report]
    O --> Q[CSV Report]
    P --> R[Scan Summary]
    Q --> R
```

## 4. Design Principles

CloudGuard follows these design principles:

### Modularity
Each component has a defined responsibility, making it easier to maintain and extend the application.

### Separation of Concerns
Resource collection, analysis, configuration, and reporting are implemented in separate modules.

### Reusability
Common data models and analysis components can be reused across different operating modes.

### Testability
Individual components can be tested independently using simulated resources, mocks, and AWS service test doubles.

### Extensibility
New collectors, security rules, analyzers, and reporting formats can be added without redesigning the entire application.

### Fail-Safe Configuration
Configuration validation and application-level error handling help prevent invalid settings from silently proceeding.

## 5. Operating Modes

| Feature | Simulation Mode | AWS Mode |
|---|---|---|
| Resource source | Simulated data | AWS EC2 |
| AWS credentials | Not required | Required |
| STS verification | Not required | Required |
| Network analysis | Supported | Supported |
| Risk assessment | Supported | Supported |
| JSON reporting | Supported | Supported |
| CSV reporting | Supported | Supported |

Both modes use the same analysis and reporting workflow after resource collection.

## 6. Error Handling and Logging

CloudGuard uses Python's logging framework to provide structured application logs.

Supported logging levels:

- DEBUG
- INFO
- WARNING
- ERROR
- CRITICAL

The application also handles expected configuration, AWS, and filesystem errors, logs failure information, and exits with a non-zero status code when a scan fails.

## 7. Testing Architecture

CloudGuard uses Pytest for automated testing.

Testing covers:
- Configuration validation.
- CLI argument parsing.
- Simulated collectors.
- AWS collector behavior.
- Network security analysis.
- Risk scoring.
- Security posture assessment.
- Report generation.
- Application workflow and error handling.

AWS service behavior is tested using controlled test doubles where appropriate. These tests do not replace live AWS integration testing.

## 8. Current Scope and Limitations

CloudGuard currently focuses on AWS security groups and network interfaces.

Its findings indicate potentially risky configurations rather than confirming active exploitation or service vulnerabilities.

Unused security group detection depends on the collected inventory and should not be interpreted as proof that a resource can safely be deleted.

## 9. Future Architecture Extensions

Potential extensions include:
- Additional AWS resource collectors.
- Expanded cloud security posture checks.
- Continuous monitoring capabilities.
- Additional cloud provider integrations.
- Centralized report storage.
- Dashboard and visualization components.
- CI/CD security assessment integration.

---

**CloudGuard Architecture — Modular collection, intelligent analysis, and actionable security reporting.**