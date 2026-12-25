
import csv

from cloudguard.reporters.csv_reporter import CSVReporter
from cloudguard.models.finding import Finding
from cloudguard.models.security_rule import SecurityRule


def create_finding():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="0.0.0.0/0",
    )

    return Finding(
        group_id="sg-test-001",
        group_name="test-group",
        rule=rule,
        severity="high",
        title="SSH exposed to the internet",
        description="SSH is accessible from any internet address.",
        evidence="Protocol: tcp, ports: 22-22, source: 0.0.0.0/0",
        remediation="Restrict SSH access to trusted IP addresses.",
        cwe_id="CWE-668",
        cwe_name="Exposure of Resource to Wrong Sphere",
    )


def test_csv_reporter_creates_report(tmp_path):
    finding = create_finding()
    output_file = tmp_path / "reports" / "security_report.csv"

    CSVReporter().generate([finding], output_file)

    assert output_file.exists()


def test_csv_reporter_writes_correct_findings(tmp_path):
    finding = create_finding()
    output_file = tmp_path / "security_report.csv"

    CSVReporter().generate([finding], output_file)

    with output_file.open("r", newline="", encoding="utf-8") as file:
        report = list(csv.DictReader(file))

    assert len(report) == 1
    assert report[0]["severity"] == "high"
    assert report[0]["group_id"] == "sg-test-001"
    assert report[0]["protocol"] == "tcp"
    assert report[0]["from_port"] == "22"
    assert report[0]["cidr"] == "0.0.0.0/0"
    assert report[0]["risk_score"] == ""


def test_csv_reporter_handles_empty_findings(tmp_path):
    output_file = tmp_path / "empty_report.csv"

    CSVReporter().generate([], output_file)

    with output_file.open("r", newline="", encoding="utf-8") as file:
        report = list(csv.DictReader(file))

    assert report == []

def test_csv_reporter_includes_cwe_references(tmp_path):
    finding = create_finding()
    output_file = tmp_path / "cwe_report.csv"

    CSVReporter().generate([finding], output_file)

    with output_file.open("r", newline="", encoding="utf-8") as file:
        report = list(csv.DictReader(file))

    assert report[0]["cwe_id"] == "CWE-668"
    assert report[0]["cwe_name"] == "Exposure of Resource to Wrong Sphere"


def test_csv_reporter_handles_missing_cwe_references(tmp_path):
    finding = create_finding()
    finding = Finding(
        group_id=finding.group_id,
        group_name=finding.group_name,
        rule=finding.rule,
        severity=finding.severity,
        title=finding.title,
        description=finding.description,
        evidence=finding.evidence,
        remediation=finding.remediation,
    )

    output_file = tmp_path / "no_cwe_report.csv"

    CSVReporter().generate([finding], output_file)

    with output_file.open("r", newline="", encoding="utf-8") as file:
        report = list(csv.DictReader(file))

    assert report[0]["cwe_id"] == ""
    assert report[0]["cwe_name"] == ""

def test_csv_reporter_includes_risk_score(tmp_path):
    finding = create_finding()

    finding = Finding(
        group_id=finding.group_id,
        group_name=finding.group_name,
        rule=finding.rule,
        severity=finding.severity,
        title=finding.title,
        description=finding.description,
        evidence=finding.evidence,
        remediation=finding.remediation,
        cwe_id=finding.cwe_id,
        cwe_name=finding.cwe_name,
        risk_score=8.0,
    )

    output_file = tmp_path / "risk_report.csv"

    CSVReporter().generate([finding], output_file)

    with output_file.open("r", newline="", encoding="utf-8") as file:
        report = list(csv.DictReader(file))

    assert report[0]["risk_score"] == "8.0"