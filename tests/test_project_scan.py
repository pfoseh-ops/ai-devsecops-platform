import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.ai_guard.scan import read_project, scan_dockerfile, scan_files, scan_kubernetes
from src.ai_guard.terraform import FLAGS, scan_terraform_files
from src.app.main import create_app


def block(bucket="aws_s3_bucket.safe.id", flags=None):
    values = flags if flags is not None else {key: "true" for key in FLAGS}
    return 'resource "aws_s3_bucket_public_access_block" "guard" {\n' + f"bucket = {bucket}\n" + "\n".join(
        f"{key} = {value}" for key, value in values.items()
    ) + "\n}"


def test_multiple_buckets_across_files():
    files = {
        "infra/buckets.tf": 'resource "aws_s3_bucket" "safe" {}\n\nresource "aws_s3_bucket" "open" {}',
        "infra/protection.tf": block(),
    }
    findings = scan_terraform_files(files)
    assert len(findings) == 1
    finding = findings[0]
    assert (finding.file, finding.line, finding.resource) == ("infra/buckets.tf", 3, "aws_s3_bucket.open")
    assert "Missing" in finding.message
    assert "aws_s3_bucket.open.id" in finding.recommendation
    assert "live public exposure" in finding.evidence


def test_modules_are_isolated():
    findings = scan_terraform_files({
        "one/main.tf": 'resource "aws_s3_bucket" "safe" {}', "two/block.tf": block(),
    })
    assert any(f.rule == "TF-AWS-S3-001" for f in findings)


def test_secure_cross_file_and_literal_bucket_names():
    for reference in ("aws_s3_bucket.safe.id", "aws_s3_bucket.safe.bucket", '"bucket-name"'):
        assert scan_terraform_files({
            "main.tf": 'resource "aws_s3_bucket" "safe" { bucket = "bucket-name" }',
            "block.tf": block(reference),
        }) == []


@pytest.mark.parametrize("reference", ["var.bucket", "aws_s3_bucket.safe[0].id", "local.bucket"])
def test_unresolved_association_is_not_protection(reference):
    findings = scan_terraform_files({"main.tf": 'resource "aws_s3_bucket" "safe" {}', "block.tf": block(reference)})
    assert len(findings) == 1
    assert "unresolved" in findings[0].message
    assert findings[0].severity == "medium"


@pytest.mark.parametrize("meta", ["count = 0", "for_each = var.buckets", "provider = aws.other"])
def test_conditional_or_other_provider_block_is_not_protection(meta):
    findings = scan_terraform_files({"main.tf": 'resource "aws_s3_bucket" "safe" {}',
                                    "block.tf": block().replace("bucket =", meta + "\nbucket =")})
    assert len(findings) == 1
    assert "unresolved" in findings[0].message


def test_block_requires_all_four_settings():
    findings = scan_terraform_files({"block.tf": block(flags={
        "block_public_acls": "false", "block_public_policy": "var.enabled", "ignore_public_acls": "true",
    })})
    assert len(findings) == 3
    states = {f.evidence: f for f in findings}
    assert states["block_public_acls: false"].line == 3
    assert states["block_public_policy: unresolved"].severity == "medium"
    assert states["restrict_public_buckets: missing"].line == 1


def test_comments_strings_and_wrong_resource_types_do_not_trigger():
    source = '''
# resource "aws_s3_bucket" "fake" { acl = "public-read" }
/* resource "aws_cloudtrail" "fake" { enable_logging = false } */
locals { example = "acl = \\"public-read\\"" }
resource "custom_thing" "example" { acl = "public-read" enable_logging = false }
resource "aws_cloudtrail" "real" { enable_logging = true }
'''
    assert scan_terraform_files({"main.tf": source}) == []


def test_heredoc_fake_resources_ignored_and_secret_redacted():
    source = '''locals { text = <<EOF
resource "aws_s3_bucket" "fake" { acl = "public-read" }
EOF
}
resource "aws_db_instance" "db" {
  password = "do-not-echo-this"
}
'''
    findings = scan_terraform_files({"main.tf": source})
    assert len(findings) == 1
    assert findings[0].line == 6
    assert findings[0].resource == "aws_db_instance.db"
    assert "do-not-echo-this" not in repr(findings)
    assert "[REDACTED]" in findings[0].evidence


def test_network_rule_scoping_and_port_ranges():
    source = '''resource "aws_security_group" "web" {
 ingress { from_port = 443 to_port = 443 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }
 ingress { from_port = 22 to_port = 22 protocol = "tcp" cidr_blocks = ["10.0.0.0/8"] }
}
resource "aws_security_group" "bad" {
 ingress { from_port = 20 to_port = 25 protocol = "tcp" ipv6_cidr_blocks = ["::/0"] }
}
'''
    findings = scan_terraform_files({"network.tf": source})
    assert len(findings) == 1
    assert findings[0].resource == "aws_security_group.bad"
    assert findings[0].line == 6


@pytest.mark.parametrize("encoding", ["heredoc", "jsonencode"])
def test_policy_statements_are_not_combined_and_deny_is_not_public(encoding):
    policy = json.dumps({"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"},
    ]})
    expression = "<<POL\n" + policy + "\nPOL\n" if encoding == "heredoc" else "jsonencode(" + policy + ")"
    assert scan_terraform_files({"policy.tf": 'resource "aws_s3_bucket_policy" "test" { policy = ' + expression + "}"}) == []


def test_policy_allow_and_condition_are_reported_without_claiming_effective_exposure():
    source = '''resource "aws_s3_bucket_policy" "test" {
 policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "*", Resource = "*",
 Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-example" } } }] })
}'''
    findings = scan_terraform_files({"policy.tf": source})
    assert {f.rule for f in findings} == {"TF-AWS-S3-POL-001", "IAM-WILD-001"}
    public = next(f for f in findings if f.rule == "TF-AWS-S3-POL-001")
    assert public.severity == "medium" and "conditions require review" in public.message
    assert public.line == 2


def test_kubernetes_multidoc_locations_and_missing_attributes():
    text = '''kind: Service
metadata: {name: web}
spec: {type: ClusterIP}
---
kind: Pod
metadata: {name: app}
spec:
  containers:
    - name: worker
      image: app:v1
      securityContext:
        privileged: true
'''
    findings = scan_kubernetes(Path("pods.yaml"), text)
    privileged = next(f for f in findings if f.rule == "K8S-SEC-001")
    missing = next(f for f in findings if f.rule == "K8S-REL-001")
    assert (privileged.line, privileged.resource) == (12, "Pod/app/worker")
    assert missing.line == 9 and "missing" in missing.evidence


def test_docker_final_stage_and_unavailable_location():
    findings = scan_dockerfile(Path("Dockerfile"), "FROM alpine:3 AS build\nUSER app\nFROM alpine:3\n")
    assert findings[0].line == 3
    assert scan_dockerfile(Path("Dockerfile"), "FROM alpine:3\nUSER app\n") == []
    assert scan_dockerfile(Path("Dockerfile"), "")[0].line is None


def test_discovery_and_cli_json(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text('resource "aws_s3_bucket" "open" {}')
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "ignored.tf").write_text("invalid {")
    (tmp_path / "readme.txt").write_text("ignored")
    files = read_project(tmp_path)
    assert list(files) == ["infra/main.tf"]
    output = tmp_path / "result.json"
    run = subprocess.run([sys.executable, "-m", "src.ai_guard.scan", "--target", str(tmp_path),
                          "--format", "json", "--output", str(output), "--fail-on", "high"],
                         capture_output=True, text=True)
    assert run.returncode == 1, run.stderr
    data = json.loads(output.read_text())
    assert data["files_scanned"] == ["infra/main.tf"]
    assert data["findings"][0]["line"] == 1
    assert data["findings"][0]["file"] == "infra/main.tf"


def test_size_and_syntax_failures_are_not_clean_scans(tmp_path):
    (tmp_path / "large.tf").write_bytes(b" " * 1_000_001)
    with pytest.raises(ValueError, match="1 MB"):
        read_project(tmp_path)
    with pytest.raises(ValueError):
        scan_files({"bad.tf": 'resource "aws_s3_bucket" "bad" {'})
    with pytest.raises(ValueError):
        scan_files({"bad.yaml": "spec: ["})


def test_project_api_and_disabled_default(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("SCAN_ROOT", raising=False)
    assert TestClient(create_app()).post("/scan/project", json={}).status_code == 403
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "safe" {}')
    (tmp_path / "block.tf").write_text(block())
    monkeypatch.setenv("SCAN_ROOT", str(tmp_path))
    client = TestClient(create_app())
    data = client.post("/scan/project", json={"path": "."}).json()
    assert data["findings"] == []
    assert data["files_scanned"] == ["block.tf", "main.tf"]
    for path in ("..", "../elsewhere", "C:/", "/etc", "missing"):
        assert client.post("/scan/project", json={"path": path}).status_code == 400
    assert client.post("/scan", json={"files": [
        {"path": "main.tf", "content": (tmp_path / "main.tf").read_text()},
        {"path": "block.tf", "content": block()},
    ]}).json()["findings"] == []


def test_discovery_skips_links(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.tf").write_text('resource "aws_s3_bucket" "outside" {}')
    project = tmp_path / "project"
    project.mkdir()
    try:
        (project / "link").symlink_to(outside, target_is_directory=True)
        (project / "linked.tf").symlink_to(outside / "secret.tf")
    except OSError:
        pytest.skip("OS does not permit symlink creation")
    assert read_project(project) == {}


def test_link_exclusion_without_os_symlink_privilege(tmp_path, monkeypatch):
    (tmp_path / "linked.tf").write_text('resource "aws_s3_bucket" "outside" {}')
    monkeypatch.setattr("src.ai_guard.scan.linked", lambda path: path.name == "linked.tf")
    assert read_project(tmp_path) == {}


def test_repository_examples_and_secure_templates():
    root = Path(__file__).resolve().parents[1]
    assert scan_files(read_project(root / "terraform")) == []
    findings = scan_files(read_project(root / "examples" / "insecure"))
    assert all("\\" not in f.file for f in findings)
    rules = {f.rule for f in findings}
    assert {"TF-AWS-S3-001", "TF-NET-001", "SECRET-001", "IAM-WILD-001"} <= rules


def test_imported_file_without_line_is_preserved(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.delenv("API_KEY", raising=False)
    data = TestClient(create_app()).post("/scan/results", json={
        "scanner": "external", "findings": [{"rule": "X", "severity": "high", "file": "main.tf",
        "message": "Missing setting", "evidence": "External scanner supplied no line", "recommendation": "Enable setting"}],
    }).json()
    assert data["findings"][0]["line"] is None
    assert data["findings"][0]["resource"] is None
