import pytest
from fastapi.testclient import TestClient

from src.app.main import create_app
from src.app.security import MAX_BODY_BYTES


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.delenv("API_KEY", raising=False)
    return TestClient(create_app())


def test_separate_findings_with_exact_lines(client):
    content = 'resource "aws_s3_bucket" "public" {\n  acl = "public-read"\n}\n' \
              'resource "aws_cloudtrail" "trail" {\n  enable_logging = false\n}\n'
    response = client.post("/scan", json={"files": [{"path": "infra/main.tf", "content": content}]})
    assert response.status_code == 200
    findings = {f["rule"]: f for f in response.json()["findings"]}
    for rule, line in [("TF-AWS-S3-ACL-001", 2), ("TF-AWS-LOG-001", 5)]:
        f = findings[rule]
        assert f["file"] == "infra/main.tf"
        assert f["line"] == line
        assert f["evidence"] in content.splitlines()[line - 1]
        assert f["recommendation"]
    assert findings["TF-AWS-S3-001"]["line"] == 1
    assert findings["TF-AWS-S3-001"]["resource"] == "aws_s3_bucket.public"


def test_resource_only_ingestion(client):
    finding = dict(rule="S3-PUBLIC", severity="high", message="Public bucket",
                   resource="arn:aws:s3:::example", evidence="Public ACL",
                   recommendation="Enable S3 Block Public Access")
    payload = {"scanner": "cloud-audit", "findings": [finding]}
    response = client.post("/scan/results", json=payload)
    assert response.status_code == 200
    result = response.json()["findings"][0]
    assert result["file"] is None and result["line"] is None
    assert result["resource"] == finding["resource"]
    finding["line"] = 12
    assert client.post("/scan/results", json=payload).status_code == 422
    del finding["line"], finding["resource"]
    assert client.post("/scan/results", json=payload).status_code == 422


@pytest.mark.parametrize("path", ["../../secret.tf", "C:/secret.tf", "/secret.tf", "app.py"])
def test_invalid_paths(client, path):
    assert client.post("/scan", json={"files": [{"path": path, "content": ""}]}).status_code == 422


def test_comments_and_private_configuration(client):
    content = '# acl = "public-read"\nacl = "private"\n// enable_logging = false\nenable_logging = true'
    assert client.post("/scan", json={"files": [{"path": "safe.tf", "content": content}]}).json()["findings"] == []


def test_bad_yaml_and_secret_redaction(client):
    assert client.post("/scan", json={"files": [{"path": "bad.yaml", "content": "spec: ["}]}).status_code == 400
    response = client.post("/scan", json={"files": [{"path": "secret.tf", "content": 'password = "secret-9248"'}]})
    assert response.status_code == 200
    assert "secret-9248" not in response.text


@pytest.mark.parametrize("endpoint", ["/scan", "/scan/results", "/scan/project"])
def test_scan_boundaries(client, endpoint, monkeypatch):
    assert client.post(endpoint, content=b"x" * (MAX_BODY_BYTES + 1)).status_code == 413
    monkeypatch.setenv("API_KEY", "x" * 32)
    secured = TestClient(create_app())
    assert secured.post(endpoint, json={}).status_code == 401
