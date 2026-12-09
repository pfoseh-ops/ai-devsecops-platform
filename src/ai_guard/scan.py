import argparse
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List
import yaml

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

@dataclass
class Finding:
    severity: str
    file: str
    rule: str
    message: str
    recommendation: str
    line: int | None = None
    resource: str | None = None
    evidence: str | None = None


def iter_files(target: Path) -> Iterable[Path]:
    skip = {".git", ".venv", "venv", ".terraform", "__pycache__", "node_modules", "reports", ".pytest_cache", ".ruff_cache"}

    def walk_error(error):
        raise error

    for directory, dirs, names in os.walk(target, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in skip and not linked(Path(directory) / d))
        for name in sorted(names):
            path = Path(directory) / name
            if not linked(path) and path.is_file() and (path.suffix in {".tf", ".yaml", ".yml"} or name == "Dockerfile"):
                yield path


def linked(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


LIMITATIONS = (
    "Static source checks only; no Terraform evaluation, plan/state inspection, module expansion, or live AWS inspection. "
    "Terraform associations use direct references or literal bucket names within one directory; variables, locals, "
    "count/for_each, provider differences and computed references are not resolved. Missing controls describe scanned "
    "source only, not effective cloud exposure. Policy conditions are not evaluated. Locations identify offending "
    "attributes, policy assignments, or resource declarations for missing settings; unknown locations remain null. "
    "Kubernetes and Docker checks cover a limited subset. No findings does not prove safety."
)


def scan_files(files: dict[str, str]) -> List[Finding]:
    from src.ai_guard.terraform import scan_terraform_files

    findings = scan_terraform_files({p: text for p, text in files.items() if p.endswith(".tf")})
    for name, text in sorted(files.items()):
        path = Path(name)
        if path.suffix in {".yaml", ".yml"}:
            try:
                findings.extend(scan_kubernetes(path, text))
            except (yaml.YAMLError, AttributeError, TypeError, ValueError, RecursionError):
                raise ValueError(f"Invalid YAML structure in {name}") from None
        elif path.name == "Dockerfile":
            findings.extend(scan_dockerfile(path, text))
    return findings


def read_project(target: Path) -> dict[str, str]:
    """Discover a local checkout without executing code or following links."""
    if not target.is_dir():
        raise ValueError("Scan target must be an existing directory")
    files, total = {}, 0
    root = target.resolve()
    for path in iter_files(root):
        if not path.resolve().is_relative_to(root):
            raise ValueError("Source path escapes scan root")
        if len(files) >= 1000:
            raise ValueError("Project exceeds 1000 supported files")
        with path.open("rb") as stream:
            data = stream.read(1_000_001)
        total += len(data)
        if len(data) > 1_000_000 or total > 10_000_000:
            raise ValueError("Project exceeds 1 MB per file or 10 MB total")
        files[path.relative_to(root).as_posix()] = data.decode("utf-8-sig")
    return files


def scan_terraform(path: Path, text: str) -> List[Finding]:
    from src.ai_guard.terraform import scan_terraform_files

    return scan_terraform_files({path.as_posix(): text})

def scan_kubernetes(path: Path, text: str) -> List[Finding]:
    findings = []

    def child(node, key):
        if isinstance(node, yaml.MappingNode):
            return next((value for name, value in node.value if name.value == key), None)
        return None

    def descend(node, keys):
        for key in keys:
            node = child(node, key)
        return node

    fields = {
        "K8S-IMG-001": ("image",), "K8S-SEC-001": ("securityContext", "privileged"),
        "K8S-SEC-002": ("securityContext", "runAsNonRoot"), "K8S-RES-001": ("resources",),
        "K8S-REL-001": ("readinessProbe",), "K8S-REL-002": ("livenessProbe",),
        "K8S-SEC-003": ("securityContext", "allowPrivilegeEscalation"),
        "K8S-SEC-CAP-001": ("securityContext", "capabilities", "add"),
        "K8S-SEC-HOSTNET": ("hostNetwork",), "K8S-SEC-HOSTPID": ("hostPID",),
        "K8S-SEC-004": ("volumes",), "K8S-SVC-001": ("type",),
    }
    for doc, node in zip(yaml.safe_load_all(text), yaml.compose_all(text)):
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ValueError("Expected YAML object")
        kind = doc.get("kind", "Unknown")
        metadata = doc.get("metadata") or {}
        resource = f"{kind}/{metadata.get('name', 'unnamed')}"
        spec = child(node, "spec")
        if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
            spec = descend(spec, ("template", "spec"))
        containers = child(spec, "containers")
        for finding in _scan_kubernetes_values(path, yaml.safe_dump(doc)):
            anchor, identity = spec or node, resource
            if isinstance(containers, yaml.SequenceNode):
                for container in containers.value:
                    name = child(container, "name")
                    label = name.value if name else "container"
                    if finding.message.startswith(resource + "/" + label + " "):
                        anchor, identity = container, resource + "/" + label
                        break
            location = descend(anchor, fields.get(finding.rule, ())) or anchor
            finding.file = path.as_posix()
            finding.line = location.start_mark.line + 1
            finding.resource = identity
            finding.evidence = finding.message
            findings.append(finding)
    return findings


def _scan_kubernetes_values(path: Path, text: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        docs = list(yaml.safe_load_all(text))
    except Exception:
        return findings

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind", "Unknown")
        metadata = doc.get("metadata", {}) or {}
        name = metadata.get("name", "unnamed")
        spec = doc.get("spec", {}) or {}

        # Service-level checks (handle without pod_spec)
        if kind == "Service":
            svc_type = spec.get("type", "ClusterIP")
            if svc_type in {"NodePort", "LoadBalancer"}:
                lb_ranges = spec.get("loadBalancerSourceRanges") or []
                if not lb_ranges:
                    findings.append(Finding(
                        "high", str(path), "K8S-SVC-001",
                        f"Service/{name} exposes type {svc_type} without loadBalancerSourceRanges.",
                        "Restrict load balancer or nodeport exposure to approved CIDR ranges when exposing services externally."
                    ))
            # done with service doc
            continue

        pod_spec = None
        if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
            pod_spec = spec.get("template", {}).get("spec", {})
        elif kind == "Pod":
            pod_spec = spec

        if not pod_spec:
            continue

        containers = pod_spec.get("containers", []) or []
        for container in containers:
            cname = container.get("name", "container")
            image = container.get("image", "")
            security_context = container.get("securityContext", {}) or {}
            resources = container.get("resources", {}) or {}

            if image.endswith(":latest") or ":" not in image:
                findings.append(Finding(
                    "high", str(path), "K8S-IMG-001",
                    f"{kind}/{name}/{cname} uses an unpinned or latest image tag.",
                    "Use immutable image tags or digests, such as app:v1.2.3 or image@sha256:..."
                ))
            if security_context.get("privileged") is True:
                findings.append(Finding(
                    "critical", str(path), "K8S-SEC-001",
                    f"{kind}/{name}/{cname} runs as privileged.",
                    "Avoid privileged containers unless absolutely required and approved by security."
                ))
            if security_context.get("runAsNonRoot") is not True:
                findings.append(Finding(
                    "medium", str(path), "K8S-SEC-002",
                    f"{kind}/{name}/{cname} does not enforce runAsNonRoot.",
                    "Set securityContext.runAsNonRoot: true and use a non-root container user."
                ))
            if not resources.get("limits") or not resources.get("requests"):
                findings.append(Finding(
                    "high", str(path), "K8S-RES-001",
                    f"{kind}/{name}/{cname} is missing CPU/memory requests or limits.",
                    "Define resource requests and limits to improve reliability, cost control, and scheduling."
                ))
            if "readinessProbe" not in container:
                findings.append(Finding(
                    "medium", str(path), "K8S-REL-001",
                    f"{kind}/{name}/{cname} is missing readinessProbe.",
                    "Add readinessProbe so Kubernetes only routes traffic to ready pods."
                ))
            if "livenessProbe" not in container:
                findings.append(Finding(
                    "medium", str(path), "K8S-REL-002",
                    f"{kind}/{name}/{cname} is missing livenessProbe.",
                    "Add livenessProbe so Kubernetes can restart unhealthy pods."
                ))

            # Additional container-level hardening checks
            sc = container.get("securityContext", {}) or {}
            if sc.get("allowPrivilegeEscalation") is True:
                findings.append(Finding(
                    "critical", str(path), "K8S-SEC-003",
                    f"{kind}/{name}/{cname} allows privilege escalation.",
                    "Set securityContext.allowPrivilegeEscalation to false unless explicitly required and reviewed."
                ))

            caps = sc.get("capabilities", {}) or {}
            added_caps = caps.get("add", []) or []
            dangerous_caps = {"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE"}
            if any((str(cap).upper() in dangerous_caps) for cap in added_caps):
                findings.append(Finding(
                    "critical", str(path), "K8S-SEC-CAP-001",
                    f"{kind}/{name}/{cname} adds potentially dangerous capabilities: {added_caps}",
                    "Remove unnecessary capabilities; prefer fine-grained capabilities and use PodSecurityPolicies or OPA Gatekeeper to enforce."
                ))
        # pod/container loops end here

        # Pod-level checks
        if pod_spec.get("hostNetwork") is True:
            findings.append(Finding(
                "critical", str(path), "K8S-SEC-HOSTNET",
                f"{kind}/{name} sets hostNetwork: true.",
                "Avoid hostNetwork unless required; it gives containers broad network access to the host."
            ))
        if pod_spec.get("hostPID") is True:
            findings.append(Finding(
                "critical", str(path), "K8S-SEC-HOSTPID",
                f"{kind}/{name} sets hostPID: true.",
                "Avoid hostPID unless required; it exposes host process namespace."
            ))
        volumes = pod_spec.get("volumes", []) or []
        for vol in volumes:
            if "hostPath" in vol:
                findings.append(Finding(
                    "high", str(path), "K8S-SEC-004",
                    f"{kind}/{name} uses hostPath volume: {vol.get('hostPath')}",
                    "Avoid hostPath volumes; prefer PVCs or other remote storage, and restrict hostPath usage via policies."
                ))

        # Service checks
        if kind == "Service":
            svc_type = spec.get("type", "ClusterIP")
            if svc_type in {"NodePort", "LoadBalancer"}:
                lb_ranges = spec.get("loadBalancerSourceRanges") or []
                if not lb_ranges:
                    findings.append(Finding(
                        "high", str(path), "K8S-SVC-001",
                        f"Service/{name} exposes type {svc_type} without loadBalancerSourceRanges.",
                        "Restrict load balancer or nodeport exposure to approved CIDR ranges when exposing services externally."
                    ))

    return findings


def scan_dockerfile(path: Path, text: str) -> List[Finding]:
    findings = []
    stage, anchor, user, users = None, None, None, {}
    for line, raw in enumerate(text.splitlines(), 1):
        match = re.match(r"^\s*(FROM|USER)\s+(.+?)\s*$", raw, re.IGNORECASE)
        if not match:
            continue
        instruction, value = match[1].upper(), match[2]
        if instruction == "FROM":
            if stage is not None:
                users[stage] = user
            parts = value.split()
            base = next((part for part in parts if not part.startswith("--")), "")
            stage = parts[-1] if len(parts) >= 3 and parts[-2].upper() == "AS" else f"stage-{line}"
            user, anchor = users.get(base), line
            if base.endswith(":latest"):
                findings.append(Finding(
                    "high", path.as_posix(), "DOCKER-IMG-001", "Dockerfile uses latest base image tag.",
                    "Pin this FROM image to a reviewed version or digest.", line, stage, "FROM image uses :latest",
                ))
        elif instruction == "USER":
            user, anchor = value, line
    if user is None or user.split(":")[0] in {"root", "0"} or "$" in user:
        message = "Final stage does not establish a static non-root USER; base-image defaults are not inspected."
        findings.append(Finding(
            "medium", path.as_posix(), "DOCKER-SEC-001", message,
            "Create a non-root user and set USER in the final stage before starting the application.",
            anchor, stage, message,
        ))
    return findings

def ai_style_summary(findings: List[Finding]) -> str:
    if not findings:
        return "No findings from the implemented static checks. This does not prove the project is secure."
    critical = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    return (
        f"The scan found {critical} critical, {high} high, and {medium} medium findings. "
        "Prioritize internet-exposed access, privileged containers, hardcoded secrets, public storage, and missing resource controls before production deployment."
    )


def write_report(findings: List[Finding], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# AI DevSecOps Scan Report",
        "",
        "## Executive Summary",
        "",
        ai_style_summary(findings),
        "",
        LIMITATIONS,
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings detected. ✅")
    else:
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER[x.severity], reverse=True):
            lines += [
                f"### {f.severity.upper()} — {f.rule}",
                "",
                f"**File:** `{f.file}`",
                f"**Line:** {f.line if f.line is not None else 'unavailable'}",
                f"**Resource:** `{f.resource or 'unavailable'}`",
                f"**Evidence:** {f.evidence or f.message}",
                "",
                f"**Issue:** {f.message}",
                "",
                f"**Recommended Fix:** {f.recommendation}",
                "",
            ]
    output.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="AI-style DevSecOps scanner")
    parser.add_argument("--target", default=".", help="Directory to scan")
    parser.add_argument("--output", default="reports/devsecops-report.md", help="Report output path")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None)
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    try:
        files = read_project(target)
        findings = scan_files(files)
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(2, f"Scan incomplete: {type(error).__name__}. Check file access, syntax, encoding and size limits.\n")
    output = Path(args.output)
    if args.format == "json":
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({"scanner": "builtin-heuristics", "files_scanned": sorted(files),
                                      "findings": [asdict(f) for f in findings], "limitations": LIMITATIONS}, indent=2),
                          encoding="utf-8")
    else:
        write_report(findings, output)
    print(f"Scanned {len(files)} supported files relative to {target}")
    print(ai_style_summary(findings))
    print(f"Report written to {args.output}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            raise SystemExit(1)

if __name__ == "__main__":
    main()
