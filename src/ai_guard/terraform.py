"""Bounded static Terraform checks. This is a token reader, not an HCL evaluator."""

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass
class Token:
    value: str
    start: int
    kind: str = "symbol"


def tokens(text):
    result = []
    i = 0
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        if text.startswith(("//", "#"), i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end + 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("Unterminated Terraform comment")
            i = end + 2
            continue
        heredoc = re.match(r'<<-?([A-Za-z_][\w]*)[^\S\n]*\r?\n', text[i:])
        if heredoc:
            begin = i + heredoc.end()
            end = re.search(r'(?m)^[ \t]*' + re.escape(heredoc[1]) + r'[ \t]*\r?$', text[begin:])
            if end is None:
                raise ValueError("Unterminated Terraform heredoc")
            result.append(Token(text[begin:begin + end.start()], begin, "heredoc"))
            i = begin + end.end()
            continue
        if text[i] == '"':
            match = re.match(r'"(?:[^"\\]|\\.)*"', text[i:])
            if not match:
                raise ValueError("Unterminated Terraform string")
            raw = match[0]
            try:
                value = json.loads(raw)
            except ValueError:
                value = raw[1:-1]
            result.append(Token(value, i, "string"))
            i += len(raw)
            continue
        match = re.match(r'[A-Za-z_][\w-]*|\d+', text[i:])
        if match:
            result.append(Token(match[0], i, "word"))
            i += match.end()
        else:
            result.append(Token(text[i], i))
            i += 1
    return result


def pairs(items):
    stack, matches = [], {}
    for i, item in enumerate(items):
        if item.kind != "symbol":
            continue
        if item.value in {"{", "[", "("}:
            stack.append(i)
        elif item.value in {"}", "]", ")"}:
            if not stack or items[stack[-1]].value != {"}": "{", "]": "[", ")": "("}[item.value]:
                raise ValueError("Unbalanced Terraform delimiters")
            matches[stack.pop()] = i
    if stack:
        raise ValueError("Unbalanced Terraform delimiters")
    return matches


def attributes(items):
    """Return direct attributes only; skip nested blocks and object expressions."""
    matches = pairs(items)
    starts, i = [], 0
    while i < len(items):
        if i + 1 < len(items) and items[i].kind in {"word", "string"} and items[i + 1].value in {"=", ":"}:
            starts.append(i)
        i = matches[i] + 1 if i in matches else i + 1
    result = {}
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(items)
        value = items[start + 2:end]
        while value and value[-1].value == ",":
            value = value[:-1]
        # Nested blocks following an attribute are not part of its expression.
        for j in range(len(value) - 1):
            if value[j].kind == "word" and value[j + 1].value == "{" and j > 0:
                value = value[:j]
                break
        result[items[start].value] = (items[start], value)
    return result


def literal(attr):
    if attr is None or len(attr[1]) != 1:
        return None
    value = attr[1][0]
    if value.kind in {"string", "heredoc"}:
        return None if "${" in value.value or "%{" in value.value else value.value
    if value.kind == "word" and value.value in {"true", "false"}:
        return value.value == "true"
    if value.kind == "word" and value.value.isdigit():
        return int(value.value)
    return None


@dataclass
class Resource:
    file: str
    text: str
    type: str
    name: str
    start: int
    body: list[Token]

    @property
    def address(self):
        return f"{self.type}.{self.name}"

    @property
    def attrs(self):
        return attributes(self.body)


def resources(file, text):
    items = tokens(text)
    matches = pairs(items)
    result, i = [], 0
    while i < len(items):
        if (items[i].value == "resource" and items[i].kind == "word" and i + 3 < len(items)
                and items[i + 1].kind == items[i + 2].kind == "string" and items[i + 3].value == "{"):
            end = matches[i + 3]
            result.append(Resource(file, text, items[i + 1].value, items[i + 2].value,
                                   items[i].start, items[i + 4:end]))
            i = end + 1
        else:
            i = matches[i] + 1 if i in matches else i + 1
    return result


FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
BLOCK_FIX = "Set block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets to true."


def scan_terraform_files(files):
    from src.ai_guard.scan import Finding

    all_resources = [r for file, text in sorted(files.items()) for r in resources(file, text)]
    findings = []

    def emit(r, rule, severity, message, fix, attr=None, evidence=None):
        start = attr[0].start if attr else r.start
        findings.append(Finding(severity, r.file, rule, message, fix,
                                line=r.text.count("\n", 0, start) + 1, resource=r.address,
                                evidence=evidence or message))

    for r in all_resources:
        a = r.attrs
        if r.type == "aws_s3_bucket":
            related = []
            uncertain = False
            for block in all_resources:
                if block.type != "aws_s3_bucket_public_access_block" or PurePosixPath(block.file).parent != PurePosixPath(r.file).parent:
                    continue
                b = block.attrs
                ref = b.get("bucket")
                expression = "".join(t.value for t in ref[1]) if ref else ""
                direct = expression in {r.address + ".id", r.address + ".bucket"} and ref and ref[1][0].kind == "word"
                name = literal(a.get("bucket"))
                by_name = isinstance(name, str) and literal(ref) == name
                if direct or by_name:
                    # Do not infer instance coverage or provider/account equivalence.
                    dynamic = any(k in a or k in b for k in ("count", "for_each"))
                    def provider(attrs):
                        return "".join(t.value for t in attrs.get("provider", (None, []))[1])
                    if dynamic or provider(a) != provider(b):
                        uncertain = True
                    else:
                        related.append(block)
                elif ref and literal(ref) is None and not re.fullmatch(r'aws_s3_bucket\.[\w-]+\.(id|bucket)', expression):
                    uncertain = True
            if not related:
                message = ("Bucket-level public access block association is unresolved in the scanned module."
                           if uncertain else "Missing bucket-level public access block for this resource in the scanned module.")
                emit(r, "TF-AWS-S3-001", "medium" if uncertain else "high", message,
                     f"Add or verify aws_s3_bucket_public_access_block with bucket = {r.address}.id. " + BLOCK_FIX,
                     evidence=f"{r.address}: " + message + " This does not establish live public exposure.")
        if r.type == "aws_s3_bucket_public_access_block":
            for flag in FLAGS:
                value = literal(a.get(flag))
                if value is not True:
                    state = "missing" if flag not in a else "false" if value is False else "unresolved"
                    emit(r, "TF-AWS-S3-BLOCK-001", "medium" if state == "unresolved" else "high",
                         f"Public access block setting {flag} is {state}.",
                         f"Set {flag} = true on {r.address}; verify all four public access block settings.",
                         a.get(flag), f"{flag}: {state}")
        if r.type in {"aws_s3_bucket", "aws_s3_bucket_acl"} and literal(a.get("acl")) in {"public-read", "public-read-write", "authenticated-read"}:
            emit(r, "TF-AWS-S3-ACL-001", "high", "Broadly accessible S3 ACL configured; effective access is not evaluated.",
                 "Set acl = \"private\", remove public grants, and enable all S3 public access blocks.",
                 a["acl"], 'acl = ' + json.dumps(literal(a["acl"])))
        if r.type == "aws_cloudtrail" and literal(a.get("enable_logging")) is False:
            emit(r, "TF-AWS-LOG-001", "high", "CloudTrail logging explicitly disabled.",
                 "Set enable_logging = true and verify trail delivery and alerts.", a["enable_logging"], "enable_logging = false")
        if r.type == "aws_iam_access_key":
            emit(r, "IAM-KEY-001", "critical", "Long-lived IAM access key resource detected.",
                 "Replace the access key with an IAM role and short-lived credentials; revoke existing keys after migration.")
        if r.type.startswith("aws_iam_") and literal(a.get("policy_arn")) == "arn:aws:iam::aws:policy/AdministratorAccess":
            emit(r, "IAM-ADMIN-001", "high", "AdministratorAccess policy attached.",
                 "Replace AdministratorAccess with a policy scoped to required actions and resources.", a["policy_arn"])
        for key, attr in a.items():
            if "password" in key.lower() and isinstance(literal(attr), str) and literal(attr):
                emit(r, "SECRET-001", "critical", "Possible hardcoded password in Terraform.",
                     "Rotate the password, remove the literal from source/history, and reference a secret manager.",
                     attr, f"{key} = [REDACTED]")
        instance = literal(a.get("instance_type"))
        if r.type == "aws_instance" and isinstance(instance, str) and re.match(r'(p\d|g\d|trn|inf)', instance):
            emit(r, "COST-GPU-001", "medium", "GPU/accelerator instance configured.",
                 "Tag the instance, monitor utilization, and schedule shutdown or autoscaling.", a["instance_type"])
        # Inspect each ingress block independently; never join ports and CIDRs across rules.
        network_bodies = []
        if r.type == "aws_security_group":
            matches = pairs(r.body)
            for i, item in enumerate(r.body[:-1]):
                if item.kind == "word" and item.value == "ingress" and r.body[i + 1].value == "{":
                    network_bodies.append(r.body[i + 2:matches[i + 1]])
        elif r.type == "aws_security_group_rule" and literal(a.get("type")) == "ingress":
            network_bodies.append(r.body)
        elif r.type == "aws_vpc_security_group_ingress_rule":
            network_bodies.append(r.body)
        for body in network_bodies:
            attrs = attributes(body)
            low, high = literal(attrs.get("from_port")), literal(attrs.get("to_port"))
            protocol = literal(attrs.get("protocol")) if "protocol" in attrs else literal(attrs.get("ip_protocol"))
            admin = protocol in {"-1", -1} or (protocol in {"tcp", "6", 6} and type(low) is int and type(high) is int
                                                         and any(low <= port <= high for port in (22, 3389)))
            for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
                attr = attrs.get(key)
                if admin and attr and any(t.kind == "string" and t.value in {"0.0.0.0/0", "::/0"} for t in attr[1]):
                    emit(r, "TF-NET-001", "critical", "Ingress rule permits internet access to SSH/RDP or all protocols.",
                         "Restrict this ingress rule to approved VPN or bastion CIDRs; remove public IPv4 and IPv6 ranges.",
                         attr, "Internet-wide CIDR and administrative port range in the same ingress rule.")
        # Parse only literal JSON policies or jsonencode object tokens; unknown expressions stay unknown.
        policy = a.get("policy")
        if policy and (r.type.startswith("aws_iam_") or r.type == "aws_s3_bucket_policy"):
            policy_tokens = policy[1]
            policy_value = literal(policy)
            if isinstance(policy_value, str):
                try:
                    json.loads(policy_value)
                    policy_tokens = tokens(policy_value)
                except ValueError:
                    policy_tokens = []
            elif not (policy_tokens and policy_tokens[0].value == "jsonencode"):
                policy_tokens = []
            for start, end in pairs(policy_tokens).items():
                if policy_tokens[start].value != "{":
                    continue
                statement = attributes(policy_tokens[start + 1:end])
                if literal(statement.get("Effect")) != "Allow":
                    continue
                def wildcard(key):
                    return any(t.kind == "string" and t.value == "*" for t in statement.get(key, (None, []))[1])
                if wildcard("Action") and wildcard("Resource"):
                    emit(r, "IAM-WILD-001", "critical", "Allow statement contains wildcard Action and Resource.",
                         "Replace wildcard actions and resources in this statement with the required operations and ARNs.",
                         policy, "Allow statement: Action includes '*'; Resource includes '*'.")
                if r.type == "aws_s3_bucket_policy" and wildcard("Principal"):
                    conditional = "Condition" in statement
                    emit(r, "TF-AWS-S3-POL-001", "medium" if conditional else "high",
                         "S3 Allow statement has a wildcard principal" + ("; conditions require review." if conditional else "."),
                         "Restrict this statement to intended principals; review conditions and enable S3 Block Public Access.",
                         policy, "Allow statement: Principal includes '*'. Effective public access is not evaluated.")
    return findings
