"""Source scans and ingestion of normalized, caller-supplied scanner results."""

from dataclasses import asdict
from pathlib import Path, PurePosixPath
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator

from src.ai_guard.scan import LIMITATIONS, linked, read_project, scan_files


class SourceFile(BaseModel):
    path: str = Field(min_length=1, max_length=512)
    content: str = Field(max_length=100_000)

    @field_validator("path")
    @classmethod
    def relative_path(cls, value: str) -> str:
        value = value.replace("\\", "/")
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or ":" in value or not path.name:
            raise ValueError("Use a repository-relative path")
        if path.suffix not in {".tf", ".yaml", ".yml"} and path.name != "Dockerfile":
            raise ValueError("Supported files: Terraform, Kubernetes YAML, Dockerfile")
        return path.as_posix()


class ScanRequest(BaseModel):
    files: list[SourceFile] = Field(min_length=1, max_length=50)


class LocatedFinding(BaseModel):
    rule: str = Field(min_length=1, max_length=200)
    severity: Literal["low", "medium", "high", "critical"]
    message: str = Field(min_length=1, max_length=2000)
    file: str | None = Field(default=None, min_length=1, max_length=512)
    line: int | None = Field(default=None, ge=1)
    resource: str | None = Field(default=None, min_length=1, max_length=1024)
    evidence: str = Field(min_length=1, max_length=4000)
    recommendation: str = Field(min_length=1, max_length=4000)

    @model_validator(mode="after")
    def location_required(self):
        if not (self.file and self.file.strip()) and not (self.resource and self.resource.strip()):
            raise ValueError("A source file or cloud resource is required")
        if self.line is not None and not self.file:
            raise ValueError("A line requires a source file")
        return self


class ScannerResults(BaseModel):
    scanner: str = Field(min_length=1, max_length=200)
    findings: list[LocatedFinding] = Field(max_length=200)


class ScanResponse(BaseModel):
    scanner: str
    findings: list[LocatedFinding]
    limitations: str
    files_scanned: list[str] = Field(default_factory=list)


def result_for_files(files: dict[str, str]) -> ScanResponse:
    try:
        findings = scan_files(files)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid source syntax or structure") from None
    return ScanResponse(
        scanner="builtin-heuristics",
        findings=[LocatedFinding(**asdict(f)) for f in findings],
        files_scanned=sorted(files), limitations=LIMITATIONS,
    )


def scan_sources(request: ScanRequest) -> ScanResponse:
    files = {source.path: source.content for source in request.files}
    if len(files) != len(request.files):
        raise HTTPException(400, "Duplicate source paths")
    return result_for_files(files)


class ProjectRequest(BaseModel):
    path: str = Field(default=".", min_length=1, max_length=512)


def project_scanner(configured_root: str | None):
    # Capture configuration at app creation; never take an arbitrary server root from a request.
    root = Path(configured_root).resolve() if configured_root else None

    def scan_project(request: ProjectRequest) -> ScanResponse:
        if root is None:
            raise HTTPException(403, "Project scanning is disabled; configure SCAN_ROOT on the server")
        relative = PurePosixPath(request.path.replace("\\", "/"))
        if relative.is_absolute() or ".." in relative.parts or ":" in str(relative):
            raise HTTPException(400, "Use a path relative to SCAN_ROOT")
        target = root
        for part in relative.parts:
            target = target / part
            if linked(target):
                raise HTTPException(400, "Linked project directories are not supported")
        if not target.resolve().is_relative_to(root):
            raise HTTPException(400, "Project must be inside SCAN_ROOT")
        try:
            files = read_project(target)
        except (OSError, ValueError):
            raise HTTPException(400, "Project cannot be read or exceeds scan limits") from None
        return result_for_files(files)

    return scan_project


def ingest_results(request: ScannerResults) -> ScanResponse:
    return ScanResponse(
        scanner=request.scanner, findings=request.findings,
        limitations="Caller-supplied scanner results; locations and evidence have not been independently verified. "
        "Submit redacted evidence only.",
    )
