"""Tipos centrais: severidade, status, metadados de checagem, finding e resultado."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return ["critical", "high", "medium", "low"].index(self.value)


class Status(str, Enum):
    PASS = "PASS"      # recurso conforme
    FAIL = "FAIL"      # recurso fora da regra
    ERROR = "ERROR"    # não foi possível avaliar (permissão, API indisponível)
    MUTED = "MUTED"    # FAIL aceito no arquivo de exceções


@dataclass(frozen=True)
class CheckMeta:
    id: str
    service: str
    title: str
    severity: Severity
    scope: str                      # "global" ou "regional"
    requires: tuple                 # serviços do inventário que a checagem lê
    risk: str
    remediation: str
    compliance: dict = field(default_factory=dict)   # {"CIS AWS v5.0.0": "1.4", "AWS Security Hub": "IAM.9"}


@dataclass
class Finding:
    check_id: str
    status: Status
    severity: Severity
    service: str
    title: str
    account_id: str
    region: str
    resource_id: str
    detail: str
    risk: str
    remediation: str
    compliance: dict
    muted_reason: str | None = None
    attack: list = field(default_factory=list)   # técnicas MITRE ATT&CK que a falha facilita

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d["status"], d["severity"] = Status(d["status"]), Severity(d["severity"])
        return cls(**d)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanResult:
    account_id: str
    regions: list
    started_at: str
    finished_at: str
    findings: list
    collection_errors: list
    skipped_regions: list = field(default_factory=list)   # regiões sem recursos, não avaliadas
    home_region: str | None = None                        # região principal (sempre avaliada com only_used)

    def summary(self) -> dict:
        by_status = {s.value: 0 for s in Status}
        fail_by_sev = {s.value: 0 for s in Severity}
        by_service: dict = {}
        for f in self.findings:
            by_status[f.status.value] += 1
            svc = by_service.setdefault(f.service, {"PASS": 0, "FAIL": 0})
            if f.status in (Status.PASS, Status.FAIL):
                svc[f.status.value] += 1
            if f.status == Status.FAIL:
                fail_by_sev[f.severity.value] += 1
        evaluated = by_status["PASS"] + by_status["FAIL"]
        score = round(100 * by_status["PASS"] / evaluated, 1) if evaluated else None
        return {
            "score": score,
            "by_status": by_status,
            "fail_by_severity": fail_by_sev,
            "by_service": dict(sorted(by_service.items())),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        return cls(account_id=d["account_id"], regions=d["regions"], started_at=d["started_at"],
                   finished_at=d["finished_at"], findings=[Finding.from_dict(f) for f in d["findings"]],
                   collection_errors=d.get("collection_errors", []),
                   skipped_regions=d.get("skipped_regions", []), home_region=d.get("home_region"))

    def to_dict(self) -> dict:
        return {
            "account_id": self.account_id,
            "regions": self.regions,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary(),
            "collection_errors": self.collection_errors,
            "skipped_regions": self.skipped_regions,
            "home_region": self.home_region,
            "findings": [f.to_dict() for f in self.findings],
        }
