"""Registro de checagens.

Cada checagem é uma função decorada com @check que recebe um Ctx e gera
tuplas (Status, recurso, detalhe). O motor transforma isso em Findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from ..models import CheckMeta, Severity, Status

REGISTRY: dict = {}


@dataclass
class Check:
    meta: CheckMeta
    fn: object


def check(*, id, service, title, severity, scope="regional", requires=(), risk="", remediation="",
          compliance=None):
    def deco(fn):
        if id in REGISTRY:
            raise ValueError(f"checagem duplicada: {id}")
        REGISTRY[id] = Check(CheckMeta(id=id, service=service, title=title, severity=Severity(severity),
                                       scope=scope, requires=tuple(requires), risk=risk,
                                       remediation=remediation, compliance=compliance or {}), fn)
        return fn
    return deco


def ref(cis=None, hub=None) -> dict:
    out = {}
    if cis:
        out["CIS AWS v5.0.0"] = cis
    if hub:
        out["AWS Security Hub"] = hub
    return out


def ok(resource, detail=""):
    return Status.PASS, resource, detail


def fail(resource, detail=""):
    return Status.FAIL, resource, detail


def err(resource, detail=""):
    return Status.ERROR, resource, detail


@dataclass
class Ctx:
    inventory: dict
    region: str            # região avaliada ou "global"

    @property
    def g(self) -> dict:
        return self.inventory["global"]

    @property
    def r(self) -> dict:
        return self.inventory["regional"].get(self.region, {})

    @property
    def now(self) -> datetime:
        return datetime.fromisoformat(self.inventory["collected_at"])

    def all_regions(self, service: str):
        for region, data in self.inventory["regional"].items():
            if service in data:
                yield region, data[service]


def load_all():
    """Importa os módulos de checagem para preencher o REGISTRY."""
    from . import cloudtrail, ec2, iam, other, rds, s3  # noqa: F401
    return REGISTRY


def as_utc(value):
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
