"""Coletores: transformam as APIs da AWS num inventário JSON."""

from . import iam, s3
from .regional import REGIONAL

GLOBAL = {"iam": iam.collect, "s3": s3.collect}

__all__ = ["GLOBAL", "REGIONAL"]
