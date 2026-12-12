"""Utilidades de coleta: paginação, chamadas tolerantes a erro e normalização."""

from __future__ import annotations

import json
from urllib.parse import unquote

from botocore.exceptions import ClientError


def paginate(client, method: str, key: str, **kwargs) -> list:
    if client.can_paginate(method):
        items = []
        for page in client.get_paginator(method).paginate(**kwargs):
            items.extend(page.get(key, []))
        return items
    return getattr(client, method)(**kwargs).get(key, [])


def safe(fn, *, none_on: tuple = (), **kwargs):
    """Chama fn(**kwargs).

    Devolve None quando o erro significa "não configurado" (none_on) e
    {"_error": código} para outros erros, para a checagem marcar ERROR.
    """
    try:
        return fn(**kwargs)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in none_on:
            return None
        return {"_error": code}


def is_error(value) -> bool:
    return isinstance(value, dict) and "_error" in value


def policy_doc(doc):
    """Documentos de política podem vir como dict ou string URL-encoded."""
    if isinstance(doc, str):
        return json.loads(unquote(doc))
    return doc


def normalize(obj):
    """Converte datetimes e afins em texto para o inventário ser JSON puro."""
    return json.loads(json.dumps(obj, default=str))
