"""Validação de destinos e limites do scraper sem dependências externas."""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable
from urllib.parse import urlsplit


class UnsafeTarget(ValueError):
    """A URL não pertence aos destinos públicos autorizados."""


class ResponseTooLarge(RuntimeError):
    """A fonte ultrapassou o limite de resposta do serviço."""


def validate_public_target(
    raw_url: str,
    allowed_hosts: frozenset[str],
    resolver: Callable[..., list] = socket.getaddrinfo,
) -> None:
    parsed = urlsplit(raw_url)
    if parsed.scheme not in {"http", "https"}:
        raise UnsafeTarget("somente URLs HTTP ou HTTPS são permitidas")
    if parsed.username or parsed.password:
        raise UnsafeTarget("credenciais na URL não são permitidas")
    if not parsed.hostname:
        raise UnsafeTarget("hostname ausente")

    hostname = parsed.hostname.rstrip(".").lower()
    if not allowed_hosts:
        raise UnsafeTarget("nenhum destino foi autorizado")
    if not any(hostname == allowed or hostname.endswith("." + allowed) for allowed in allowed_hosts):
        raise UnsafeTarget("destino fora da allowlist")

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeTarget("porta inválida") from exc

    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [literal]
    except ValueError:
        try:
            answers = resolver(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UnsafeTarget("não foi possível resolver o destino") from exc
        addresses = []
        for answer in answers:
            try:
                addresses.append(ipaddress.ip_address(answer[4][0]))
            except (ValueError, IndexError):
                continue

    if not addresses:
        raise UnsafeTarget("destino sem endereço IP válido")
    if any(not address.is_global for address in addresses):
        raise UnsafeTarget("endereços privados, locais ou reservados são bloqueados")


def read_limited(chunks: Iterable[bytes], limit: int) -> bytes:
    data = bytearray()
    for chunk in chunks:
        if len(data) + len(chunk) > limit:
            raise ResponseTooLarge("resposta da fonte excede 2 MB")
        data.extend(chunk)
    return bytes(data)
