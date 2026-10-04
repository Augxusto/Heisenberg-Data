"""Serviço HTTP restrito para buscar páginas usadas pelos collectors."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from security import ResponseTooLarge, UnsafeTarget, read_limited, validate_public_target


MAX_RESPONSE_BYTES = 2_000_000
MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _configured_hosts() -> frozenset[str]:
    raw = os.getenv("SCRAPER_ALLOWED_HOSTS", "")
    return frozenset(host.strip().lower().lstrip(".") for host in raw.split(",") if host.strip())


ALLOWED_HOSTS = _configured_hosts()
app = FastAPI(title="osint-scraper", version="0.2.0")


class FetchMode(str, Enum):
    """Os modos avançados ainda usam HTTP puro e são mantidos por compatibilidade."""

    FAST = "fast"
    STEALTHY = "stealthy"
    DYNAMIC = "dynamic"


class ScrapeRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    mode: FetchMode = FetchMode.FAST
    css_selector: Optional[str] = Field(default=None, max_length=500)
    timeout_seconds: int = Field(default=30, ge=1, le=45)


class ScrapeResponse(BaseModel):
    url: str
    status: int
    mode: FetchMode
    html: Optional[str] = None
    matched_elements: Optional[list[str]] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class FetchResult:
    url: str
    status_code: int
    text: str


@app.get("/health")
async def health():
    return {"status": "ok", "allowed_hosts": len(ALLOWED_HOSTS)}


@app.post("/scrape", response_model=ScrapeResponse)
def scrape(req: ScrapeRequest):
    try:
        response = _fetch(req)
    except UnsafeTarget as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ResponseTooLarge as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="fetch failed") from exc

    result = ScrapeResponse(url=response.url, status=response.status_code, mode=req.mode)
    if req.css_selector:
        document = BeautifulSoup(response.text, "html.parser")
        result.matched_elements = [str(element) for element in document.select(req.css_selector)[:100]]
    else:
        result.html = response.text
    return result


def _fetch(req: ScrapeRequest) -> FetchResult:
    """Busca uma URL pública autorizada e revalida cada redirecionamento."""

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.7",
    }
    current_url = req.url
    with httpx.Client(follow_redirects=False, timeout=req.timeout_seconds, headers=headers) as client:
        for redirect_count in range(MAX_REDIRECTS + 1):
            validate_public_target(current_url, ALLOWED_HOSTS)
            with client.stream("GET", current_url) as response:
                if response.status_code in REDIRECT_STATUSES:
                    location = response.headers.get("location")
                    if not location:
                        return FetchResult(str(response.url), response.status_code, "")
                    if redirect_count == MAX_REDIRECTS:
                        raise UnsafeTarget("limite de redirecionamentos excedido")
                    current_url = urljoin(str(response.url), location)
                    continue

                content = read_limited(response.iter_bytes(), MAX_RESPONSE_BYTES)
                encoding = response.encoding or "utf-8"
                return FetchResult(
                    url=str(response.url),
                    status_code=response.status_code,
                    text=content.decode(encoding, errors="replace"),
                )
    raise UnsafeTarget("redirecionamento inválido")
