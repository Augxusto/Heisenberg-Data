"""
Microserviço HTTP para o pipeline de OSINT.

Responsabilidade única: receber uma URL + modo de fetch, buscar o conteúdo
com headers de navegador e devolver
HTML/texto bruto em JSON. Toda a lógica de orquestração, dedup e correlação
fica no lado Go — esse serviço não decide nada, só busca e devolve dados.
"""

from enum import Enum
from typing import Optional

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="osint-scraper", version="0.1.0")


class FetchMode(str, Enum):
    """
    Qual fetcher usar. Escolha isso no lado Go, por fonte:
    - fast: sites sem proteção, resposta rápida (HTTP puro)
    - stealthy: sites com Cloudflare/anti-bot básico
    - dynamic: sites que dependem de JS pra renderizar conteúdo (browser completo)
    """
    FAST = "fast"
    STEALTHY = "stealthy"
    DYNAMIC = "dynamic"


class ScrapeRequest(BaseModel):
    url: str
    mode: FetchMode = FetchMode.FAST
    css_selector: Optional[str] = Field(
        default=None,
        description="Se informado, retorna só os elementos que baterem com esse seletor CSS, "
                    "em vez do HTML inteiro.",
    )
    timeout_seconds: int = 30


class ScrapeResponse(BaseModel):
    url: str
    status: int
    mode: FetchMode
    html: Optional[str] = None
    matched_elements: Optional[list[str]] = None
    error: Optional[str] = None


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/scrape", response_model=ScrapeResponse)
def scrape(req: ScrapeRequest):
    try:
        response = _fetch(req)
    except Exception as exc:
        # Não derruba o serviço por causa de um alvo problemático -- devolve
        # erro estruturado pro orquestrador Go decidir o que fazer (retry,
        # marcar fonte como indisponível, etc.)
        raise HTTPException(status_code=502, detail=f"fetch failed: {exc}")

    result = ScrapeResponse(
        url=req.url,
        status=response.status_code,
        mode=req.mode,
    )

    if req.css_selector:
        document = BeautifulSoup(response.text, "html.parser")
        result.matched_elements = [str(element) for element in document.select(req.css_selector)[:100]]
    else:
        result.html = response.text[:2_000_000]

    return result


def _fetch(req: ScrapeRequest):
    """Busca por HTTP; os modos são mantidos por compatibilidade da API."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.7",
    }
    with httpx.Client(follow_redirects=True, timeout=req.timeout_seconds, headers=headers) as client:
        return client.get(req.url)
