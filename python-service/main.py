"""
Microserviço de scraping para o pipeline de OSINT.

Responsabilidade única: receber uma URL + modo de fetch, usar o Scrapling
pra buscar o conteúdo (com bypass de anti-bot quando necessário) e devolver
HTML/texto bruto em JSON. Toda a lógica de orquestração, dedup e correlação
fica no lado Go — esse serviço não decide nada, só busca e devolve dados.
"""

from enum import Enum
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from scrapling.fetchers import Fetcher, StealthyFetcher

# O nome da classe de fetcher "dinâmico" (browser completo) mudou entre
# versões do Scrapling (era PlayWrightFetcher em algumas, DynamicFetcher em
# outras). Tenta os nomes conhecidos e cai pro StealthyFetcher se nenhum
# existir -- assim o serviço nunca quebra por causa dessa diferença de API.
try:
    from scrapling.fetchers import DynamicFetcher
except ImportError:
    try:
        from scrapling.fetchers import PlayWrightFetcher as DynamicFetcher
    except ImportError:
        DynamicFetcher = StealthyFetcher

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
        page = _fetch(req)
    except Exception as exc:
        # Não derruba o serviço por causa de um alvo problemático -- devolve
        # erro estruturado pro orquestrador Go decidir o que fazer (retry,
        # marcar fonte como indisponível, etc.)
        raise HTTPException(status_code=502, detail=f"fetch failed: {exc}")

    result = ScrapeResponse(
        url=req.url,
        status=page.status,
        mode=req.mode,
    )

    if req.css_selector:
        result.matched_elements = page.css(req.css_selector).getall()
    else:
        result.html = page.body

    return result


def _fetch(req: ScrapeRequest):
    """Despacha pro fetcher certo conforme o modo pedido."""
    if req.mode == FetchMode.FAST:
        return Fetcher.get(
            req.url,
            stealthy_headers=True,
            timeout=req.timeout_seconds,
        )

    if req.mode == FetchMode.STEALTHY:
        return StealthyFetcher.fetch(
            req.url,
            headless=True,
            network_idle=True,
            block_images=True,
            disable_ads=True,
            timeout=req.timeout_seconds * 1000,
        )

    if req.mode == FetchMode.DYNAMIC:
        return DynamicFetcher.fetch(
            req.url,
            headless=True,
            network_idle=True,
            block_images=True,
            timeout=req.timeout_seconds * 1000,
        )

    raise ValueError(f"modo de fetch desconhecido: {req.mode}")
