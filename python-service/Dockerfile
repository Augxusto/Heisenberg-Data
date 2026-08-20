FROM python:3.12-slim

WORKDIR /app

# Dependências de sistema que os browsers do Scrapling (Playwright/Chrome)
# precisam pra rodar dentro do container.
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Baixa os browsers usados pelo StealthyFetcher/DynamicFetcher.
RUN scrapling install

COPY main.py .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
