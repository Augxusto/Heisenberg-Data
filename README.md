# Heisenberg Data

Heisenberg Data é um projeto pessoal de OSINT para consultar fontes públicas, normalizar resultados e apresentar evidências de forma auditável. O sistema possui buscas por username e domínio e um MVP de busca por nome com contexto para desambiguar homônimos.

> Use somente para finalidades legítimas e sobre dados que possam ser consultados legalmente. Um resultado indica uma possível correspondência, não prova que duas identidades pertencem à mesma pessoa.

## Recursos

- Busca de usernames em redes sociais, plataformas técnicas e comunidades.
- Validação de perfis para reduzir falsos positivos e páginas de erro com HTTP 200.
- Enumeração de subdomínios por Certificate Transparency (`crt.sh` e Certspotter).
- Busca de pessoas pela API oficial do GitHub.
- Descoberta web gratuita por uma instância própria do SearXNG.
- Busca de pessoas públicas no Wikidata, confirmando itens do tipo pessoa.
- Consulta opcional de exposição de emails no Have I Been Pwned por k-anonimato.
- Aba de vazamentos separada de identidade e reputação, sem armazenar credenciais.
- Contexto opcional de cidade, região, empresa e usernames conhecidos.
- Agrupamento de evidências em candidatos com score explicável e contradições.
- Resultados e progresso exibidos conforme as fontes terminam.
- Cache temporário por consulta e controle de ritmo por fonte.
- API key opcional e limite de criação de investigações por IP.

As entradas de CPF e CNPJ ainda são somente reconhecidas pela interface; não há collectors específicos para elas nesta versão. A consulta de email cobre exposição conhecida no Have I Been Pwned quando uma chave da API é configurada.

## Arquitetura

```text
Interface web
    |
    v
Orquestrador Go (:8080)
    |-- roteamento por tipo de alvo
    |-- collectors concorrentes
    |-- normalização e deduplicação
    |-- resolução de identidade e score
    |
    +--> Fontes públicas: GitHub, Wikidata, SearXNG, crt.sh, Certspotter, HIBP
    |
    +--> Serviço Python HTTP (:8000, uso interno)
```

- `go-orchestrator/`: API HTTP, jobs assíncronos, collectors e correlação.
- `python-service/`: microserviço HTTP leve baseado em FastAPI, HTTPX e Beautiful Soup.
- `index.html`, `script.js` e `style.css`: interface web estática.

## Requisitos

- Docker com Docker Compose; ou
- Go 1.22+ e Python 3.11+ para execução manual.

## Configuração

Copie `.env.example` para `.env` e ajuste os valores:

```env
API_KEY=troque-por-uma-chave-longa-e-aleatoria
GITHUB_TOKEN=
HIBP_API_KEY=
HIBP_USER_AGENT=Heisenberg-Data/1.0
CORS_ALLOW_ORIGIN=http://localhost:5500,http://127.0.0.1:5500,null
RATE_LIMIT_REQUESTS=10
RATE_LIMIT_WINDOW_SECONDS=60
```

Variáveis disponíveis:

| Variável | Obrigatória | Finalidade |
| --- | --- | --- |
| `API_KEY` | Em produção | Protege a API pelo header `X-API-Key`. |
| `GITHUB_TOKEN` | Não | Aumenta a cota da API do GitHub. |
| `HIBP_API_KEY` | Para vazamentos | Habilita a consulta de exposição de emails no Have I Been Pwned. |
| `HIBP_USER_AGENT` | Para vazamentos | Identifica corretamente esta aplicação nas chamadas ao HIBP. |
| `SEARXNG_URL` | Não | Endereço da instância SearXNG; o Docker Compose configura automaticamente. |
| `SCRAPER_SERVICE_URL` | Não | URL interna do serviço Python. |
| `CORS_ALLOW_ORIGIN` | Em produção | Lista de origens autorizadas, separadas por vírgula. Em produção, mantenha somente o domínio real. |
| `RATE_LIMIT_REQUESTS` | Não | Novas investigações permitidas por janela e IP. |
| `RATE_LIMIT_WINDOW_SECONDS` | Não | Tamanho da janela do rate limit. |
| `LISTEN_ADDR` | Não | Endereço do orquestrador; padrão `:8080`. |

Nunca coloque tokens reais no repositório ou no JavaScript do frontend.

## Executando com Docker

```bash
docker compose up --build
```

Serviços:

- Orquestrador: `http://localhost:8080`
- Saúde da API: `http://localhost:8080/health`
- Scraper: `http://localhost:8000` — deve ficar restrito à rede interna em produção.
- SearXNG: disponível apenas na rede interna do Docker; não precisa de chave nem cartão.

O frontend é estático. Durante o desenvolvimento, sirva a raiz do projeto com um servidor HTTP e abra o endereço correspondente no navegador.
Se `API_KEY` estiver configurada, a interface solicitará a chave na primeira requisição e a manterá apenas durante a sessão do navegador.

## Uso da API

### Criar uma busca por nome

```bash
curl -X POST http://localhost:8080/investigate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SUA_CHAVE" \
  -d '{
    "target": "João Augusto da Silva",
    "target_type": "name",
    "context": {
      "full_name": "João Augusto da Silva",
      "city": "São Paulo",
      "organization": "Empresa Exemplo",
      "usernames": ["joaoasilva"]
    }
  }'
```

O retorno inicial contém o identificador do job:

```json
{"job_id":"..."}
```

### Buscar username

```bash
curl -X POST http://localhost:8080/investigate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SUA_CHAVE" \
  -d '{"target":"@usuario","target_type":"username"}'
```

O formato antigo `{"target":"@usuario"}` continua funcionando; o backend infere o tipo.

### Buscar domínio

```bash
curl -X POST http://localhost:8080/investigate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SUA_CHAVE" \
  -d '{"target":"example.com","target_type":"url"}'
```

### Consultar exposição conhecida de um email

```bash
curl -X POST http://localhost:8080/investigate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SUA_CHAVE" \
  -d '{"target":"email-autorizado@example.com","target_type":"email"}'
```

A consulta usa o endpoint por faixa do HIBP: somente os seis primeiros caracteres do SHA-1 normalizado são enviados. Os resultados que não correspondem ao email consultado são descartados imediatamente. O relatório guarda apenas nomes e metadados públicos dos incidentes; senhas, hashes de senha e conteúdo vazado não são solicitados nem armazenados.

Um resultado positivo indica exposição histórica conhecida. Ele não reduz score de identidade, não representa má reputação do titular e não confirma que a senha atual esteja comprometida.

### Acompanhar progresso

```bash
curl -H "X-API-Key: SUA_CHAVE" \
  http://localhost:8080/investigate/JOB_ID/status
```

### Obter relatório final

```bash
curl -H "X-API-Key: SUA_CHAVE" \
  http://localhost:8080/investigate/JOB_ID/report
```

## Como funciona a busca por nome

1. O nome original é preservado e são geradas no máximo cinco variantes controladas.
2. Somente collectors compatíveis com pessoas são executados.
3. Cada fonte retorna evidências, e não uma conclusão de identidade.
4. URLs são canonicalizadas e evidências duplicadas são removidas.
5. Evidências são agrupadas em candidatos quando há sinais suficientes.
6. O score central considera nome, cidade, empresa, username, domínio, confiabilidade da fonte e corroboração.
7. Divergências explícitas, como uma cidade incompatível, aparecem como contradições e reduzem o score.

Scores são heurísticos. Sempre confira as URLs e os trechos apresentados antes de tirar conclusões.

## Testes

Com Go instalado:

```bash
cd go-orchestrator
go test ./...
```

O build do serviço também pode ser validado com:

```bash
docker compose build orchestrator
```

## Segurança antes de publicar

Não publique a configuração de desenvolvimento diretamente na internet. Antes de colocar o projeto em produção:

- Configure `API_KEY` e uma origem CORS específica.
- Mantenha o serviço Python inacessível pela internet; ele recebe URLs e pode se tornar um vetor de SSRF se ficar aberto.
- Coloque a aplicação atrás de HTTPS e de um proxy reverso confiável.
- Não confie indiscriminadamente em `X-Forwarded-For`; aceite-o somente do seu proxy.
- Use limites globais de concorrência, timeout e tamanho de resposta.
- Defina expiração para jobs, relatórios e dados brutos.
- Evite armazenar ou exibir dados sensíveis que não sejam necessários.
- Consulte vazamentos somente para emails próprios ou expressamente autorizados.
- Registre auditoria sem gravar tokens, documentos ou payloads completos.
- Revise robots.txt, termos de uso e a base legal aplicável antes de adicionar uma fonte.

## Limitações atuais

- O estado dos jobs e o cache ficam em memória e são perdidos ao reiniciar.
- A busca geral depende dos mecanismos públicos consultados pelo SearXNG; eles podem limitar requisições ou variar os resultados.
- Não existe autenticação por usuário, apenas uma API key compartilhada.
- O score precisa ser calibrado com um conjunto de casos reais e homônimos conhecidos.
- Algumas plataformas bloqueiam automação e podem retornar resultado `blocked` ou `unconfirmed`.
- A imagem Docker padrão usa somente HTTP, inclusive nos modos `stealthy` e `dynamic`. Sites que exigem JavaScript precisarão de um perfil separado com browser completo.

## Próximos passos

- Adicionar fontes brasileiras que forneçam acesso oficial e permitido.
- Generalizar os eventos progressivos para mostrar cada evidência no instante em que chega.
- Medir precisão, falsos positivos, cobertura, latência e custo por consulta.
- Persistir jobs com TTL e aplicar limites globais de concorrência.
- Adicionar autenticação por usuário e trilha de auditoria.
