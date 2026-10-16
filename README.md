<p align="center">
  <img src="assets/favicon.svg" alt="Logo do Heisenberg Data" width="128">
</p>

<h1 align="center">Heisenberg Data</h1>

Heisenberg Data é uma plataforma pessoal de OSINT para consultar fontes públicas, preservar a origem de cada evidência e apresentar possíveis correspondências sem tratá-las como prova automática de identidade.

> Use somente para finalidades legítimas, com autorização quando necessária e respeitando a legislação, os termos das fontes e os direitos dos titulares. Um resultado indica uma possível correspondência e sempre deve ser revisado por uma pessoa.

## Estado atual

| Entrada | Implementação atual | Resultado |
| --- | --- | --- |
| `@username` ou identificador simples | Consulta concorrente em 63 plataformas públicas | Perfis confirmados, ausentes, não confirmados, bloqueados ou com erro |
| Domínio ou URL | DNS, postura de email, HTTP/TLS, arquivos históricos e documentos públicos | Dossiê técnico do domínio, site, histórico, documentos e hosts relacionados |
| Nome completo | GitHub, Wikidata e busca web pela instância própria do SearXNG | Candidatos, evidências, score explicável e contradições |
| Email | Consulta de exposição conhecida no XposedOrNot | Aba independente de vazamentos com nomes, datas e classes de dados quando disponíveis |
| CPF | Utilitário de validação matemática estritamente local e consentida | Resultado mascarado, sem consulta externa, caso local, vínculos ou enriquecimento |
| CNPJ | Validação local numérica/alfanumérica e consulta na BrasilAPI | Cadastro empresarial público e pivô controlado para domínio institucional |

## Funcionalidades implementadas

### Busca por username

- Consulta 63 plataformas em paralelo, com limite de oito requisições HTTP diretas e duas requisições pelo serviço de scraping.
- Analisa status HTTP, redirecionamentos, título, `h1` e metadados de identidade para reduzir falsos positivos.
- Reconhece páginas inexistentes, páginas de login, bloqueios, CAPTCHA e respostas inconclusivas.
- Exibe o progresso de cada plataforma enquanto a investigação ainda está em execução.
- Classifica cada tentativa como `found`, `not_found`, `unconfirmed`, `blocked` ou `error`.
- Só transforma perfis confirmados em achados do relatório.

Plataformas consultadas:

- Desenvolvimento e dados: GitHub, GitLab, Dev.to, Codeberg, Bitbucket, Docker Hub, npm, PyPI, Replit, Kaggle, Hugging Face, LeetCode, SourceForge, Launchpad, Gitee, CodePen e HackerOne.
- Redes e comunidades: Reddit, HackerNews, LinkedIn, Instagram, TikTok, X, Facebook, Threads, Snapchat, Tumblr, Telegram, VK, Quora, Twitch e Pinterest.
- Publicação e páginas pessoais: Medium, Wattpad, Hashnode, Product Hunt, About.me, Linktree, Patreon, Ko-fi e Buy Me a Coffee.
- Portfólio, vídeo e música: YouTube, Flickr, Unsplash, Behance, Dribbble, DeviantArt, ArtStation, 500px, SoundCloud, Bandcamp, Mixcloud, Last.fm e Vimeo.
- Profissional e finanças: Freelancer, Fiverr e TradingView.
- Jogos e entretenimento: Letterboxd, Steam, Chess.com, Lichess e Speedrun.com.
- Identidade: Keybase.

### Busca por domínio

- Aceita domínio nu ou URL e extrai o hostname pesquisável.
- Verifica diretamente a resolução DNS do domínio informado e registra seu CNAME público quando houver, cobrindo hospedagens com certificado curinga como Vercel e GitHub Pages (`github.io`).
- Trata o DNS como infraestrutura observada, não como prova de que o site existe: provedores com DNS curinga podem responder até para nomes sem publicação.
- Reúne A, AAAA, CNAME, MX, NS, TXT, CAA e SOA, além de DNSSEC e das políticas SPF, DMARC, MTA-STS e TLS-RPT publicadas.
- Observa o endpoint web público, status HTTP, URL final, título, gerador, cabeçalhos selecionados e certificado TLS sem executar JavaScript da página.
- Verifica a publicação de `/.well-known/security.txt`, `robots.txt` e `sitemap.xml`, exibindo apenas metadados úteis e limitados.
- Bloqueia IPs privados, loopback, link-local e CGNAT inclusive após redirecionamentos, evitando acesso à rede interna pelo coletor web.
- Organiza o resultado em abas próprias de visão geral, DNS, Web/TLS, arquivos públicos e hosts relacionados.
- Descobre o servidor RDAP autoritativo pelo bootstrap oficial da IANA e conserva somente registrar, status, datas, nameservers e estado da delegação DNSSEC; contatos pessoais são descartados.
- Liga até seis endereços públicos do domínio aos prefixos e ASNs observados pelo RIPEstat, incluindo titular técnico, registro regional e estado de anúncio.
- Preserva no caso local a cadeia `domínio → IP → prefixo → ASN`, evitando nós de infraestrutura soltos ou duplicados no grafo.
- Consulta `crt.sh` em JSON e a API pública de emissões do CertSpotter.
- Extrai nomes DNS dos certificados, inclusive valores multilinha.
- Normaliza para minúsculas e remove duplicatas.
- Mantém as duas fontes independentes para reduzir a dependência de um único serviço.
- Consulta amostras limitadas dos índices públicos da Wayback Machine e dos quatro crawls recentes do Common Crawl, sem chave ou API paga.
- Exibe primeira e última observação da amostra limitada, URLs antigas, hosts históricos e a origem de cada registro, sem confundir presença em arquivo com disponibilidade atual.
- Não transforma URLs históricas em pivôs automáticos, evitando fan-out e crescimento indevido do grafo.
- Descobre PDFs, DOCX e PPTX publicados no próprio domínio por entrada direta, `sitemap.xml` e amostra da Wayback Machine.
- Baixa no máximo oito documentos de até 8 MB, nunca executa macros ou conteúdo incorporado e descarta o arquivo após extrair metadados.
- Exibe hash SHA-256, autor/título declarados, software produtor, datas declaradas e emails, domínios e links presentes no conteúdo legível.
- Mantém explícito que autoria e datas são campos informados pelo arquivo e não comprovam autoria real.

### Busca por pessoa

- Aceita nome completo e contexto opcional de cidade, estado, país, organização, usernames, domínios e URLs conhecidas.
- Gera variantes controladas do nome, removendo acentos e partículas quando útil.
- Consulta a API oficial do GitHub e enriquece os três melhores perfis com nome, bio, localização, empresa, username e site.
- Consulta a API do Wikidata e mantém somente entidades confirmadas como seres humanos (`P31 = Q5`).
- Executa até duas consultas por pessoa na instância própria do SearXNG, com busca segura ativada.
- Canonicaliza URLs e elimina evidências duplicadas.
- Agrupa evidências por URL, username ou combinação forte de nome com cidade/organização.
- Calcula compatibilidade com a regra versionada `person-score-1.0`, usando similaridade do nome, confiabilidade da fonte, cidade, organização, username, domínio, URL conhecida e corroboração entre fontes.
- Exibe cada contribuição positiva ou negativa em “por que esta pontuação?”, incluindo a versão da regra e o motivo da avaliação final.
- Estima a raridade do username por entropia, comprimento, estrutura e quantidade de fontes observadas; o valor é apenas um prior, nunca prova de identidade.
- Aplica penalidade a nomes comuns, teto de 69% quando há uma única fonte e marca resultados próximos ou sem contexto como `indeterminado`.
- Mantém um dataset sintético em `internal/orchestrator/testdata/scoring_reference.json` para detectar regressões; alvos reais só devem ser adicionados quando próprios ou consentidos.
- Registra contradições explícitas, como localização incompatível.
- Mantém cache em memória por 20 minutos e aplica espaçamento entre chamadas externas.
- Oferece `busca direta` como padrão e `investigação guiada` como escolha explícita para nomes com pouco contexto.
- No modo guiado, organiza cidade, organização, username e domínio em facetas clicáveis, informa quantos candidatos cada valor separa e sugere a pergunta com maior poder de distinção.
- Permite entrar no modo guiado depois da busca, combinar filtros sem repetir a coleta e voltar à visualização completa.
- Registra o modo e os filtros aplicados no JSON e nos PDFs para manter a rastreabilidade da análise.

O score é heurístico e serve para ordenar candidatos. As avaliações `indeterminado`, `correspondência possível` e `correspondência sustentada` continuam exigindo revisão humana e não confirmam identidade civil.

Achados de perfil também registram correlações exatas de username entre plataformas. A relação informa as fontes independentes e o ajuste aplicado ao score, mas reutilização de username não é tratada como confirmação de identidade civil.

Quando o alvo é um username, a consulta exata ao GitHub também monta um dossiê público compacto:

- dados e datas públicas do perfil, organizações visíveis e até 20 repositórios recentes do próprio usuário;
- contagem de linguagens nos repositórios próprios da amostra, sem baixar ou executar código;
- fingerprints de chaves SSH, IDs de chaves GPG e chaves SSH de assinatura publicadas pela conta, sem persistir o material criptográfico bruto;
- estado de verificação de até cinco commits em cada um dos três repositórios próprios mais recentes e ativos;
- falhas parciais visíveis quando um endpoint atinge limite ou fica indisponível, preservando o restante do relatório.

A API pública funciona sem chave, mas tem limite baixo. Defina `GITHUB_TOKEN` para aumentar a cota. Chaves, organizações e assinaturas são sinais técnicos e não confirmam sozinhos que duas contas pertençam à mesma pessoa.

### Pacotes públicos por username

- Consulta o índice público do npm pelo mantenedor exato e valida o username retornado antes de registrar o pacote.
- Lê a página pública do usuário no PyPI para descobrir projetos e valida os metadados pelo JSON oficial de cada projeto.
- Resolve o usuário público do crates.io e lista os crates associados ao identificador exato da conta.
- Exibe pacote, versão, descrição, datas públicas e repositório declarado, sem baixar nem executar o conteúdo publicado.
- Mantém falhas do npm, PyPI e crates.io separadas: um registro indisponível não descarta resultados válidos dos outros.
- Adiciona pacotes e repositórios ao caso local, ao grafo, à comparação, à linha do tempo e aos relatórios exportáveis.
- Trata manutenção pública como vínculo com uma conta técnica; não como confirmação automática de identidade civil.

### Presença técnica no Stack Overflow

- Pesquisa o username pelo endpoint público de usuários do Stack Exchange, sem scraping e sem exigir chave paga.
- Mantém somente nome de exibição idêntico ou perfil que declare um link HTTPS para o mesmo username no GitHub, GitLab ou Codeberg.
- Classifica nome idêntico como candidato moderado e link público coincidente como sinal mais forte, sem convertê-los em confirmação de identidade.
- Exibe reputação, medalhas, data pública de criação e o motivo da correspondência.
- Preserva o candidato no caso local, grafo, comparação, linha do tempo e relatórios exportáveis.
- Aceita `STACKEXCHANGE_KEY` opcional apenas para aumentar a cota; a consulta anônima continua funcional.

### Linha do tempo pública

- Consolida datas declaradas de criação e atualização do GitHub, criação dos repositórios recentes, eventos cadastrais de domínio via RDAP, abertura e situação cadastral de CNPJ e datas públicas de incidentes de email.
- Mantém observações da Wayback Machine/Common Crawl separadas de datas de criação: primeira captura significa apenas primeira presença na amostra consultada.
- Mostra a janela de validade do certificado TLS como dado técnico, sem tratá-la como idade do domínio.
- Permite filtrar contas, domínio, eventos técnicos e incidentes, além de inverter a ordem cronológica.
- Persiste os eventos no caso local exportável. A aba `Tempo` do mapa reúne as linhas do tempo de todos os alvos adicionados ao caso.
- Inclui a mesma proveniência temporal nas exportações JSON e nos PDFs visual e técnico.

### Pesquisa de exposição de email

- Valida sintaticamente o endereço antes de iniciar o collector.
- Preserva o endereço original e gera representações separadas para exibição, transporte e comparação.
- Para Gmail e Googlemail, ignora pontos e `+tag` somente na chave de comparação, sem alterar o valor original.
- Consulta registros MX pelo resolvedor DNS do Go, reconhece `null MX` e usa o fallback padrão A/AAAA quando não existe MX explícito.
- Diferencia domínio inexistente, declaração explícita de `null MX` e falha temporária na resolução DNS.
- Classifica o domínio por lista local como provedor gratuito, descartável, relay de privacidade ou corporativo/próprio.
- Reconhece aliases `duck.com` e domínios do Firefox Relay documentados publicamente, sem tentar associá-los à identidade de destino.
- Impede pivôs pessoais para contas funcionais comuns como `admin`, `contato`, `security`, `suporte` e `vendas`.
- Sugere pivô de username para provedores gratuitos/descartáveis e pivô de domínio para endereços corporativos.
- Executa os pivôs atuais em um nível: `UsernameCollector` para username candidato ou crt.sh/CertSpotter para domínio corporativo apto a receber email por MX ou fallback A/AAAA.
- Insere alvos derivados em uma fila deduplicada, com profundidade e orçamento configuráveis por investigação.
- Mantém hipóteses de username com confiança baixa e apresenta subdomínios separadamente, sem tratá-los como confirmação de identidade.
- Exibe no resumo o domínio, o tipo de provedor e a capacidade de recebimento; mantém os detalhes técnicos em aba própria e não realiza sondagem SMTP.
- Conta a análise técnica como resultado mesmo quando não há perfil público nem exposição conhecida, sem confundir ausência de evidência com endereço inválido.
- Consulta perfis públicos do Gravatar pelo hash SHA-256 oficial e mostra nome, bio, localização, empresa e contas verificadas quando disponíveis.
- Pesquisa no GitHub perfis cujo email público corresponde exatamente ao alvo e commits públicos com `author-email:`; commits sem conta vinculada permanecem evidência de menor confiança.
- Consulta o índice exato e consentido do keys.openpgp.org e mostra nome e fingerprint sem armazenar a chave pública completa.
- Calcula separadamente a força da associação `email → conta` e da associação `conta → pessoa`; uma conta ligada ao email não confirma automaticamente a identidade civil.
- Consulta gratuitamente `GET /v1/check-email/{email}` do XposedOrNot, sem chave de API.
- Usa `GET /v1/breaches` para enriquecer os nomes encontrados com domínio, data do incidente, data de inclusão, classes de dados e indicadores de verificação.
- Mantém o catálogo público em cache por seis horas para poupar a cota gratuita.
- Detecta classes relacionadas a senhas sem solicitar ou armazenar senhas, hashes ou conteúdo vazado.
- Oculta classes adicionais quando a fonte marca um incidente como sensível.
- Mantém vazamentos em uma aba separada de identidade e reputação.
- Trata HTTP `404` como ausência de resultado e HTTP `429` como limite gratuito atingido.

O XposedOrNot recebe o email completo na URL. Use essa consulta somente para emails próprios ou expressamente autorizados. Um resultado positivo indica exposição histórica conhecida; não representa má reputação e não confirma que a senha atual ainda esteja comprometida.

### Validação de CPF

- Exige confirmação explícita de autorização na interface e na API.
- Valida formato e os dois dígitos verificadores inteiramente no backend, sem chamada de rede.
- Rejeita sequências repetidas, caracteres indevidos e dígitos verificadores incorretos.
- Mantém o número completo apenas como valor transitório durante o job e o remove antes de marcar a investigação como concluída.
- Exibe e exporta somente a forma `***.***.***-DV`.
- Trata a validação como utilitário local, fora dos casos e do grafo de vínculos.
- Não consulta situação cadastral, não identifica titulares e não oferece geração, enumeração ou enriquecimento por CPF.

### Validação de CNPJ

- Aceita CNPJs numéricos históricos e o formato alfanumérico implantado pela Receita Federal em 2026.
- Remove a máscara, converte letras para maiúsculas e preserva a representação formatada para exibição.
- Valida localmente os dois dígitos verificadores pelo módulo 11 oficial, sem consultar a rede.
- Rejeita bases repetidas, caracteres inválidos e dígitos verificadores não numéricos.
- Consulta o endpoint gratuito de CNPJ da BrasilAPI somente depois da validação local.
- Exibe razão social, nome fantasia, situação cadastral, matriz/filial, porte, natureza jurídica, capital social, endereço e CNAEs.
- Registra em cada campo cadastral a fonte, a URL consultada e o instante de observação.
- Descarta emails, telefones e identificadores pessoais de sócios retornados pela fonte.
- Quando o contato público usa domínio corporativo, conserva somente o domínio e faz um pivô único em crt.sh/CertSpotter; provedores gratuitos e descartáveis são ignorados.

### Orquestração e interface

- Jobs assíncronos com identificador UUID, timeout configurável e fila com limite global de concorrência.
- Relatórios concluídos expiram da memória após um TTL configurável de 24 horas por padrão.
- Permite excluir imediatamente uma investigação pela interface ou pela API; jobs em execução são cancelados.
- Collectors compatíveis executados concorrentemente.
- Fila de pivôs com deduplicação global no job, profundidade máxima e orçamento de alvos derivados.
- Contadores de pivôs agendados, concluídos e descartados disponíveis na API, interface e relatórios.
- Polling da interface a cada 1,5 segundo, com progresso e resultados parciais.
- Normalização, deduplicação e correlação antes do relatório final.
- Classificação formal de cada sinal como observado, verificado, corroborado, derivado ou contraditório.
- Mantém o estado da evidência separado do score numérico de confiança.
- Paginação visual em lotes para evitar renderizações excessivas.
- Layout responsivo e acessível, com abas e estados de resultado.
- API key opcional para proteger a instalação e rate limit por IP apenas na criação de investigações.
- CORS configurável e endpoint público de saúde.
- Diagnóstico por fonte observado durante as consultas, com estado `não verificada`, `confirmado`, `sem resultado`, `inconclusivo` ou `indisponível`.
- Painel expansível na Home com latência da última observação, quantidade de verificações e falhas consecutivas, sem registrar o alvo consultado.
- Matriz de cobertura por investigação, preservando quais fontes responderam, não encontraram o alvo, ficaram inconclusivas ou falharam.
- Passaporte por evidência normalizada com identificador estável, SHA-256 do fato sanitizado, origem, instante observado, validade sugerida e versões do collector e das regras.

### Relatórios exportáveis

- Gera relatórios JSON versionados e dois PDFs distintos: `visual` e `technical`.
- Exporta achados em CSV, relações em CSV compatível com fluxos tabulares/Maltego/Gephi, relatório em Markdown e bundle STIX 2.1.
- Inclui identificador, hash e validade do passaporte nas exportações CSV e no JSON técnico.
- Gera um pacote ZIP com JSON, Markdown, CSVs, STIX e `manifest.sha256` para conferência de integridade.
- Neutraliza células iniciadas por fórmulas nas exportações CSV para evitar execução acidental ao abrir em planilhas.
- O PDF visual usa linguagem simples, conclusão destacada, métricas, principais resultados e avisos essenciais para leitores não técnicos.
- O relatório técnico inclui evidências, candidatos, estado dos módulos, linha do tempo e links das fontes.
- Cada achado recebe uma faixa de confiança legível e, quando necessário, um aviso específico sobre a limitação do sinal.
- Os payloads brutos retornados pelas APIs externas não entram no arquivo exportado.
- O PDF usa cabeçalho, métricas, seções legíveis, paginação e links clicáveis para as fontes públicas.
- A interface permite escolher resumo ou relatório técnico e baixar JSON ou PDF sem expor a API key na URL.

### Casos locais e grafo de vínculos

- Permite reunir várias investigações em um caso temporário salvo no `sessionStorage` do navegador, sem cookies enviados ao servidor.
- O caso sobrevive a recarregamentos da página durante a mesma sessão e é removido quando a sessão do navegador termina.
- Exporta e reabre casos em JSON versionado, sem exigir banco de dados ou conta de usuário.
- Não inclui respostas brutas das fontes no arquivo do caso e mantém CPFs exclusivamente mascarados.
- Trata arquivos importados como não confiáveis, limita o volume de registros e normaliza os campos antes da exibição.
- Monta um grafo local a partir de achados, candidatos, perfis, organizações e domínios já presentes nas evidências.
- Diferencia relações verificadas, derivadas e contraditórias sem transformar correlação em confirmação automática de identidade.
- Permite remover investigações individualmente do caso e filtrar relações por estado de evidência.
- Exibe o endereço da fonte pública quando ele existe e exporta o mapa filtrado em SVG.
- A aba `Comparar` coloca dois alvos não-CPF lado a lado e separa sinais idênticos, exclusivos e categorias com valores distintos.
- A comparação usa somente o conteúdo já salvo no caso, normaliza URLs e identificadores e não transforma coincidências em confirmação de identidade.

## Fontes e APIs

| Fonte | Uso | Autenticação | Endpoint principal |
| --- | --- | --- | --- |
| GitHub REST API | Pessoas, perfis com email público e commits por email de autoria | Token opcional | `/search/users`, `/users/{login}` e `/search/commits` |
| npm Public Registry API | Pacotes associados ao mantenedor público | Não | `/-/v1/search?text=maintainer:{username}` |
| PyPI | Projetos listados no perfil público e metadados de owner/maintainer | Não | `/user/{username}/` e `/pypi/{project}/json` |
| crates.io | Crates associados ao proprietário público | Não | `/api/v1/users/{username}` e `/api/v1/crates?user_id={id}` |
| Stack Exchange API v2.3 | Candidatos públicos no Stack Overflow | Chave opcional | `/2.3/users?site=stackoverflow&inname={username}` |
| Gravatar Public API v3 | Perfil público associado ao hash SHA-256 do email | Chave opcional | `/profiles/{sha256}` |
| keys.openpgp.org | Identidade e fingerprint de chave OpenPGP publicada com opt-in | Não | `/pks/lookup?op=index&options=mr` |
| BrasilAPI / Minha Receita | Dados cadastrais públicos de empresas por CNPJ | Não | `/api/cnpj/v1/{cnpj}` |
| Wikidata Action API | Busca de pessoas públicas e validação `Q5` | Não | `wbsearchentities` e `wbgetentities` |
| SearXNG próprio | Busca web por nome e contexto | Não, rede interna | `/search?format=json` |
| crt.sh | Certificate Transparency | Não | `/?q=%.dominio&output=json` |
| CertSpotter API v1 | Certificate Transparency | Não no uso básico | `/v1/issuances` |
| DNS público pelo resolvedor do sistema | Validação do recebimento de email pelo domínio | Não | Registros `MX` com fallback `A`/`AAAA` |
| Cloudflare DNS over HTTPS | Inventário DNS e postura de segurança do domínio | Não | Consulta JSON de registros públicos |
| Site do domínio | HTTP, TLS e arquivos públicos padronizados | Não | `/`, `/.well-known/security.txt`, `/robots.txt` e `/sitemap.xml` |
| IANA RDAP Bootstrap + RDAP autoritativo | Metadados técnicos do registro de domínio | Não | `dns.json` e consulta `domain/{nome}` |
| RIPEstat Data API | Prefixo anunciado e ASN dos IPs públicos | Não | `network-info` e `as-overview` |
| Wayback Machine CDX | URLs e observações históricas do domínio | Não | `/cdx/search/cdx` |
| Common Crawl Index | URLs observadas nos crawls públicos recentes | Não | `collinfo.json` e índices `CC-MAIN` |
| XposedOrNot API v1 | Exposição conhecida de emails e catálogo de incidentes | Não no uso pessoal de baixo volume | `/v1/check-email/{email}` e `/v1/breaches` |
| Sites públicos de perfil | Verificação de usernames | Conforme cada plataforma | URLs públicas dos perfis |

Fontes externas podem mudar formato, limitar requisições ou bloquear automação. O projeto representa esses casos como erro, bloqueio ou resultado não confirmado, em vez de assumir que o perfil existe.

Na modalidade gratuita, o XposedOrNot documenta limites por IP e por endpoint. Para `check-email`, os limites atuais são duas chamadas por segundo, 25 por hora e 100 por dia; HTTP `429` deve ser respeitado até a janela ser renovada.

## Tecnologias

| Camada | Tecnologias | Responsabilidade |
| --- | --- | --- |
| Frontend | HTML5, CSS3 e JavaScript sem framework | Validação inicial, polling, progresso, abas e apresentação dos resultados |
| Orquestrador | Go 1.22, `net/http`, goroutines, `github.com/google/uuid` e `gofpdf` | API, jobs, collectors, concorrência, normalização, cache, score e relatórios PDF |
| Serviço de scraping | Python 3.12, FastAPI, Uvicorn, HTTPX, Beautiful Soup e Pydantic | Fetch HTTP, redirecionamentos e seleção opcional de elementos HTML |
| Busca web | SearXNG | Metabusca própria com saída JSON e `safe_search = 1` |
| Infraestrutura | Docker e Docker Compose | Build, rede interna e execução dos três serviços |

Os modos `fast`, `stealthy` e `dynamic` existem no contrato do scraper, mas atualmente usam o mesmo cliente HTTP. Ainda não existe navegador completo com execução de JavaScript.

## Arquitetura

```text
Interface web estática
        |
        | POST /investigate + polling de status
        v
Orquestrador Go :8080
        |-- jobs em memória e timeout
        |-- roteamento por tipo de alvo
        |-- collectors concorrentes
        |-- normalização, deduplicação e score
        |
        |-- GitHub / Wikidata / crt.sh / CertSpotter / XposedOrNot
        |-- SearXNG :8080 (somente rede Docker)
        `-- Scraper Python :8000
                `-- HTTPX + Beautiful Soup
```

## Estrutura do projeto

```text
.
|-- index.html                 Interface principal
|-- script.js                  Detecção de entrada, API, polling e renderização
|-- style.css                  Tema e layout responsivo
|-- docker-compose.yml         Serviços e rede local
|-- go-orchestrator/
|   |-- main.go                API HTTP e configuração dos collectors
|   `-- internal/
|       |-- middleware/        API key e rate limit
|       |-- models/            Tipos de jobs, evidências e relatórios
|       |-- orchestrator/      Collectors, correlação e score
|       |-- reports/           Documentos exportáveis, fontes e linha do tempo
|       `-- scraper/           Cliente do serviço Python
|-- python-service/            Microserviço FastAPI de fetch
`-- searxng/settings.yml       Configuração da metabusca
```

## Configuração

Copie `.env.example` para `.env` e ajuste os valores:

```env
API_KEY=troque-por-uma-chave-longa-e-aleatoria
APP_ENV=development
GITHUB_TOKEN=
STACKEXCHANGE_KEY=
GRAVATAR_API_KEY=
CORS_ALLOW_ORIGIN=http://localhost:5500,http://127.0.0.1:5500,null
TRUSTED_PROXY_CIDRS=
RATE_LIMIT_REQUESTS=10
RATE_LIMIT_WINDOW_SECONDS=60
JOB_MAX_CONCURRENT=4
JOB_TTL_MINUTES=1440
JOB_TIMEOUT_SECONDS=180
PIVOT_MAX_DEPTH=2
PIVOT_MAX_TARGETS=6
```

| Variável | Obrigatória | Finalidade |
| --- | --- | --- |
| `API_KEY` | Em produção | Protege a API com o header `X-API-Key` |
| `APP_ENV` | Não | Use `production` para impedir inicialização com API key fraca ou CORS aberto |
| `GITHUB_TOKEN` | Não | Aumenta a cota da API oficial do GitHub |
| `STACKEXCHANGE_KEY` | Não | Aumenta a cota anônima da API do Stack Exchange; não é necessária para consultar |
| `GRAVATAR_API_KEY` | Não | Libera mais campos públicos e uma cota ajustável na API v3 do Gravatar |
| `SEARXNG_URL` | Não no Docker | Endereço da instância SearXNG |
| `SCRAPER_SERVICE_URL` | Não no Docker | Endereço interno do serviço Python |
| `CORS_ALLOW_ORIGIN` | Em produção | Lista de origens permitidas, separadas por vírgula |
| `TRUSTED_PROXY_CIDRS` | Não | IPs/CIDRs dos proxies autorizados a enviar `X-Forwarded-For`; vazio não confia em nenhum |
| `RATE_LIMIT_REQUESTS` | Não | Número de novas investigações por janela e IP; padrão `10` |
| `RATE_LIMIT_WINDOW_SECONDS` | Não | Duração da janela do rate limit; padrão `60` |
| `JOB_MAX_CONCURRENT` | Não | Máximo de investigações executadas ao mesmo tempo; padrão `4` |
| `JOB_TTL_MINUTES` | Não | Retenção em memória de relatórios concluídos; padrão `1440` (24 h) |
| `JOB_TIMEOUT_SECONDS` | Não | Tempo máximo de execução de cada investigação; padrão `180` |
| `PIVOT_MAX_DEPTH` | Não | Profundidade máxima dos alvos derivados; padrão `2` |
| `PIVOT_MAX_TARGETS` | Não | Orçamento máximo de alvos derivados por investigação; padrão `6` |
| `LISTEN_ADDR` | Não | Endereço do orquestrador; padrão `:8080` |


## Execução

Requisitos: Docker com Docker Compose, ou Go 1.22+ e Python 3.12+ para execução manual.

```bash
docker compose up --build
```

Serviços:

- Orquestrador: `http://localhost:8080`
- Saúde do orquestrador: `http://localhost:8080/health`
- Scraper: porta `8000` somente na rede interna do Docker
- SearXNG: somente na rede interna do Docker

O frontend é estático. Durante o desenvolvimento, sirva a raiz do projeto por HTTP e abra o endereço correspondente no navegador. Se `API_KEY` estiver configurada, a interface pedirá a chave na primeira requisição e a manterá somente no `sessionStorage` daquela aba.

## Uso da API

### Criar uma investigação

```bash
curl -X POST http://localhost:8080/investigate \
  -H "Content-Type: application/json" \
  -H "X-API-Key: SUA_CHAVE" \
  -d '{"target":"@usuario","target_type":"username"}'
```

O retorno inicial contém o ID do job:

```json
{"job_id":"..."}
```

Depois que o job terminar, o relatório JSON pode ser baixado em formato resumido ou técnico:

```bash
curl -OJ -H "X-API-Key: SUA_CHAVE" \
  "http://localhost:8080/investigate/ID_DO_JOB/export/json?view=technical"
```

Para gerar o PDF, troque `json` por `pdf` no caminho:

```bash
curl -OJ -H "X-API-Key: SUA_CHAVE" \
  "http://localhost:8080/investigate/ID_DO_JOB/export/pdf?view=summary"
```

Também estão disponíveis os caminhos `csv`, `relations`, `markdown`, `stix` e `zip`:

```bash
curl -OJ -H "X-API-Key: SUA_CHAVE" \
  "http://localhost:8080/investigate/ID_DO_JOB/export/zip?view=technical"
```

Tipos aceitos:

```json
{"target":"example.com","target_type":"url"}
```

```json
{"target":"email-autorizado@example.com","target_type":"email"}
```

```json
{"target":"529.982.247-25","target_type":"cpf","cpf_authorized":true}
```

```json
{
  "target": "João Augusto da Silva",
  "target_type": "name",
  "context": {
    "full_name": "João Augusto da Silva",
    "city": "São Paulo",
    "organization": "Empresa Exemplo",
    "usernames": ["joaoasilva"]
  }
}
```

### Acompanhar e obter o relatório

```bash
curl -H "X-API-Key: SUA_CHAVE" \
  http://localhost:8080/investigate/JOB_ID/status
```

```bash
curl -H "X-API-Key: SUA_CHAVE" \
  http://localhost:8080/investigate/JOB_ID/report
```

O polling de status não consome a cota de criação de investigações.

O diagnóstico operacional das fontes está disponível separadamente:

```bash
curl -H "X-API-Key: SUA_CHAVE" \
  http://localhost:8080/sources/status
```

O estado é construído a partir das consultas realizadas desde a inicialização do processo. `Sem resultado` significa que a fonte respondeu normalmente, mas não confirmou o alvo; não é tratado como falha.

## Testes e validação

```bash
cd go-orchestrator
go test ./...
```

```bash
node --check script.js
node --test case-graph.test.js case-graph-view.test.js
docker compose config --quiet
docker compose build orchestrator
```

Os testes cobrem rate limiting, CORS, validação de contexto, geração de variantes, correlação explicável de achados e pessoas, classificação de usernames, CPF, CNPJ, ciclo completo da API, relatórios e exportações, metadados de documentos e collectors de domínio, GitHub, SearXNG, Wikidata e XposedOrNot.

## Segurança, privacidade e uso responsável

- Consulte somente dados públicos e necessários para uma finalidade legítima.
- Restrinja pesquisas de email a endereços próprios ou autorizados.
- Não use score heurístico como decisão automática contra uma pessoa.
- Não armazene credenciais, conteúdo vazado ou dados excessivos.
- Configure `API_KEY`, HTTPS e uma origem CORS específica antes de publicar.
- Mantenha o serviço Python e o SearXNG fora da internet pública.
- O scraper restringe destinos a uma allowlist, bloqueia IPs privados/reservados, revalida redirecionamentos e limita respostas a 2 MB. Revise essa política antes de adicionar novas fontes.
- Cadastre em `TRUSTED_PROXY_CIDRS` somente proxies reversos sob seu controle.
- Adicione uma trilha de auditoria antes de uso multiusuário.
- Revise os termos de cada fonte, `robots.txt` e a base legal aplicável.

## Limitações atuais

- Jobs, caches e relatórios ficam apenas em memória e são perdidos no reinício.
- A aplicação usa uma API key compartilhada; não há contas, papéis ou isolamento por usuário.
- A fila não é persistente nem distribuída entre múltiplas instâncias.
- O rate limit local usa janela fixa por IP e não é compartilhado entre múltiplas instâncias.
- A classificação de perfis depende do HTML público e pode ficar desatualizada quando uma plataforma muda.
- Os modos avançados do scraper ainda não executam JavaScript nem resolvem desafios anti-bot.
- O score possui dataset sintético de regressão, mas ainda precisa ser calibrado com alvos próprios ou consentidos e métricas reais de falsos positivos.
- XposedOrNot envia o email completo e possui cotas gratuitas por IP.

## Roadmap

### Email

- Ampliar e atualizar periodicamente as listas de descartáveis, aliases, relays e contas funcionais a partir de fontes versionadas.
- Adicionar busca web autorizada e políticas de orçamento para novos pivôs.

### CNPJ

- Ingestão opcional dos arquivos oficiais de dados abertos da Receita Federal para operação local e em lote.
- Histórico cadastral e agrupamento de matriz/filiais quando a fonte oferecer dados suficientes.
- Ampliar o pivô atual de domínio institucional e Certificate Transparency com presença pública da organização.

### CPF

- Adicionar trilha de auditoria quando houver autenticação individual, sem registrar o número completo.
- Considerar integração somente com provedores oficiais ou contratados que permitam a finalidade declarada.
- Manter como restrição permanente a ausência de brute force, geração de CPFs ou descoberta automática de identidade a partir do número.

### Pipeline e dados

- Persistência com PostgreSQL e cache/fila com Redis, ambos com TTL.
- Criptografia de campos sensíveis e HMAC para deduplicação interna de emails.
- Persistir relatórios exportáveis com proveniência, timestamps e versão das regras junto ao histórico da investigação.

### Produto e infraestrutura

- Autenticação individual, papéis, cotas e trilha de auditoria.
- Fila de workers, limite global de concorrência e circuit breakers por fonte.
- Browser isolado com Playwright para fontes que realmente exigem JavaScript.
- Métricas de cobertura, precisão, falsos positivos, latência e custo por collector.
- Testes end-to-end da interface e observabilidade com logs estruturados.
- Formalizar atendimento aos demais direitos do titular e políticas diferentes por categoria de dado.
