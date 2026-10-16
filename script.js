const searchInput = document.getElementById("searchInput");
const searchBtn = document.getElementById("searchBtn");
const inputHint = document.getElementById("inputHint");
const statusLine = document.getElementById("statusLine");
const panelStatus = document.getElementById("panelStatus");
const investigationPanel = document.getElementById("investigationPanel");
const investigationKicker = document.getElementById("investigationKicker");
const investigationTitle = document.getElementById("investigationTitle");
const closeInvestigation = document.getElementById("closeInvestigation");
const panelCaseButton = document.getElementById("panelCaseButton");
const caseDockButton = document.getElementById("caseDockButton");
const caseDockCount = document.getElementById("caseDockCount");
const caseContainer = document.getElementById("caseContainer");
const resultsContainer = document.getElementById("resultsContainer");
const personContext = document.getElementById("personContext");
const personCity = document.getElementById("personCity");
const personState = document.getElementById("personState");
const personOrganization = document.getElementById("personOrganization");
const personUsernames = document.getElementById("personUsernames");
const personModeInputs = document.querySelectorAll('input[name="personMode"]');
const cpfConsent = document.getElementById("cpfConsent");
const cpfAuthorized = document.getElementById("cpfAuthorized");
const cpfOfficialBtn = document.getElementById("cpfOfficialBtn");
const sourceStatusButton = document.getElementById("sourceStatusButton");
const sourceStatusPanel = document.getElementById("sourceStatusPanel");
const sourceStatusSummary = document.getElementById("sourceStatusSummary");
const sourceStatusList = document.getElementById("sourceStatusList");
const sourceStatusRefresh = document.getElementById("sourceStatusRefresh");

// Trocar pela URL real do orquestrador em produção (ou usar variável de
// ambiente/config injetada no build, em vez de hardcode).
const API_BASE = "http://localhost:8080";

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 180000;
const RESULTS_BATCH_SIZE = 8;
const RECEITA_CPF_URL = "https://servicos.receita.fazenda.gov.br/Servicos/CPF/ConsultaSituacao/ConsultaPublica.asp";
const CASE_SESSION_KEY = "heisenbergTemporaryCaseV1";

let lastProgressSignature = "";
let sessionApiKey = sessionStorage.getItem("heisenbergApiKey") || "";
let candidateRenderLimit = RESULTS_BATCH_SIZE;
let findingRenderLimit = RESULTS_BATCH_SIZE;
let currentCase = loadTemporaryCase();
let caseSessionAvailable = saveTemporaryCase(currentCase);
let caseGraphVisible = false;
let caseGraphStateFilter = "all";
let lastCompletedJob = null;
let casePanelStandalone = false;


function loadTemporaryCase() {
    try {
        const stored = sessionStorage.getItem(CASE_SESSION_KEY);
        return stored
            ? window.HeisenbergCases.parseCase(stored)
            : window.HeisenbergCases.createCase("Nova investigação");
    } catch (error) {
        console.warn("Não foi possível recuperar o caso temporário:", error);
        return window.HeisenbergCases.createCase("Nova investigação");
    }
}


function saveTemporaryCase(caseFile) {
    try {
        sessionStorage.setItem(CASE_SESSION_KEY, window.HeisenbergCases.serializeCase(caseFile));
        return true;
    } catch (error) {
        console.warn("Não foi possível salvar o caso temporário:", error);
        return false;
    }
}


function detectInputType(value) {

    const input = value.trim();

    if (input === "") {
        return {
            type: "empty",
            label: "",
            valid: false
        };
    }


    // CPF
    if (
        /^\d{11}$/.test(input.replace(/\D/g, "")) &&
        /^[\d.-]+$/.test(input)
    ) {
        return {
            type: "cpf",
            label: "CPF · validação local",
            valid: isValidCPF(input)
        };
    }


    // CNPJ numérico ou alfanumérico (12 caracteres de base + 2 DVs numéricos)
    const compactCNPJ = input.toUpperCase().replace(/[.\/-]/g, "");
    if (/^[A-Z0-9]{12}\d{2}$/.test(compactCNPJ)) {
        return {
            type: "cnpj",
            label: "CNPJ",
            valid: true
        };
    }


    // E-mail
    if (
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input)
    ) {
        return {
            type: "email",
            label: "E-mail",
            valid: true
        };
    }


    // URL
    if (
        /^https?:\/\//i.test(input) ||
        /^www\./i.test(input) ||
        /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(input)
    ) {
        return {
            type: "url",
            label: "URL / Domínio",
            valid: true
        };
    }


    // Username
    if (
        /^@[a-zA-Z0-9._-]{2,}$/.test(input)
    ) {
        return {
            type: "username",
            label: "Username",
            valid: true
        };
    }


    // Nome
    if (
        /^[a-zA-ZÀ-ÿ]+(?:[\s'-]+[a-zA-ZÀ-ÿ]+)+$/.test(input)
    ) {
        return {
            type: "name",
            label: "Nome",
            valid: true
        };
    }


    // Identificador
    if (
        /^[a-zA-Z0-9._-]{2,}$/.test(input)
    ) {
        return {
            type: "identifier",
            label: "Identificador",
            valid: true
        };
    }


    return {
        type: "unknown",
        label: "Formato não reconhecido",
        valid: false
    };
}


function isValidCPF(value) {

    const digits = value.replace(/\D/g, "");
    if (!/^\d{11}$/.test(digits) || /^(\d)\1{10}$/.test(digits)) {
        return false;
    }
    const checkDigit = function (base, weight) {
        const sum = base.split("").reduce(function (total, digit, index) {
            return total + Number(digit) * (weight - index);
        }, 0);
        const remainder = (sum * 10) % 11;
        return remainder === 10 ? 0 : remainder;
    };
    return checkDigit(digits.slice(0, 9), 10) === Number(digits[9]) &&
        checkDigit(digits.slice(0, 10), 11) === Number(digits[10]);
}


function formatDocument(value) {

    const numbers = value.replace(/\D/g, "");


    // CPF
    if (numbers.length <= 11) {

        return numbers
            .replace(/(\d{3})(\d)/, "$1.$2")
            .replace(/(\d{3})(\d)/, "$1.$2")
            .replace(/(\d{3})(\d{1,2})$/, "$1-$2");
    }


    // CNPJ
    return numbers
        .slice(0, 14)
        .replace(/^(\d{2})(\d)/, "$1.$2")
        .replace(/^(\d{2})\.(\d{3})(\d)/, "$1.$2.$3")
        .replace(/\.(\d{3})(\d)/, ".$1/$2")
        .replace(/(\d{4})(\d)/, "$1-$2");
}


searchInput.addEventListener("input", function () {

    let value = searchInput.value.trim();


    // Campo vazio
    if (value === "") {

        inputHint.textContent = "";
        inputHint.style.opacity = "0";

        searchInput.style.borderColor = "transparent";
        personContext.hidden = true;
        cpfConsent.hidden = true;
        cpfOfficialBtn.hidden = true;
        searchBtn.textContent = "Consultar";

        return;
    }


    // Formatação de CPF/CNPJ
    if (/^[\d./-]+$/.test(value)) {

        const numbers = value.replace(/\D/g, "");

        if (numbers.length <= 14) {

            searchInput.value = formatDocument(value);

            value = searchInput.value;
        }
    }


    const detected = detectInputType(value);

    personContext.hidden = detected.type !== "name";
    cpfConsent.hidden = detected.type !== "cpf";
    cpfOfficialBtn.hidden = detected.type !== "cpf" || !detected.valid;
    searchBtn.textContent = detected.type === "cpf" ? "Validar localmente" : "Consultar";


    inputHint.textContent = detected.label;


    if (detected.valid) {

        inputHint.style.opacity = "0.8";

        searchInput.style.borderColor =
            "var(--crystal-blue)";

    } else {

        inputHint.style.opacity = "0.5";

        searchInput.style.borderColor =
            "#ff4444";
    }

});


async function performSearch() {

    const value = searchInput.value.trim();

    const detected = detectInputType(value);


    // Entrada inválida (validação client-side; o backend também valida
    // de novo -- essa checagem aqui é só pra UX / feedback rápido).
    if (!detected.valid) {

        searchInput.style.borderColor = "#ff4444";

        searchInput.style.animation = "shake 0.5s";


        setTimeout(function () {

            searchInput.style.borderColor = "transparent";
            searchInput.style.animation = "";

        }, 500);

        return;
    }

    if (detected.type === "cpf" && !cpfAuthorized.checked) {
        setStatus("Confirme a autorização para executar a validação local do CPF.", true);
        cpfAuthorized.focus();
        return;
    }

    resultsContainer.innerHTML = "";
    openInvestigationPanel(detected.type);
    lastProgressSignature = "";
    candidateRenderLimit = RESULTS_BATCH_SIZE;
    findingRenderLimit = RESULTS_BATCH_SIZE;
    setStatus(
        detected.type === "cpf"
            ? "Validando formato e dígitos · nenhuma consulta externa"
            : "Iniciando investigação...",
        false
    );
    setSearching(true, detected.label);

    try {
        const jobId = await startInvestigation(value, detected);
        const job = await pollJobUntilDone(jobId);

        lastCompletedJob = job;
        renderResults(job);
        const resultCount = job.target_type === "person"
            ? (job.candidates ? job.candidates.length : 0)
            : job.target_type === "email"
                ? countEmailResults(job)
                : job.target_type === "cnpj"
                    ? (job.cnpj_report && job.cnpj_report.status === "found" ? 1 : 0)
                : job.target_type === "cpf"
                    ? (job.cpf_report && job.cpf_report.valid ? 1 : 0)
                : (job.findings ? job.findings.length : 0);
        setStatus(
            job.target_type === "cpf"
                ? "Validação local concluída · nenhuma consulta externa"
                : "Concluído — " + resultCount + (resultCount === 1 ? " resultado" : " resultados"),
            false
        );
        loadSourceStatus(false);

    } catch (err) {

        console.error("Falha na investigação:", err);
        const message = err instanceof TypeError && err.message === "Failed to fetch"
            ? "não foi possível conectar à API em http://localhost:8080. Confira se o Docker está rodando e recarregue a página."
            : err.message;
        setStatus("Erro: " + message, true);

    } finally {
        setSearching(false);
    }
}


async function startInvestigation(target, detected) {

    const payload = {
        target: target,
        target_type: detected.type
    };

    if (detected.type === "name") {
		payload.mode = selectedPersonMode();
        payload.context = {
            full_name: target,
            city: personCity.value.trim(),
            state: personState.value.trim(),
            organization: personOrganization.value.trim(),
            usernames: personUsernames.value
                .split(",")
                .map(function (value) { return value.trim().replace(/^@/, ""); })
                .filter(Boolean)
                .slice(0, 5)
        };
    }

    if (detected.type === "cpf") {
        payload.cpf_authorized = cpfAuthorized.checked;
    }

    const resp = await apiFetch(API_BASE + "/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });

    if (!resp.ok) {
        const body = await safeJson(resp);
        throw new Error(body.error || ("falha ao iniciar (status " + resp.status + ")"));
    }

    const body = await resp.json();
    return body.job_id;
}

function selectedPersonMode() {
	const selected = Array.from(personModeInputs).find(function (input) { return input.checked; });
	return selected ? selected.value : "direct";
}


async function pollJobUntilDone(jobId) {

    const startedAt = Date.now();

    while (Date.now() - startedAt < POLL_TIMEOUT_MS) {

        const resp = await apiFetch(API_BASE + "/investigate/" + jobId + "/status");

        if (!resp.ok) {
            throw new Error("falha ao consultar status (status " + resp.status + ")");
        }

        const status = await resp.json();

        if (status.progress && status.progress.total > 0) {
            const progress = status.progress;
            const pivotStatus = status.pivots && status.pivots.scheduled > 0
                ? " · pivôs " + status.pivots.completed + "/" + status.pivots.scheduled
                : "";
            setStatus(
                "Consultando fontes: " + progress.checked + "/" + progress.total +
                " · " + progress.found + " evidência(s) encontrada(s)" + pivotStatus,
                false
            );
            renderLiveProgress(progress, status.findings || [], status.candidates || []);
        } else {
            setStatus("Status: " + status.status, false);
        }

        if (status.status === "done") {

            const reportResp = await apiFetch(API_BASE + "/investigate/" + jobId + "/report");

            if (!reportResp.ok) {
                throw new Error("falha ao buscar relatório (status " + reportResp.status + ")");
            }

            return reportResp.json();
        }

        if (status.status === "failed") {
            throw new Error(status.error || "job falhou");
        }

        await sleep(POLL_INTERVAL_MS);
    }

    throw new Error("tempo limite excedido aguardando o job");
}


function renderResults(job) {

    openInvestigationPanel(job.target_type);
    resultsContainer.classList.remove("is-live");
    resultsContainer.innerHTML = "";

    if (job.target_type === "cpf") {
        caseContainer.innerHTML = "";
        panelCaseButton.hidden = true;
        renderCPFReport(job.cpf_report);
        return;
    }

	appendReportExport(job);
	renderCaseWorkspace(job);
	appendPivotSummary(job.pivots);
	appendTraceability(job);

    const usernameProfiles = getUsernameProfiles(job);

    if (job.target_type === "email") {
        renderEmailReport(job.breach_report, job.email_analysis, getEmailProfiles(job), job.findings || []);
        renderInvestigationTimeline(job.timeline || []);
        return;
    }

    if (job.target_type === "cnpj") {
        renderCNPJReport(job.cnpj_report, job.findings || []);
        renderInvestigationTimeline(job.timeline || []);
        return;
    }

    if (job.target_type === "domain") {
        renderDomainReport(job.domain_dns, job.domain_web, job.domain_rdap, job.domain_network, job.domain_history, job.documents, job.findings || []);
        renderInvestigationTimeline(job.timeline || []);
        return;
    }

    if (job.target_type === "person") {
		renderGuidedControls(job);
		const candidateList = document.createElement("div");
		candidateList.className = "guided-candidate-list";
		candidateList.id = "guidedCandidateList";
		resultsContainer.appendChild(candidateList);
		const visibleCandidates = job.mode === "guided"
			? filterGuidedCandidates(job.candidates || [], job.guided)
			: (job.candidates || []);
        renderPersonCandidates(visibleCandidates, true, candidateList);
        if (!job.candidates || job.candidates.length === 0) {
            const sources = (job.raw || []).map(function (item) { return item.source; });
            const webSearchUnavailable = !sources.includes("searxng_people");
            const empty = document.createElement("div");
            empty.className = "results-empty";
            empty.textContent = webSearchUnavailable
                ? "Nenhum candidato foi encontrado. A busca web via SearXNG não respondeu; confira os contêineres do projeto."
                : "Nenhum candidato foi localizado com evidência suficiente nas fontes disponíveis.";
            resultsContainer.appendChild(empty);
        }
        renderInvestigationTimeline(job.timeline || []);
        return;
    }

    if (usernameProfiles.length > 0) {
        renderUsernameSummary(usernameProfiles);
        renderBlockedUsernameProfiles(usernameProfiles);
    }

    if (job.github) {
        renderGitHubIntelligence(job.github);
    }

    if (job.packages) {
        renderPackageIntelligence(job.packages);
    }

    if (job.stack_overflow) {
        renderStackOverflowPresence(job.stack_overflow);
    }

    renderInvestigationTimeline(job.timeline || []);

    if ((!job.findings || job.findings.length === 0) && usernameProfiles.length === 0) {

        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "Nenhum achado retornado pelas fontes.";
        resultsContainer.appendChild(empty);
        return;
    }

    if (!job.findings || job.findings.length === 0) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "Nenhum perfil pôde ser confirmado nas fontes consultadas.";
        resultsContainer.appendChild(empty);
        return;
    }

    const visibleFindings = job.findings.slice(0, findingRenderLimit);
    visibleFindings.forEach(appendFindingCard);
    appendLoadMore(
        job.findings.length,
        visibleFindings.length,
        function () {
            findingRenderLimit += RESULTS_BATCH_SIZE;
            const previousScrollTop = resultsContainer.scrollTop;
            renderResults(job);
            resultsContainer.scrollTop = previousScrollTop;
        }
    );
}


function renderCaseWorkspace(job) {

    caseContainer.innerHTML = "";
    updateCaseDock();
    const workspace = document.createElement("section");
    workspace.className = "case-workspace";
    workspace.setAttribute("aria-label", "Caso local");

    const heading = document.createElement("div");
    heading.className = "case-workspace-heading";
    const title = document.createElement("label");
    title.setAttribute("for", "caseTitle");
    title.textContent = "Caso local";
    const count = document.createElement("span");
    count.textContent = currentCase.investigations.length + (currentCase.investigations.length === 1 ? " alvo" : " alvos");
    heading.appendChild(title);
    heading.appendChild(count);

    const titleInput = document.createElement("input");
    titleInput.id = "caseTitle";
    titleInput.className = "case-title-input";
    titleInput.maxLength = 120;
    titleInput.value = currentCase.title;
    titleInput.setAttribute("aria-label", "Nome do caso");
    titleInput.addEventListener("input", function () {
        currentCase.title = titleInput.value.trim() || "Caso sem título";
        currentCase.updated_at = new Date().toISOString();
        caseSessionAvailable = saveTemporaryCase(currentCase);
    });

    const actions = document.createElement("div");
    actions.className = "case-actions";
    const investigationActions = document.createElement("div");
    investigationActions.className = "case-action-group case-action-group-main";
    const fileActions = document.createElement("div");
    fileActions.className = "case-action-group case-action-group-files";
    const alreadyAdded = !!job && currentCase.investigations.some(function (item) { return item.id === job.id; });
    const addButton = createCaseButton(alreadyAdded ? "Atualizar no caso" : "Adicionar ao caso", function () {
        if (!job) {
            return;
        }
        const profiles = job.target_type === "email" ? getEmailProfiles(job) : [];
        const snapshot = window.HeisenbergCases.snapshotInvestigation(job, profiles);
        currentCase = window.HeisenbergCases.addInvestigation(currentCase, snapshot);
        caseSessionAvailable = saveTemporaryCase(currentCase);
        renderCaseWorkspace(job);
        setStatus(
            caseSessionAvailable
                ? "Investigação adicionada e salva temporariamente nesta sessão."
                : "Investigação adicionada, mas o navegador não permitiu o salvamento temporário. Exporte o caso para preservá-lo.",
            !caseSessionAvailable
        );
    });
    addButton.classList.add("case-action-primary", "case-action-accent");
    addButton.disabled = !job;
    panelCaseButton.hidden = !job;
    panelCaseButton.textContent = alreadyAdded ? "atualizar caso" : "+ caso local";
    panelCaseButton.onclick = function () {
        addButton.click();
    };

    const graphButton = createCaseButton(caseGraphVisible ? "Ocultar vínculos" : "Ver vínculos", function () {
        caseGraphVisible = !caseGraphVisible;
        renderCaseWorkspace(job);
    });
    graphButton.disabled = currentCase.investigations.length === 0;

    const exportButton = createCaseButton("Exportar caso", function () {
        if (currentCase.investigations.length === 0) {
            setStatus("Adicione ao menos uma investigação antes de exportar o caso.", true);
            return;
        }
        downloadCaseFile(currentCase);
        setStatus("Caso exportado. O arquivo pode conter dados pessoais; armazene-o com cuidado.", false);
    });
    exportButton.classList.add("case-action-text");

    const importButton = createCaseButton("Importar", function () {
        importCaseFile(job);
    });
    importButton.classList.add("case-action-text");

    const newButton = createCaseButton("Novo", function () {
        if (currentCase.investigations.length > 0 && !window.confirm("Descartar o caso local atual? Exporte-o antes se quiser conservar os dados.")) {
            return;
        }
        currentCase = window.HeisenbergCases.createCase("Nova investigação");
        caseSessionAvailable = saveTemporaryCase(currentCase);
        caseGraphVisible = false;
        caseGraphStateFilter = "all";
        renderCaseWorkspace(job);
        setStatus("O caso temporário foi limpo.", false);
    });
    newButton.classList.add("case-action-text");

    investigationActions.appendChild(addButton);
    investigationActions.appendChild(graphButton);
    fileActions.appendChild(exportButton);
    fileActions.appendChild(importButton);
    fileActions.appendChild(newButton);
    actions.appendChild(investigationActions);
    actions.appendChild(fileActions);

    const notice = document.createElement("p");
    notice.className = "case-workspace-notice";
    notice.textContent = caseSessionAvailable
        ? "sessão local · exporte para manter"
        : "armazenamento indisponível · exporte agora";

    workspace.appendChild(heading);
    workspace.appendChild(titleInput);
    if (currentCase.investigations.length > 0) {
        workspace.appendChild(createCaseInvestigationList(job));
    }
    workspace.appendChild(actions);
    workspace.appendChild(notice);
    caseContainer.appendChild(workspace);

    if (caseGraphVisible && currentCase.investigations.length > 0) {
        renderCaseGraph(currentCase);
    }
}


function renderDomainReport(dns, web, registration, network, history, documents, findings) {

    const tabs = document.createElement("div");
    tabs.className = "result-tabs";
    tabs.setAttribute("role", "tablist");
    const panelSpecs = [
        ["Visão geral", "domain-overview-panel"],
        ["DNS", "domain-dns-panel"],
        ["Registro e rede", "domain-network-panel"],
        ["Web e TLS", "domain-web-panel"],
        ["Arquivos públicos", "domain-files-panel"],
        ["Histórico (" + (history && history.urls ? history.urls.length : 0) + ")", "domain-history-panel"],
        ["Documentos (" + (documents && documents.documents ? documents.documents.length : 0) + ")", "domain-documents-panel"],
        ["Hosts relacionados (" + findings.filter(function (item) { return item.type === "subdomain"; }).length + ")", "domain-hosts-panel"]
    ];
    const items = panelSpecs.map(function (spec, index) {
        const panel = document.createElement("section");
        panel.className = "result-tab-panel domain-report-panel";
        panel.id = spec[1];
        panel.setAttribute("role", "tabpanel");
        panel.hidden = index !== 0;
        return { button: createResultTab(spec[0], panel, index === 0), panel: panel };
    });
    items.forEach(function (item) {
        item.button.addEventListener("click", function () {
            items.forEach(function (candidate) {
                const selected = candidate === item;
                candidate.button.classList.toggle("active", selected);
                candidate.button.setAttribute("aria-selected", String(selected));
                candidate.button.tabIndex = selected ? 0 : -1;
                candidate.panel.hidden = !selected;
            });
        });
        tabs.appendChild(item.button);
    });

    renderDomainOverview(items[0].panel, dns, web, registration, network, history, documents);
    renderDomainDNS(items[1].panel, dns);
    renderDomainRegistrationNetwork(items[2].panel, registration, network);
    renderDomainWeb(items[3].panel, web);
    renderDomainPublicFiles(items[4].panel, web);
    renderDomainHistory(items[5].panel, history);
    renderDomainDocuments(items[6].panel, documents);
    renderDomainHosts(items[7].panel, findings);
    resultsContainer.appendChild(tabs);
    items.forEach(function (item) { resultsContainer.appendChild(item.panel); });
}


function renderDomainOverview(container, dns, web, registration, network, history, documents) {

    const card = document.createElement("article");
    card.className = "result-card domain-overview";
    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = dns && dns.resolved ? "Domínio observado" : "Observação incompleta";
    card.appendChild(heading);
    const metrics = document.createElement("div");
    metrics.className = "breach-metrics domain-metrics";
    appendBreachMetric(metrics, "Domínio", dns ? dns.domain : (web ? web.domain : "—"));
    appendBreachMetric(metrics, "DNS", dns && dns.resolved ? "responde" : "não confirmado");
    appendBreachMetric(metrics, "Site", web && web.reachable ? "HTTP " + web.http_status : "não acessível");
    appendBreachMetric(metrics, "TLS", web && web.tls && web.tls.observed ? web.tls.version : "não observado");
    appendBreachMetric(metrics, "DNSSEC", dns && dns.dnssec_status ? dns.dnssec_status : "desconhecido");
    appendBreachMetric(metrics, "Email", dns && dns.mx && dns.mx.length ? dns.mx.length + " MX" : "sem MX observado");
    appendBreachMetric(metrics, "Registro", registration && registration.found ? (registration.registrar || "RDAP localizado") : "não observado");
    appendBreachMetric(metrics, "Rede", network && network.asns && network.asns.length ? network.asns.map(function (item) { return "AS" + item.number; }).join(", ") : "sem ASN observado");
    appendBreachMetric(metrics, "Arquivo", history && history.urls && history.urls.length ? history.urls.length + " URLs" : "sem observação");
    appendBreachMetric(metrics, "Documentos", documents && documents.documents && documents.documents.length ? documents.documents.length + " analisados" : "não observados");
    card.appendChild(metrics);
    const note = document.createElement("p");
    note.className = "breach-message";
    note.textContent = "Dados observados diretamente no DNS e no endpoint público do domínio. Ausência de registro não prova que o serviço não exista.";
    card.appendChild(note);
    container.appendChild(card);
}


function renderDomainRegistrationNetwork(container, registration, network) {

    if (!registration && !network) {
        appendDomainEmpty(container, "Nenhum dado cadastral ou de roteamento foi observado.");
        return;
    }
    if (registration) {
        const eventLabels = {
            registration: "Registro inicial",
            expiration: "Expiração",
            "last changed": "Última alteração",
            "last update of RDAP database": "Atualização da base RDAP"
        };
        const registrationRows = [
            ["Estado", registration.found ? "localizado" : "não localizado"],
            ["Domínio registrado", registration.registered_domain],
            ["Registrar", registration.registrar], ["ID do registrar", registration.registrar_handle],
            ["Handle", registration.handle], ["Status", (registration.statuses || []).join("\n")],
            ["Delegação DNSSEC", registration.delegation_signed ? "assinada" : "não informada como assinada"],
            ["Servidores DNS", (registration.name_servers || []).join("\n")], ["URL", registration.source_url]
        ];
        (registration.events || []).forEach(function (event) {
            registrationRows.push([eventLabels[event.action] || event.action, formatDomainDate(event.date)]);
        });
        if (registration.observed_error) {
            registrationRows.push(["Observação", registration.observed_error]);
        }
        appendDomainSection(container, "Registro do domínio · RDAP", registrationRows, true);
    }
    if (network) {
        const addressRows = (network.addresses || []).map(function (item) {
            const route = [item.prefix, (item.asns || []).map(function (asn) { return "AS" + asn; }).join(", ")].filter(Boolean).join(" · ");
            return [item.address, route || "sem rota observada"];
        });
        appendDomainSection(container, "Endereços e prefixos", addressRows);
        const asnRows = (network.asns || []).map(function (item) {
            const details = [item.holder, item.registry, item.announced ? "anunciado" : "não anunciado"].filter(Boolean).join(" · ");
            return ["AS" + item.number, details || item.description];
        });
        appendDomainSection(container, "Sistemas autônomos", asnRows);
		if (network.observed_errors && network.observed_errors.length) {
			appendDomainSection(container, "Falhas parciais", [["Observações", network.observed_errors.join("\n")]]);
		}
    }

    const note = document.createElement("div");
    note.className = "breach-disclaimer";
    note.textContent = "O RDAP é usado somente para metadados técnicos do registro. Contatos pessoais de registrantes não são mantidos nem exibidos.";
    container.appendChild(note);
}


function renderDomainDNS(container, dns) {

    if (!dns) {
        appendDomainEmpty(container, "A coleta DNS não retornou um relatório.");
        return;
    }
    appendDomainSection(container, "Resolução", [
        ["A", (dns.ipv4 || []).join(", ")], ["AAAA", (dns.ipv6 || []).join(", ")],
        ["CNAME", dns.cname], ["SOA", dns.soa], ["DNSSEC", dns.dnssec_status]
    ]);
    appendDomainSection(container, "Autoridade e email", [
        ["NS", (dns.name_servers || []).join("\n")],
        ["MX", (dns.mx || []).map(function (item) { return item.preference + " " + item.host; }).join("\n")],
        ["SPF", (dns.spf || []).join("\n")], ["DMARC", (dns.dmarc || []).join("\n")],
        ["MTA-STS", (dns.mta_sts || []).join("\n")], ["TLS-RPT", (dns.tls_reporting || []).join("\n")]
    ]);
    appendDomainSection(container, "Publicação DNS", [
        ["CAA", (dns.caa || []).join("\n")], ["TXT", (dns.txt || []).join("\n")]
    ]);
}


function renderDomainWeb(container, web) {

    if (!web || !web.reachable) {
        appendDomainEmpty(container, web && web.observed_error ? "Site não acessível: " + web.observed_error : "Nenhuma resposta web foi observada.");
        return;
    }
    appendDomainSection(container, "Endpoint", [
        ["URL final", web.final_url], ["HTTP", String(web.http_status || "—")],
        ["Título", web.title], ["Gerador", web.generator]
    ], true);
    const tls = web.tls || {};
    appendDomainSection(container, "Certificado", [
        ["Protocolo", tls.version], ["Emissor", tls.issuer], ["Titular", tls.subject],
        ["Válido desde", formatDomainDate(tls.valid_from)], ["Válido até", formatDomainDate(tls.valid_to)],
        ["Nomes", (tls.dns_names || []).join("\n")]
    ]);
    const headerRows = Object.keys(web.headers || {}).sort().map(function (key) {
        return [key, web.headers[key]];
    });
    appendDomainSection(container, "Cabeçalhos observados", headerRows);
}


function renderDomainPublicFiles(container, web) {

    if (!web) {
        appendDomainEmpty(container, "A coleta web não retornou um relatório.");
        return;
    }
    [
        ["security.txt", web.security_txt],
        ["robots.txt", web.robots_txt],
        ["sitemap.xml", web.sitemap]
    ].forEach(function (entry) {
        const file = entry[1] || {};
        appendDomainSection(container, entry[0], [
            ["Estado", file.present ? "publicado" : "não observado"],
            ["HTTP", file.status ? String(file.status) : "—"],
            ["URL", file.url],
            ["Dados", (file.values || []).join("\n")]
        ], true);
    });
}


function renderDomainHistory(container, history) {

    if (!history) {
        appendDomainEmpty(container, "A consulta aos arquivos públicos não retornou um relatório.");
        return;
    }
    const sourceCounts = history.source_counts || {};
    appendDomainSection(container, "Cobertura dos índices", [
        ["Primeira na amostra", formatDomainDate(history.first_seen)],
        ["Última na amostra", formatDomainDate(history.last_seen)],
        ["Wayback Machine", sourceCounts["Wayback Machine"] ? sourceCounts["Wayback Machine"] + " registros na amostra" : "não observado"],
        ["Common Crawl", sourceCounts["Common Crawl"] ? sourceCounts["Common Crawl"] + " registros na amostra" : "não observado"],
        ["Hosts históricos", (history.historical_hosts || []).join("\n")]
    ]);

    const notice = document.createElement("p");
    notice.className = "domain-history-notice";
    notice.textContent = "índice de arquivo · não confirma disponibilidade atual";
    container.appendChild(notice);

    const urls = history.urls || [];
    if (!urls.length) {
        appendDomainEmpty(container, "Nenhuma URL histórica foi observada na amostra consultada.");
    } else {
        const list = document.createElement("ol");
        list.className = "domain-history-list";
        urls.forEach(function (item) {
            const row = document.createElement("li");
            const header = document.createElement("div");
            header.className = "domain-history-row-head";
            const dates = document.createElement("span");
            dates.className = "domain-history-dates";
            dates.textContent = shortDomainDate(item.first_seen) + " → " + shortDomainDate(item.last_seen);
            const sources = document.createElement("span");
            sources.className = "domain-history-sources";
            sources.textContent = (item.sources || []).join(" + ") || "arquivo público";
            header.appendChild(dates);
            header.appendChild(sources);

            const value = item.archive_url ? document.createElement("a") : document.createElement("span");
            value.className = "domain-history-url";
            value.textContent = item.url;
            if (item.archive_url) {
                value.href = item.archive_url;
                value.target = "_blank";
                value.rel = "noopener noreferrer";
                value.setAttribute("aria-label", "Abrir captura arquivada de " + item.url);
            }
            const meta = document.createElement("span");
            meta.className = "domain-history-meta";
            meta.textContent = [item.mime_type, item.status_code ? "HTTP " + item.status_code : "", item.captures > 1 ? item.captures + " observações" : "1 observação"].filter(Boolean).join(" · ");
            row.appendChild(header);
            row.appendChild(value);
            row.appendChild(meta);
            list.appendChild(row);
        });
        container.appendChild(list);
    }

    if (history.observed_errors && history.observed_errors.length) {
        appendDomainSection(container, "Falhas parciais", [["Fontes", history.observed_errors.join("\n")]]);
    }
}


function renderDomainDocuments(container, report) {

    if (!report) {
        appendDomainEmpty(container, "A coleta de documentos públicos não retornou um relatório.");
        return;
    }
    appendDomainSection(container, "Cobertura", [
        ["Candidatos", String(report.candidate_count || 0)],
        ["Analisados", String((report.documents || []).length)],
        ["Ignorados", String(report.skipped_count || 0)]
    ]);
    const documents = report.documents || [];
    if (!documents.length) {
        appendDomainEmpty(container, "Nenhum PDF, DOCX ou PPTX público foi localizado na amostra.");
    }
    documents.forEach(function (document) {
        const rows = [
            ["URL", document.url],
            ["Formato", String(document.format || "").toUpperCase() + " · " + formatDocumentSize(document.size)],
            ["Título", document.title], ["Autor declarado", document.author],
            ["Criador", document.creator], ["Produtor", document.producer],
            ["Criado", document.created_at], ["Modificado", document.modified_at],
            ["Emails", (document.emails || []).join("\n")],
            ["Domínios", (document.domains || []).join("\n")],
            ["Links", (document.links || []).join("\n")],
            ["SHA-256", document.sha256], ["Descoberta", document.source]
        ];
        appendDomainSection(container, document.title || document.filename || "Documento público", rows, true);
    });
    if (report.observed_errors && report.observed_errors.length) {
        appendDomainSection(container, "Falhas parciais", [["Observações", report.observed_errors.join("\n")]]);
    }
    const note = document.createElement("div");
    note.className = "breach-disclaimer";
    note.textContent = "Somente arquivos já públicos são lidos, com limite de 8 MB. Macros e conteúdo incorporado não são executados. Autor e datas são campos declarados pelo próprio arquivo.";
    container.appendChild(note);
}


function formatDocumentSize(value) {

    const bytes = Number(value || 0);
    if (!bytes) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1).replace(".0", "") + " KB";
    return (bytes / (1024 * 1024)).toFixed(1).replace(".0", "") + " MB";
}


function renderDomainHosts(container, findings) {

    const hosts = findings.filter(function (item) { return item.type === "subdomain"; });
    if (!hosts.length) {
        appendDomainEmpty(container, "Nenhum host relacionado foi observado nas fontes de transparência de certificados.");
        return;
    }
    hosts.forEach(function (finding) {
        const card = document.createElement("article");
        card.className = "result-card";
        const source = document.createElement("div");
        source.className = "result-source";
        source.textContent = (finding.sources || []).join(", ") || "Certificate Transparency";
        const value = document.createElement("div");
        value.className = "result-value";
        value.textContent = finding.value;
        const meta = document.createElement("div");
        meta.className = "result-meta";
        meta.textContent = "host observado em certificado público";
        card.appendChild(source);
        card.appendChild(value);
        card.appendChild(meta);
        container.appendChild(card);
    });
}


function appendDomainSection(container, title, rows, linkURLs) {

    const section = document.createElement("section");
    section.className = "domain-data-section";
    const heading = document.createElement("h3");
    heading.textContent = title;
    section.appendChild(heading);
    const list = document.createElement("dl");
    rows.filter(function (row) { return row[1]; }).forEach(function (row) {
        const term = document.createElement("dt");
        term.textContent = row[0];
        const description = document.createElement("dd");
        if (linkURLs && (row[0] === "URL" || row[0] === "URL final")) {
            const link = document.createElement("a");
            link.href = row[1];
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = row[1];
            description.appendChild(link);
        } else {
            description.textContent = row[1];
        }
        list.appendChild(term);
        list.appendChild(description);
    });
    if (!list.children.length) {
        const empty = document.createElement("p");
        empty.className = "domain-data-empty";
        empty.textContent = "não observado";
        section.appendChild(empty);
    } else {
        section.appendChild(list);
    }
    container.appendChild(section);
}


function appendDomainEmpty(container, message) {

    const empty = document.createElement("div");
    empty.className = "results-empty";
    empty.textContent = message;
    container.appendChild(empty);
}


function formatDomainDate(value) {

    if (!value || String(value).startsWith("0001-")) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString("pt-BR");
}


function shortDomainDate(value) {

    if (!value || String(value).startsWith("0001-")) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleDateString("pt-BR");
}


function updateCaseDock() {
    const graphTargetCount = currentCase.investigations.filter(function (investigation) {
        return investigation.target_type !== "cpf";
    }).length;
    caseDockCount.textContent = String(graphTargetCount);
    caseDockButton.hidden = graphTargetCount === 0;
    caseDockButton.setAttribute(
        "aria-label",
        "Abrir grafo de vínculos do caso local · " + graphTargetCount + (graphTargetCount === 1 ? " alvo" : " alvos")
    );
}


function openCaseGraphPanel() {
    if (caseDockButton.hidden) {
        return;
    }
    if (casePanelStandalone && document.body.classList.contains("has-results")) {
        return;
    }
    casePanelStandalone = true;
    caseGraphVisible = true;
    resultsContainer.innerHTML = "";
    investigationPanel.classList.remove("cpf-validation-mode");
    investigationKicker.textContent = "caso local";
    investigationTitle.textContent = "grafo de vínculos";
    panelCaseButton.hidden = true;
    panelStatus.textContent = caseDockCount.textContent + (caseDockCount.textContent === "1" ? " alvo no caso" : " alvos no caso");
    panelStatus.classList.add("visible");
    panelStatus.classList.remove("error");
    document.body.classList.add("has-results");
    investigationPanel.setAttribute("aria-hidden", "false");
    try {
        renderCaseWorkspace(null);
    } catch (error) {
        console.error("Falha ao abrir o grafo de vínculos:", error);
        panelStatus.textContent = "Não foi possível montar o grafo. Feche o painel e tente novamente.";
        panelStatus.classList.add("error");
    }
}


function createCaseButton(label, onClick) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "case-action";
    button.textContent = label;
    button.addEventListener("click", onClick);
    return button;
}


function createCaseInvestigationList(job) {
    const list = document.createElement("div");
    list.className = "case-investigation-list";
    list.setAttribute("aria-label", "Investigações incluídas no caso");
    currentCase.investigations.forEach(function (investigation) {
        const row = document.createElement("div");
        row.className = "case-investigation-row";
        const copy = document.createElement("div");
        copy.className = "case-investigation-copy";
        const target = document.createElement("strong");
        target.textContent = investigation.target;
        const type = document.createElement("span");
        type.textContent = caseTargetTypeLabel(investigation.target_type);
        copy.appendChild(target);
        copy.appendChild(type);

        const removeButton = document.createElement("button");
        removeButton.type = "button";
        removeButton.className = "case-investigation-remove";
        removeButton.textContent = "Remover";
        removeButton.setAttribute("aria-label", "Remover " + investigation.target + " do caso");
        removeButton.addEventListener("click", function () {
            if (!window.confirm("Remover esta investigação do caso local?")) {
                return;
            }
            currentCase = window.HeisenbergCases.removeInvestigation(currentCase, investigation.id);
            caseSessionAvailable = saveTemporaryCase(currentCase);
            if (currentCase.investigations.length === 0) {
                caseGraphVisible = false;
            }
            renderCaseWorkspace(job);
            setStatus("Investigação removida do caso local.", false);
        });
        row.appendChild(copy);
        row.appendChild(removeButton);
        list.appendChild(row);
    });
    return list;
}


function caseTargetTypeLabel(type) {
    return {
        cpf: "CPF",
        cnpj: "CNPJ",
        email: "Email",
        person: "Pessoa",
        username: "Username",
        domain: "Domínio",
        url: "URL"
    }[type] || "Investigação";
}


function downloadCaseFile(caseFile) {
    const content = window.HeisenbergCases.serializeCase(caseFile);
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const safeName = (caseFile.title || "caso-heisenberg")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .replace(/[^a-zA-Z0-9_-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .toLowerCase() || "caso-heisenberg";
    link.href = url;
    link.download = safeName + ".heisenberg.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1_000);
}


function importCaseFile(job) {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json,.heisenberg.json,application/json";
    input.addEventListener("change", async function () {
        const file = input.files && input.files[0];
        if (!file) {
            return;
        }
        try {
            currentCase = window.HeisenbergCases.parseCase(await file.text());
            caseSessionAvailable = saveTemporaryCase(currentCase);
            caseGraphVisible = true;
            caseGraphStateFilter = "all";
            renderCaseWorkspace(job);
            setStatus(
                "Caso importado com " + currentCase.investigations.length + " investigação(ões)" +
                (caseSessionAvailable ? " e salvo nesta sessão." : ". Exporte-o para preservar os dados."),
                !caseSessionAvailable
            );
        } catch (error) {
            setStatus("Erro ao importar: " + error.message, true);
        }
    });
    input.click();
}


function renderCaseGraph(caseFile) {
    const completeGraph = window.HeisenbergCases.buildGraph(caseFile);
    const graph = window.HeisenbergCases.filterGraph(completeGraph, caseGraphStateFilter);
    const nodeById = new Map(graph.nodes.map(function (node) { return [node.id, node]; }));
    const section = document.createElement("section");
    section.className = "case-graph";

    const heading = document.createElement("div");
    heading.className = "case-graph-heading";
    const headingCopy = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = "Mapa de relações";
    const summary = document.createElement("span");
    summary.textContent = graph.nodes.length + (graph.nodes.length === 1 ? " item conectado por " : " itens conectados por ") +
        graph.edges.length + (graph.edges.length === 1 ? " relação" : " relações") +
        (caseGraphStateFilter === "all" ? "" : " neste filtro");
    headingCopy.appendChild(title);
    headingCopy.appendChild(summary);

    const viewSwitch = document.createElement("div");
    viewSwitch.className = "graph-view-switch";
    const mapButton = createGraphViewButton("Mapa", true);
    const listButton = createGraphViewButton("Lista", false);
    const caseTimelineEvents = caseFile.investigations.reduce(function (all, investigation) {
        return all.concat(Array.isArray(investigation.timeline) ? investigation.timeline : []);
    }, []);
    const timelineButton = createGraphViewButton("Tempo (" + caseTimelineEvents.length + ")", false);
    const comparableInvestigations = caseFile.investigations.filter(function (investigation) {
        return investigation.target_type !== "cpf";
    });
    const comparisonButton = createGraphViewButton("Comparar", false);
    comparisonButton.disabled = comparableInvestigations.length < 2;
    comparisonButton.title = comparisonButton.disabled
        ? "Adicione dois alvos não-CPF ao caso para comparar"
        : "Comparar dois alvos do caso";
    viewSwitch.appendChild(mapButton);
    viewSwitch.appendChild(listButton);
    viewSwitch.appendChild(timelineButton);
    viewSwitch.appendChild(comparisonButton);

    const headingActions = document.createElement("div");
    headingActions.className = "graph-heading-actions";
    const filterSelect = document.createElement("select");
    filterSelect.className = "graph-filter-select";
    filterSelect.setAttribute("aria-label", "Filtrar relações por estado");
    [
        ["all", "Todas"],
        ["verified", "Verificadas"],
        ["observed", "Observadas"],
        ["derived", "Derivadas"],
        ["contradicted", "Contraditórias"]
    ].forEach(function (entry) {
        const option = document.createElement("option");
        option.value = entry[0];
        option.textContent = entry[1];
        option.selected = entry[0] === caseGraphStateFilter;
        filterSelect.appendChild(option);
    });
    filterSelect.addEventListener("change", function () {
        caseGraphStateFilter = filterSelect.value;
        renderCaseWorkspace(casePanelStandalone ? null : lastCompletedJob);
    });
    const saveGraphButton = document.createElement("button");
    saveGraphButton.type = "button";
    saveGraphButton.className = "graph-save-button";
    saveGraphButton.textContent = "Salvar mapa";
    saveGraphButton.disabled = graph.nodes.length === 0;
    headingActions.appendChild(filterSelect);
    headingActions.appendChild(viewSwitch);
    headingActions.appendChild(saveGraphButton);
    heading.appendChild(headingCopy);
    heading.appendChild(headingActions);
    section.appendChild(heading);

    const legend = document.createElement("div");
    legend.className = "graph-legend";
    [
        ["verified", "Verificado"],
        ["observed", "Observado"],
        ["derived", "Derivado"],
        ["contradicted", "Contraditório"]
    ].forEach(function (entry) {
        const item = document.createElement("span");
        const marker = document.createElement("i");
        marker.className = "graph-legend-marker graph-legend-" + entry[0];
        item.appendChild(marker);
        item.appendChild(document.createTextNode(entry[1]));
        legend.appendChild(item);
    });
    section.appendChild(legend);

    if (graph.nodes.length === 0) {
        const empty = document.createElement("p");
        empty.className = "graph-empty";
        empty.textContent = "Nenhuma relação corresponde ao filtro selecionado.";
        section.appendChild(empty);
        caseContainer.appendChild(section);
        return;
    }

    const mapPanel = document.createElement("div");
    mapPanel.className = "graph-map-panel";
    const viewport = document.createElement("div");
    viewport.className = "case-graph-viewport";
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const layout = window.HeisenbergGraphView.layoutGraph(graph);
    svg.setAttribute("viewBox", "0 0 1040 " + layout.height);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Mapa de relações do caso " + caseFile.title);
    saveGraphButton.addEventListener("click", function () {
        downloadGraphSVG(svg, caseFile.title);
    });

    const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
    const pattern = document.createElementNS("http://www.w3.org/2000/svg", "pattern");
    pattern.setAttribute("id", "graphDotPattern");
    pattern.setAttribute("width", "22");
    pattern.setAttribute("height", "22");
    pattern.setAttribute("patternUnits", "userSpaceOnUse");
    const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    dot.setAttribute("cx", "1");
    dot.setAttribute("cy", "1");
    dot.setAttribute("r", "1");
    dot.setAttribute("class", "graph-grid-dot");
    pattern.appendChild(dot);
    defs.appendChild(pattern);
    svg.appendChild(defs);
    const background = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    background.setAttribute("width", "1040");
    background.setAttribute("height", String(layout.height));
    background.setAttribute("fill", "url(#graphDotPattern)");
    svg.appendChild(background);

    graph.edges.forEach(function (edge) {
        const from = layout.positions.get(edge.from);
        const to = layout.positions.get(edge.to);
        if (!from || !to) {
            return;
        }
        const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
        const middle = (from.x + to.x) / 2;
        line.setAttribute("d", "M " + (from.x + 132) + " " + from.y + " C " + middle + " " + from.y + ", " + middle + " " + to.y + ", " + (to.x - 132) + " " + to.y);
        line.setAttribute("class", "graph-edge graph-edge-" + edge.state + " graph-relation-visual");
        line.setAttribute("data-from", edge.from);
        line.setAttribute("data-to", edge.to);
        svg.appendChild(line);

        const endDot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        endDot.setAttribute("cx", String(to.x - 132));
        endDot.setAttribute("cy", String(to.y));
        endDot.setAttribute("r", "3");
        endDot.setAttribute("class", "graph-edge-end graph-edge-end-" + edge.state + " graph-relation-visual");
        endDot.setAttribute("data-from", edge.from);
        endDot.setAttribute("data-to", edge.to);
        svg.appendChild(endDot);

        const labelWidth = Math.max(62, Math.min(138, edge.label.length * 6.2 + 18));
        const labelY = (from.y + to.y) / 2;
        const labelGroup = document.createElementNS("http://www.w3.org/2000/svg", "g");
        labelGroup.setAttribute("class", "graph-edge-label graph-relation-visual");
        labelGroup.setAttribute("data-from", edge.from);
        labelGroup.setAttribute("data-to", edge.to);
        const labelBackground = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        labelBackground.setAttribute("x", String(middle - labelWidth / 2));
        labelBackground.setAttribute("y", String(labelY - 9));
        labelBackground.setAttribute("width", String(labelWidth));
        labelBackground.setAttribute("height", "18");
        labelBackground.setAttribute("rx", "9");
        const labelText = document.createElementNS("http://www.w3.org/2000/svg", "text");
        labelText.setAttribute("x", String(middle));
        labelText.setAttribute("y", String(labelY + 3));
        labelText.setAttribute("text-anchor", "middle");
        labelText.textContent = window.HeisenbergGraphView.truncate(edge.label, 20);
        labelGroup.appendChild(labelBackground);
        labelGroup.appendChild(labelText);
        svg.appendChild(labelGroup);
    });

    const detailPanel = document.createElement("div");
    detailPanel.className = "graph-detail-panel";
    detailPanel.setAttribute("aria-live", "polite");
    updateGraphDetail(detailPanel, null, []);

    graph.nodes.forEach(function (node) {
        const position = layout.positions.get(node.id);
        const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
        group.setAttribute("class", "graph-node graph-node-" + node.kind);
        group.setAttribute("data-node-id", node.id);
        group.setAttribute("role", "button");
        group.setAttribute("tabindex", "0");
        group.setAttribute("aria-label", node.label + (node.detail ? ", " + node.detail : ""));
        const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        rect.setAttribute("x", position.x - 132);
        rect.setAttribute("y", position.y - 32);
        rect.setAttribute("width", "264");
        rect.setAttribute("height", "64");
        rect.setAttribute("rx", "7");
        const accent = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        accent.setAttribute("x", position.x - 132);
        accent.setAttribute("y", position.y - 32);
        accent.setAttribute("width", "4");
        accent.setAttribute("height", "64");
        accent.setAttribute("rx", "2");
        accent.setAttribute("class", "graph-node-accent");
        const icon = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        icon.setAttribute("cx", position.x - 105);
        icon.setAttribute("cy", position.y);
        icon.setAttribute("r", "14");
        icon.setAttribute("class", "graph-node-icon");
        const iconText = document.createElementNS("http://www.w3.org/2000/svg", "text");
        iconText.setAttribute("x", position.x - 105);
        iconText.setAttribute("y", position.y + 4);
        iconText.setAttribute("text-anchor", "middle");
        iconText.setAttribute("class", "graph-node-icon-text");
        iconText.textContent = window.HeisenbergGraphView.nodeInitial(node);
        const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
        label.setAttribute("x", position.x - 80);
        label.setAttribute("y", position.y - 5);
        label.setAttribute("class", "graph-node-label");
        label.textContent = window.HeisenbergGraphView.truncate(node.label, 30);
        const detail = document.createElementNS("http://www.w3.org/2000/svg", "text");
        detail.setAttribute("x", position.x - 80);
        detail.setAttribute("y", position.y + 14);
        detail.setAttribute("class", "graph-node-detail");
        detail.textContent = window.HeisenbergGraphView.truncate(node.detail || window.HeisenbergGraphView.kindLabel(node.kind), 34);
        const tooltip = document.createElementNS("http://www.w3.org/2000/svg", "title");
        tooltip.textContent = node.label + (node.detail ? " — " + node.detail : "");
        group.appendChild(rect);
        group.appendChild(accent);
        group.appendChild(icon);
        group.appendChild(iconText);
        group.appendChild(label);
        group.appendChild(detail);
        group.appendChild(tooltip);
        const selectNode = function () {
            const connections = window.HeisenbergGraphView.connectionsForNode(graph, node.id);
            focusGraphNode(svg, node.id, connections);
            updateGraphDetail(detailPanel, node, connections);
        };
        group.addEventListener("click", selectNode);
        group.addEventListener("keydown", function (event) {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                selectNode();
            }
        });
        svg.appendChild(group);
    });

    background.addEventListener("click", function () {
        focusGraphNode(svg, "", []);
        updateGraphDetail(detailPanel, null, []);
    });

    viewport.appendChild(svg);
    mapPanel.appendChild(viewport);
    mapPanel.appendChild(detailPanel);
    section.appendChild(mapPanel);

    const listPanel = document.createElement("div");
    listPanel.className = "graph-list-panel";
    listPanel.hidden = true;
    graph.edges.forEach(function (edge) {
        const from = nodeById.get(edge.from);
        const to = nodeById.get(edge.to);
        if (!from || !to) {
            return;
        }
        const row = document.createElement("div");
        row.className = "graph-relation-row";
        const relation = document.createElement("div");
        relation.className = "graph-relation-copy";
        const relationTitle = document.createElement("strong");
        relationTitle.textContent = from.label + " → " + to.label;
        const relationMeta = document.createElement("span");
        relationMeta.textContent = edge.label;
        relation.appendChild(relationTitle);
        relation.appendChild(relationMeta);
        const state = document.createElement("span");
        state.className = "graph-state graph-state-" + edge.state;
        state.textContent = window.HeisenbergGraphView.stateLabel(edge.state);
        row.appendChild(relation);
        row.appendChild(state);
        listPanel.appendChild(row);
    });
    section.appendChild(listPanel);

    const timelinePanel = document.createElement("div");
    timelinePanel.className = "graph-timeline-panel";
    timelinePanel.hidden = true;
    if (caseTimelineEvents.length) {
        renderInvestigationTimeline(caseTimelineEvents, timelinePanel);
    } else {
        const timelineEmpty = document.createElement("p");
        timelineEmpty.className = "graph-empty";
        timelineEmpty.textContent = "Os alvos deste caso ainda não possuem datas públicas observadas.";
        timelinePanel.appendChild(timelineEmpty);
    }
    section.appendChild(timelinePanel);

    const comparisonPanel = document.createElement("div");
    comparisonPanel.className = "graph-comparison-panel";
    comparisonPanel.hidden = true;
    if (comparableInvestigations.length >= 2) {
        renderCaseComparison(caseFile, comparableInvestigations, comparisonPanel);
    } else {
        const comparisonEmpty = document.createElement("p");
        comparisonEmpty.className = "graph-empty";
        comparisonEmpty.textContent = "Adicione ao menos dois alvos não-CPF para comparar evidências.";
        comparisonPanel.appendChild(comparisonEmpty);
    }
    section.appendChild(comparisonPanel);

    mapButton.addEventListener("click", function () {
        mapPanel.hidden = false;
        legend.hidden = false;
        listPanel.hidden = true;
        timelinePanel.hidden = true;
        comparisonPanel.hidden = true;
        filterSelect.hidden = false;
        saveGraphButton.hidden = false;
        setGraphViewButtons(mapButton, listButton, timelineButton, comparisonButton);
    });
    listButton.addEventListener("click", function () {
        mapPanel.hidden = true;
        legend.hidden = true;
        listPanel.hidden = false;
        timelinePanel.hidden = true;
        comparisonPanel.hidden = true;
        filterSelect.hidden = false;
        saveGraphButton.hidden = true;
        setGraphViewButtons(listButton, mapButton, timelineButton, comparisonButton);
    });
    timelineButton.addEventListener("click", function () {
        mapPanel.hidden = true;
        legend.hidden = true;
        listPanel.hidden = true;
        timelinePanel.hidden = false;
        comparisonPanel.hidden = true;
        filterSelect.hidden = true;
        saveGraphButton.hidden = true;
        setGraphViewButtons(timelineButton, mapButton, listButton, comparisonButton);
    });
    comparisonButton.addEventListener("click", function () {
        if (comparisonButton.disabled) {
            return;
        }
        mapPanel.hidden = true;
        legend.hidden = true;
        listPanel.hidden = true;
        timelinePanel.hidden = true;
        comparisonPanel.hidden = false;
        filterSelect.hidden = true;
        saveGraphButton.hidden = true;
        setGraphViewButtons(comparisonButton, mapButton, listButton, timelineButton);
    });
    caseContainer.appendChild(section);
}


function renderCaseComparison(caseFile, investigations, container) {
    const controls = document.createElement("div");
    controls.className = "comparison-controls";
    const leftField = createComparisonSelect("Alvo A", investigations, investigations[0].id);
    const rightField = createComparisonSelect("Alvo B", investigations, investigations[1].id);
    controls.appendChild(leftField.wrapper);
    controls.appendChild(rightField.wrapper);

    const output = document.createElement("div");
    output.className = "comparison-output";
    output.setAttribute("aria-live", "polite");
    container.appendChild(controls);
    container.appendChild(output);

    function update() {
        if (leftField.select.value === rightField.select.value) {
            const alternative = investigations.find(function (item) {
                return item.id !== leftField.select.value;
            });
            if (alternative) {
                rightField.select.value = alternative.id;
            }
        }
        output.innerHTML = "";
        let comparison;
        try {
            comparison = window.HeisenbergCases.compareInvestigations(
                caseFile,
                leftField.select.value,
                rightField.select.value
            );
        } catch (error) {
            const warning = document.createElement("p");
            warning.className = "graph-empty";
            warning.textContent = error.message;
            output.appendChild(warning);
            return;
        }

        const metrics = document.createElement("dl");
        metrics.className = "comparison-metrics";
        [
            [String(comparison.shared.length), "em comum"],
            [String(comparison.left_only.length), "só em A"],
            [String(comparison.right_only.length), "só em B"]
        ].forEach(function (entry) {
            const metric = document.createElement("div");
            const value = document.createElement("dd");
            const label = document.createElement("dt");
            value.textContent = entry[0];
            label.textContent = entry[1];
            metric.appendChild(value);
            metric.appendChild(label);
            metrics.appendChild(metric);
        });
        output.appendChild(metrics);

        output.appendChild(createComparisonSignalSection(
            "Sinais em comum",
            comparison.shared,
            "Nenhum sinal idêntico foi observado nos dois alvos."
        ));

        if (comparison.distinct_categories.length) {
            const distinct = document.createElement("div");
            distinct.className = "comparison-distinct";
            const distinctTitle = document.createElement("h4");
            distinctTitle.textContent = "Valores diferentes na mesma categoria";
            const distinctList = document.createElement("ul");
            comparison.distinct_categories.forEach(function (group) {
                const item = document.createElement("li");
                const category = document.createElement("span");
                category.textContent = comparisonCategoryLabel(group.category);
                const values = document.createElement("strong");
                values.textContent = group.left.slice(0, 3).map(function (signal) { return signal.value; }).join(", ") +
                    " ↔ " + group.right.slice(0, 3).map(function (signal) { return signal.value; }).join(", ");
                item.appendChild(category);
                item.appendChild(values);
                distinctList.appendChild(item);
            });
            distinct.appendChild(distinctTitle);
            distinct.appendChild(distinctList);
            output.appendChild(distinct);
        }

        const exclusiveGrid = document.createElement("div");
        exclusiveGrid.className = "comparison-exclusive-grid";
        exclusiveGrid.appendChild(createComparisonSignalSection(
            "Somente A · " + comparison.left.target,
            comparison.left_only,
            "Nenhum sinal exclusivo."
        ));
        exclusiveGrid.appendChild(createComparisonSignalSection(
            "Somente B · " + comparison.right.target,
            comparison.right_only,
            "Nenhum sinal exclusivo."
        ));
        output.appendChild(exclusiveGrid);

        const note = document.createElement("p");
        note.className = "comparison-note";
        note.textContent = "Coincidências indicam correlação entre evidências públicas; não confirmam identidade por si só.";
        output.appendChild(note);
    }

    leftField.select.addEventListener("change", update);
    rightField.select.addEventListener("change", update);
    update();
}


function createComparisonSelect(labelText, investigations, selectedId) {
    const wrapper = document.createElement("label");
    wrapper.className = "comparison-field";
    const label = document.createElement("span");
    label.textContent = labelText;
    const select = document.createElement("select");
    select.setAttribute("aria-label", labelText + " da comparação");
    investigations.forEach(function (investigation) {
        const option = document.createElement("option");
        option.value = investigation.id;
        option.textContent = investigation.target + " · " + caseTargetTypeLabel(investigation.target_type);
        option.selected = investigation.id === selectedId;
        select.appendChild(option);
    });
    wrapper.appendChild(label);
    wrapper.appendChild(select);
    return { wrapper: wrapper, select: select };
}


function createComparisonSignalSection(titleText, signals, emptyText) {
    const section = document.createElement("section");
    section.className = "comparison-signal-section";
    const title = document.createElement("h4");
    title.textContent = titleText;
    section.appendChild(title);
    if (!signals.length) {
        const empty = document.createElement("p");
        empty.textContent = emptyText;
        section.appendChild(empty);
        return section;
    }
    const list = document.createElement("ul");
    signals.slice(0, 100).forEach(function (signal) {
        const item = document.createElement("li");
        const value = document.createElement("strong");
        value.textContent = signal.value;
        const meta = document.createElement("span");
        const metaParts = [comparisonCategoryLabel(signal.category)];
        if (signal.left_state || signal.right_state) {
            metaParts.push(
                "A " + comparisonStateLabel(signal.left_state) +
                " / B " + comparisonStateLabel(signal.right_state)
            );
        } else if (signal.state) {
            metaParts.push(comparisonStateLabel(signal.state));
        }
        if (signal.sources && signal.sources.length) {
            metaParts.push(signal.sources.join(", "));
        }
        meta.textContent = metaParts.join(" · ");
        item.appendChild(value);
        item.appendChild(meta);
        list.appendChild(item);
    });
    section.appendChild(list);
    return section;
}


function comparisonCategoryLabel(category) {
    return {
        domain: "domínio",
        profile: "perfil público",
        username: "nome de usuário",
        network: "infraestrutura",
        organization: "organização",
        location: "localidade",
        package: "pacote",
        evidence: "evidência"
    }[category] || "evidência";
}


function comparisonStateLabel(state) {
    return {
        verified: "verificado",
        corroborated: "corroborado",
        derived: "derivado",
        contradicted: "contraditório",
        observed: "observado"
    }[state] || "observado";
}


function createGraphViewButton(label, active) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "graph-view-button" + (active ? " active" : "");
    button.textContent = label;
    button.setAttribute("aria-pressed", String(active));
    return button;
}


function setGraphViewButtons(active) {
    active.classList.add("active");
    active.setAttribute("aria-pressed", "true");
    Array.prototype.slice.call(arguments, 1).forEach(function (inactive) {
        inactive.classList.remove("active");
        inactive.setAttribute("aria-pressed", "false");
    });
}


function focusGraphNode(svg, nodeId, connections) {
    const connectedIds = new Set([nodeId]);
    connections.forEach(function (connection) {
        connectedIds.add(connection.node.id);
    });
    svg.querySelectorAll(".graph-node").forEach(function (element) {
        const id = element.getAttribute("data-node-id") || "";
        element.classList.toggle("graph-node-selected", id === nodeId);
        element.classList.toggle("graph-node-connected", !!nodeId && id !== nodeId && connectedIds.has(id));
        element.classList.toggle("graph-node-muted", !!nodeId && !connectedIds.has(id));
    });
    svg.querySelectorAll(".graph-relation-visual").forEach(function (element) {
        const isConnected = element.getAttribute("data-from") === nodeId || element.getAttribute("data-to") === nodeId;
        element.classList.toggle("graph-relation-highlighted", !!nodeId && isConnected);
        element.classList.toggle("graph-relation-muted", !!nodeId && !isConnected);
    });
}


function updateGraphDetail(container, node, connections) {
    container.innerHTML = "";
    const label = document.createElement("strong");
    const detail = document.createElement("span");
    if (!node) {
        label.textContent = "Detalhes do vínculo";
        detail.textContent = "Selecione um item para isolar suas conexões diretas.";
    } else {
        label.textContent = node.label;
        detail.textContent = window.HeisenbergGraphView.kindLabel(node.kind) + (node.detail ? " · " + node.detail : "") +
            " · " + connections.length + (connections.length === 1 ? " vínculo direto" : " vínculos diretos");
    }
    container.appendChild(label);
    container.appendChild(detail);
    const sourceURL = node ? safeGraphURL(node.url) : "";
    if (sourceURL) {
        const link = document.createElement("a");
        link.className = "graph-detail-link";
        link.href = sourceURL;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Abrir fonte ↗";
        container.appendChild(link);
    }
    if (node && connections.length) {
        const relationList = document.createElement("ul");
        relationList.className = "graph-detail-relations";
        connections.forEach(function (connection) {
            const item = document.createElement("li");
            const direction = connection.direction === "outgoing" ? "→" : "←";
            item.textContent = direction + " " + connection.edge.label + ": " + connection.node.label;
            relationList.appendChild(item);
        });
        container.appendChild(relationList);
    }
}


function safeGraphURL(value) {
    try {
        const url = new URL(String(value || ""));
        return url.protocol === "http:" || url.protocol === "https:" ? url.href : "";
    } catch (error) {
        return "";
    }
}


function downloadGraphSVG(svg, title) {
    const clone = svg.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    const style = document.createElementNS("http://www.w3.org/2000/svg", "style");
    style.textContent = [
        ".graph-grid-dot{fill:#273238;opacity:.58}",
        ".graph-edge{fill:none;stroke:#58666d;stroke-width:1.15}",
        ".graph-edge-verified,.graph-edge-corroborated{stroke:#619073}",
        ".graph-edge-derived{stroke:#6c8295;stroke-dasharray:3 3}",
        ".graph-edge-contradicted{stroke:#a66464;stroke-dasharray:5 4}",
        ".graph-edge-end{fill:#58666d}",
        ".graph-edge-label rect{fill:#10191e;stroke:#303d43}",
        ".graph-edge-label text{fill:#87959b;font:10px Arial,sans-serif}",
        ".graph-node>rect:first-child{fill:#111a20;stroke:#39464d}",
        ".graph-node-accent{fill:#64757c;stroke:none}",
        ".graph-node-target .graph-node-accent{fill:#68a0ac}",
        ".graph-node-source .graph-node-accent{fill:#77838e}",
        ".graph-node-status .graph-node-accent{fill:#67a078}",
        ".graph-node-icon{fill:#202c32;stroke:#46565e}",
        ".graph-node-icon-text{fill:#e0e6e8;font:700 10px Arial,sans-serif}",
        ".graph-node-label{fill:#e1e6e8;font:600 11.5px Arial,sans-serif}",
        ".graph-node-detail{fill:#7f8e95;font:9.5px Arial,sans-serif}"
    ].join("");
    clone.insertBefore(style, clone.firstChild);
    const content = new XMLSerializer().serializeToString(clone);
    const blob = new Blob([content], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const safeName = String(title || "mapa-de-relacoes")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .replace(/[^a-zA-Z0-9_-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .toLowerCase() || "mapa-de-relacoes";
    link.href = url;
    link.download = safeName + "-vinculos.svg";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1_000);
    setStatus("Mapa de vínculos salvo em SVG.", false);
}


function appendPivotSummary(pivots) {

    if (!pivots || (pivots.scheduled === 0 && pivots.skipped_duplicate === 0 && pivots.skipped_budget === 0 && pivots.skipped_depth === 0)) {
        return;
    }

    const card = document.createElement("article");
    card.className = "result-card pivot-summary";
    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = "Controle de pivôs";
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "Concluídos", String(pivots.completed || 0));
    appendBreachMetric(metrics, "Orçamento usado", (pivots.scheduled || 0) + "/" + (pivots.target_budget || 0));
    appendBreachMetric(metrics, "Profundidade", (pivots.deepest_level || 0) + "/" + (pivots.max_depth || 0));
    const skipped = (pivots.skipped_duplicate || 0) + (pivots.skipped_budget || 0) + (pivots.skipped_depth || 0);
    appendBreachMetric(metrics, "Descartados", String(skipped));
    card.appendChild(metrics);

    const explanation = document.createElement("p");
    explanation.className = "breach-message";
    explanation.textContent = skipped > 0
        ? "Alvos repetidos ou acima dos limites foram ignorados para manter a investigação controlada."
        : "Todos os alvos derivados ficaram dentro dos limites configurados.";
    card.appendChild(explanation);
    resultsContainer.appendChild(card);
}


function appendTraceability(job) {
    const coverage = Array.isArray(job.coverage) ? job.coverage : [];
    const passportsByID = new Map();
    (job.findings || []).forEach(function (finding) {
        (finding.passports || []).forEach(function (passport) {
            passportsByID.set(passport.id, passport);
        });
    });
    (job.evidence || []).forEach(function (evidence) {
        if (evidence.passport) {
            passportsByID.set(evidence.passport.id, evidence.passport);
        }
    });
    const passports = Array.from(passportsByID.values());
    if (coverage.length === 0 && passports.length === 0) {
        return;
    }

    const details = document.createElement("details");
    details.className = "traceability-panel";
    const summary = document.createElement("summary");
    summary.textContent = "rastreabilidade · " + passports.length +
        (passports.length === 1 ? " passaporte" : " passaportes") +
        " · " + coverage.length + " fontes";
    details.appendChild(summary);

    const body = document.createElement("div");
    body.className = "traceability-body";
    if (coverage.length > 0) {
        const counts = coverage.reduce(function (result, item) {
            result[item.state] = (result[item.state] || 0) + 1;
            return result;
        }, {});
        const heading = document.createElement("div");
        heading.className = "traceability-heading";
        heading.textContent = "cobertura desta consulta";
        body.appendChild(heading);

        const metrics = document.createElement("div");
        metrics.className = "traceability-metrics";
        [
            ["confirmado", counts.confirmed || 0, "confirmed"],
            ["sem resultado", counts.no_result || 0, "no_result"],
            ["inconclusivo", counts.unconfirmed || 0, "unconfirmed"],
            ["indisponível", counts.unavailable || 0, "unavailable"]
        ].forEach(function (entry) {
            const metric = document.createElement("span");
            metric.dataset.state = entry[2];
            metric.textContent = entry[1] + " " + entry[0];
            metrics.appendChild(metric);
        });
        body.appendChild(metrics);

        const matrix = document.createElement("div");
        matrix.className = "coverage-matrix";
        coverage.forEach(function (source) {
            const row = document.createElement("div");
            row.className = "coverage-row";
            row.dataset.state = source.state || "unchecked";
            const identity = document.createElement("div");
            const label = document.createElement("strong");
            label.textContent = source.label || source.id;
            const group = document.createElement("span");
            group.textContent = source.group || "geral";
            identity.append(label, group);
            const result = document.createElement("div");
            result.className = "coverage-result";
            result.textContent = sourceHealthLabel(source.state) +
                (source.duration_ms ? " · " + source.duration_ms + " ms" : "") +
                (source.result_count ? " · " + source.result_count + " resultado(s)" : "");
            row.append(identity, result);
            matrix.appendChild(row);
        });
        body.appendChild(matrix);
    }

    if (passports.length > 0) {
        const heading = document.createElement("div");
        heading.className = "traceability-heading passport-heading";
        heading.textContent = "passaportes das evidências";
        body.appendChild(heading);
        const list = document.createElement("div");
        list.className = "passport-list";
        passports.forEach(function (passport) {
            const row = document.createElement("div");
            row.className = "passport-row";
            const title = document.createElement("div");
            const value = document.createElement("strong");
            value.textContent = passport.entity_value || passport.entity_type || "evidência";
            const source = document.createElement("span");
            source.textContent = passport.source || "fonte não informada";
            title.append(value, source);
            const technical = document.createElement("code");
            technical.textContent = passport.id + " · sha256 " + String(passport.content_sha256 || "").slice(0, 16) + "…";
            const dates = document.createElement("span");
            dates.textContent = "observado " + formatTraceabilityDate(passport.observed_at) +
                " · revisar após " + formatTraceabilityDate(passport.fresh_until);
            row.append(title, technical, dates);
            const sourceURL = safeGraphURL(passport.source_url);
            if (sourceURL) {
                const link = document.createElement("a");
                link.href = sourceURL;
                link.target = "_blank";
                link.rel = "noopener noreferrer";
                link.textContent = "fonte ↗";
                row.appendChild(link);
            }
            list.appendChild(row);
        });
        body.appendChild(list);
    }

    details.appendChild(body);
    resultsContainer.appendChild(details);
}


function formatTraceabilityDate(value) {
    const date = new Date(value);
    if (!value || Number.isNaN(date.getTime())) {
        return "não informado";
    }
    return new Intl.DateTimeFormat("pt-BR", {
        dateStyle: "short", timeStyle: "short"
    }).format(date);
}


function appendReportExport(job) {

    if (!job || !job.id) {
        return;
    }

    const toolbar = document.createElement("section");
    toolbar.className = "report-export";
    toolbar.setAttribute("aria-label", "Exportar relatório");

    const copy = document.createElement("div");
    copy.className = "report-export-copy";
    const heading = document.createElement("strong");
    heading.textContent = "Relatório";
    const description = document.createElement("span");
    description.textContent = "Leitura humana, evidências tabulares e formatos de interoperabilidade.";
    copy.appendChild(heading);
    copy.appendChild(description);

    const controls = document.createElement("div");
    controls.className = "report-export-controls";
    [
        ["pdf", "visual", "PDF visual"],
        ["pdf", "technical", "PDF técnico"],
        ["json", "technical", "JSON técnico"],
        ["csv", "technical", "CSV evidências"],
        ["relations", "technical", "CSV relações"],
        ["markdown", "technical", "Markdown"],
        ["stix", "technical", "STIX 2.1"],
        ["zip", "technical", "Pacote ZIP"]
    ].forEach(function (entry) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "report-export-button";
        button.textContent = entry[2];
        button.addEventListener("click", function () {
            downloadReport(job.id, entry[0], entry[1], button, message);
        });
        controls.appendChild(button);
    });

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "report-export-button danger";
    deleteButton.textContent = "Excluir investigação";
    deleteButton.addEventListener("click", function () {
        deleteInvestigation(job.id, deleteButton, message);
    });
    controls.appendChild(deleteButton);

    const message = document.createElement("span");
    message.className = "report-export-message";
    message.setAttribute("role", "status");
    message.setAttribute("aria-live", "polite");

    toolbar.appendChild(copy);
    toolbar.appendChild(controls);
    toolbar.appendChild(message);
    resultsContainer.appendChild(toolbar);
}


async function deleteInvestigation(jobId, button, message) {

    if (!window.confirm("Excluir permanentemente esta investigação da memória do servidor?")) {
        return;
    }
    button.disabled = true;
    button.textContent = "Excluindo...";
    try {
        const response = await apiFetch(API_BASE + "/investigate/" + encodeURIComponent(jobId), { method: "DELETE" });
        if (!response.ok) {
            const body = await safeJson(response);
            throw new Error(body.error || ("falha ao excluir (status " + response.status + ")"));
        }
        resultsContainer.innerHTML = "";
        setStatus("Investigação excluída.", false);
    } catch (error) {
        message.textContent = "Erro: " + error.message;
        button.disabled = false;
        button.textContent = "Excluir investigação";
    }
}


async function downloadReport(jobId, format, view, button, message) {

    const originalLabel = button.textContent;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    button.textContent = "Preparando...";
    message.textContent = "";

    try {
        const response = await apiFetch(
            API_BASE + "/investigate/" + encodeURIComponent(jobId) + "/export/" + format +
            "?view=" + encodeURIComponent(view)
        );
        if (!response.ok) {
            const body = await safeJson(response);
            throw new Error(body.error || ("falha ao exportar (status " + response.status + ")"));
        }

        const blob = await response.blob();
        const disposition = response.headers.get("Content-Disposition") || "";
        const match = disposition.match(/filename="?([^";]+)"?/i);
        const filename = match ? match[1] : "heisenberg-report-" + view + "." + format;
        const downloadURL = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = downloadURL;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(function () { URL.revokeObjectURL(downloadURL); }, 1_000);
        message.textContent = "Download iniciado.";
    } catch (error) {
        console.error("Falha ao exportar relatório:", error);
        message.textContent = "Erro: " + error.message;
    } finally {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        button.textContent = originalLabel;
    }
}


function renderCPFReport(report) {

    if (!report || !report.valid) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "O CPF não pôde ser validado localmente.";
        resultsContainer.appendChild(empty);
        return;
    }

    const card = document.createElement("article");
    card.className = "result-card breach-summary clear";
    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = "Estrutura matemática válida";
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "CPF", report.masked_cpf);
    appendBreachMetric(metrics, "Dígitos verificadores", "Válidos");
    appendBreachMetric(metrics, "Consulta cadastral", "Não realizada");
    card.appendChild(metrics);

    const detail = document.createElement("p");
    detail.className = "breach-message";
    detail.textContent = "O cálculo dos dígitos confere. Isso não informa se o documento está ativo, regular ou vinculado a uma pessoa.";
    card.appendChild(detail);
    resultsContainer.appendChild(card);

    const privacy = document.createElement("div");
    privacy.className = "breach-disclaimer";
    privacy.textContent = "Nenhuma base externa foi consultada. A situação cadastral só pode ser conferida no serviço oficial.";
    resultsContainer.appendChild(privacy);

    const officialLink = document.createElement("a");
    officialLink.className = "cpf-official-link";
    officialLink.href = RECEITA_CPF_URL;
    officialLink.target = "_blank";
    officialLink.rel = "noopener noreferrer";
    officialLink.textContent = "Consultar situação na Receita ↗";
    resultsContainer.appendChild(officialLink);
}


function renderCNPJReport(report, findings) {

    if (!report) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "A fonte empresarial não retornou um relatório.";
        resultsContainer.appendChild(empty);
        return;
    }

    const card = document.createElement("article");
    card.className = "result-card breach-summary " +
        (report.status === "found" ? "clear" : report.status === "not_found" ? "warning" : "error");
    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = report.status === "found"
        ? (report.trade_name || report.legal_name || "Empresa localizada")
        : report.status === "not_found" ? "CNPJ não localizado" : "Consulta empresarial indisponível";
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "CNPJ", report.formatted_cnpj);
    appendBreachMetric(metrics, "Situação", report.registration_status);
    appendBreachMetric(metrics, "Tipo", report.branch_type);
    appendBreachMetric(metrics, "Porte", report.company_size);
    appendBreachMetric(metrics, "Domínio institucional", report.institutional_domain);
    card.appendChild(metrics);

    if (report.legal_name) {
        const legalName = document.createElement("div");
        legalName.className = "result-value";
        legalName.textContent = report.legal_name;
        card.appendChild(legalName);
    }
    const detail = document.createElement("p");
    detail.className = "breach-message";
    detail.textContent = report.message || "Consulta concluída.";
    card.appendChild(detail);

    const provenanceEntries = Object.values(report.provenance || {});
    if (provenanceEntries.length > 0) {
        const provenance = provenanceEntries[0];
        const provenanceText = document.createElement("div");
        provenanceText.className = "result-meta";
        provenanceText.textContent = "Fonte: " + (provenance.source || "não informada") +
            (provenance.observed_at ? " · observado em " + new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short" }).format(new Date(provenance.observed_at)) : "");
        card.appendChild(provenanceText);
    }
    resultsContainer.appendChild(card);

    if (report.status !== "found") {
        return;
    }

    const registration = document.createElement("article");
    registration.className = "result-card";
    const registrationTitle = document.createElement("div");
    registrationTitle.className = "result-source";
    registrationTitle.textContent = "Dados cadastrais";
    registration.appendChild(registrationTitle);
    const registrationText = document.createElement("div");
    registrationText.className = "result-meta";
    registrationText.textContent = [
        report.legal_nature,
        report.opening_date ? "Início: " + formatBreachDate(report.opening_date) : "",
        report.status_date ? "Situação desde: " + formatBreachDate(report.status_date) : "",
        Number.isFinite(report.share_capital) ? "Capital social: " + new Intl.NumberFormat("pt-BR", { style: "currency", currency: "BRL" }).format(report.share_capital) : ""
    ].filter(Boolean).join(" · ");
    registration.appendChild(registrationText);
    resultsContainer.appendChild(registration);

    const address = report.address || {};
    const addressParts = [address.street, address.number, address.complement, address.neighborhood,
        [address.city, address.state].filter(Boolean).join("/"), address.postal_code].filter(Boolean);
    if (addressParts.length) {
        const addressCard = document.createElement("article");
        addressCard.className = "result-card";
        const title = document.createElement("div");
        title.className = "result-source";
        title.textContent = "Endereço cadastral";
        const value = document.createElement("div");
        value.className = "result-value";
        value.textContent = addressParts.join(" · ");
        addressCard.appendChild(title);
        addressCard.appendChild(value);
        resultsContainer.appendChild(addressCard);
    }

    const activities = [report.primary_activity].concat(report.secondary_activities || []).filter(function (activity) {
        return activity && (activity.code || activity.description);
    });
    if (activities.length) {
        const activityCard = document.createElement("article");
        activityCard.className = "result-card";
        const title = document.createElement("div");
        title.className = "result-source";
        title.textContent = "Atividades econômicas";
        activityCard.appendChild(title);
        activities.forEach(function (activity, index) {
            const item = document.createElement("div");
            item.className = "result-meta";
            item.textContent = (index === 0 ? "Principal · " : "Secundária · ") +
                String(activity.code || "") + " · " + (activity.description || "Sem descrição");
            activityCard.appendChild(item);
        });
        resultsContainer.appendChild(activityCard);
    }

    const subdomains = findings.filter(function (finding) {
        return finding.type === "subdomain";
    });
    if (subdomains.length) {
        const infrastructure = document.createElement("article");
        infrastructure.className = "result-card";
        const title = document.createElement("div");
        title.className = "result-source";
        title.textContent = "Infraestrutura pública do domínio";
        infrastructure.appendChild(title);
        subdomains.forEach(function (finding) {
            const item = document.createElement("div");
            item.className = "result-meta";
            item.textContent = finding.value + " · " + (finding.sources || []).join(", ");
            infrastructure.appendChild(item);
        });
        resultsContainer.appendChild(infrastructure);
    }

    const privacy = document.createElement("div");
    privacy.className = "breach-disclaimer";
    privacy.textContent = "O relatório mantém apenas dados cadastrais empresariais. Emails, telefones e identificadores pessoais de sócios retornados pela fonte não são armazenados.";
    resultsContainer.appendChild(privacy);
}


function renderEmailReport(report, analysis, profiles, findings) {

    const safeReport = report || {
        status: "error",
        count: 0,
        message: "A fonte de vazamentos não retornou um relatório."
    };
    const tabs = document.createElement("div");
    tabs.className = "result-tabs";
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Seções do resultado do email");

    const summaryPanel = document.createElement("section");
    summaryPanel.className = "result-tab-panel";
    summaryPanel.id = "email-summary-panel";
    summaryPanel.setAttribute("role", "tabpanel");

    const domainPanel = document.createElement("section");
    domainPanel.className = "result-tab-panel";
    domainPanel.id = "email-domain-panel";
    domainPanel.setAttribute("role", "tabpanel");
    domainPanel.hidden = true;

    const profilesPanel = document.createElement("section");
    profilesPanel.className = "result-tab-panel";
    profilesPanel.id = "email-profiles-panel";
    profilesPanel.setAttribute("role", "tabpanel");
    profilesPanel.hidden = true;

    const pivotsPanel = document.createElement("section");
    pivotsPanel.className = "result-tab-panel";
    pivotsPanel.id = "email-pivots-panel";
    pivotsPanel.setAttribute("role", "tabpanel");
    pivotsPanel.hidden = true;

    const breachesPanel = document.createElement("section");
    breachesPanel.className = "result-tab-panel";
    breachesPanel.id = "email-breaches-panel";
    breachesPanel.setAttribute("role", "tabpanel");
    breachesPanel.hidden = true;

    const summaryTab = createResultTab("Resumo", summaryPanel, true);
    const domainTab = createResultTab("Validação e domínio", domainPanel, false);
    const publicProfiles = profiles.filter(function (profile) {
        return profile.kind !== "username_hypothesis";
    });
    const profilesTab = createResultTab("Perfis públicos (" + publicProfiles.length + ")", profilesPanel, false);
    const pivotFindings = findings.filter(function (finding) { return finding.type === "subdomain"; });
    const pivotCount = pivotFindings.length + profiles.filter(function (profile) {
        return profile.kind === "username_hypothesis";
    }).length;
    const pivotsTab = createResultTab("Pivôs (" + pivotCount + ")", pivotsPanel, false);
    const breachesLabel = safeReport.status === "found"
        ? "Vazamentos (" + safeReport.count + ")"
        : "Vazamentos";
    const breachesTab = createResultTab(breachesLabel, breachesPanel, false);
    const tabItems = [
        { button: summaryTab, panel: summaryPanel },
        { button: domainTab, panel: domainPanel },
        { button: profilesTab, panel: profilesPanel },
        { button: pivotsTab, panel: pivotsPanel },
        { button: breachesTab, panel: breachesPanel }
    ];

    tabItems.forEach(function (item) {
        item.button.addEventListener("click", function () {
            tabItems.forEach(function (candidate) {
                const selected = candidate === item;
                candidate.button.classList.toggle("active", selected);
                candidate.button.setAttribute("aria-selected", String(selected));
                candidate.button.tabIndex = selected ? 0 : -1;
                candidate.panel.hidden = !selected;
            });
        });
        tabs.appendChild(item.button);
    });

    renderEmailOverview(summaryPanel, safeReport, analysis, publicProfiles.length, pivotCount);
    renderEmailSummary(summaryPanel, safeReport);
    renderEmailDomainAnalysis(domainPanel, analysis);
    renderEmailProfiles(profilesPanel, publicProfiles);
    renderEmailPivots(pivotsPanel, pivotFindings, profiles);
    renderBreachesPanel(breachesPanel, safeReport);
    resultsContainer.appendChild(tabs);
    resultsContainer.appendChild(summaryPanel);
    resultsContainer.appendChild(domainPanel);
    resultsContainer.appendChild(profilesPanel);
    resultsContainer.appendChild(pivotsPanel);
    resultsContainer.appendChild(breachesPanel);
}


function getEmailProfiles(job) {

    return (job.raw || []).flatMap(function (module) {
        if (!Array.isArray(module.data)) {
            return [];
        }
        if (["gravatar", "github_email", "openpgp"].includes(module.source)) {
            return module.data;
        }
        if (module.source === "username_recon") {
            return module.data.filter(function (profile) {
                return profile.status === "found";
            }).map(function (profile) {
                return {
                    source: "pivô de username",
                    kind: "username_hypothesis",
                    username: profile.url ? profile.url.split("/").filter(Boolean).pop() : "",
                    profile_url: profile.url,
                    display_name: profile.platform,
                    email_account_score: 0.25,
                    account_person_score: 0,
                    confidence: 0.35
                };
            });
        }
        return [];
    });
}


function renderEmailPivots(container, findings, profiles) {

    const hypotheses = profiles.filter(function (profile) {
        return profile.kind === "username_hypothesis";
    });
    if (!findings.length && !hypotheses.length) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "Nenhum resultado foi confirmado pelo pivô controlado desta investigação.";
        container.appendChild(empty);
        return;
    }

    const notice = document.createElement("div");
    notice.className = "breach-disclaimer";
    notice.textContent = "Pivôs de username são hipóteses de baixa confiança até outra fonte confirmar a associação. Subdomínios indicam infraestrutura do domínio, não uma pessoa.";
    container.appendChild(notice);

    findings.forEach(function (finding) {
        const card = document.createElement("div");
        card.className = "result-card";
        const source = document.createElement("div");
        source.className = "result-source";
        source.textContent = "Certificate Transparency";
        const value = document.createElement("div");
        value.className = "result-value";
        value.textContent = finding.value;
        const meta = document.createElement("div");
        meta.className = "result-meta";
        meta.textContent = "fontes: " + (finding.sources || []).join(", ");
        card.appendChild(source);
        card.appendChild(value);
        card.appendChild(meta);
        container.appendChild(card);
    });

    hypotheses.forEach(function (profile) {
        const card = document.createElement("div");
        card.className = "result-card";
        const source = document.createElement("div");
        source.className = "result-source";
        source.textContent = "Hipótese de username · " + (profile.display_name || "perfil público");
        const link = document.createElement("a");
        link.className = "result-value";
        link.href = profile.profile_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = profile.profile_url;
        card.appendChild(source);
        card.appendChild(link);
        container.appendChild(card);
    });
}


function renderEmailProfiles(container, profiles) {

    if (!profiles.length) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "Nenhum perfil público associado foi localizado nas fontes consultadas.";
        container.appendChild(empty);
        return;
    }

    profiles.forEach(function (profile) {
        const card = document.createElement("article");
        card.className = "result-card";
        const heading = document.createElement("div");
        heading.className = "result-source";
        heading.textContent = (profile.kind === "commit" ? "Commit público · " :
            profile.kind === "username_hypothesis" ? "Hipótese de username · " : "") +
            (profile.display_name || profile.username || "Perfil público");
        card.appendChild(heading);

        const link = document.createElement("a");
        link.className = "result-value";
        link.href = profile.profile_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = profile.profile_url;
        card.appendChild(link);

        const details = [profile.source, profile.location, profile.company,
            profile.identifier ? "Fingerprint: " + profile.identifier : ""].filter(Boolean);
        if (details.length) {
            const meta = document.createElement("div");
            meta.className = "result-meta";
            meta.textContent = details.join(" · ");
            card.appendChild(meta);
        }
        const scores = document.createElement("div");
        scores.className = "breach-metrics association-scores";
        appendBreachMetric(scores, "Email → conta", formatScore(profile.email_account_score, profile.confidence));
        appendBreachMetric(scores, "Conta → pessoa", formatScore(profile.account_person_score, 0));
        card.appendChild(scores);
        if (profile.bio) {
            const bio = document.createElement("p");
            bio.className = "breach-message";
            bio.textContent = profile.bio;
            card.appendChild(bio);
        }
        (profile.accounts || []).forEach(function (account) {
            const accountLink = document.createElement("a");
            accountLink.className = "result-meta";
            accountLink.href = account.url;
            accountLink.target = "_blank";
            accountLink.rel = "noopener noreferrer";
            accountLink.textContent = (account.label || account.service || "Conta vinculada") + ": " + account.url;
            card.appendChild(accountLink);
        });
        container.appendChild(card);
    });
}


function formatScore(value, fallback) {

    const score = Number.isFinite(value) ? value : fallback;
    return Math.round((score || 0) * 100) + "%";
}


function renderEmailDomainAnalysis(container, analysis) {

    if (!analysis) {
        const empty = document.createElement("div");
        empty.className = "results-empty";
        empty.textContent = "A validação técnica do domínio não retornou dados.";
        container.appendChild(empty);
        return;
    }

    const domainLabels = {
        corporate: "Domínio corporativo ou próprio",
        free_provider: "Provedor gratuito",
        disposable: "Domínio descartável",
        privacy_relay: "Alias ou relay de privacidade"
    };
    const card = document.createElement("div");
    card.className = "result-card breach-summary " + (analysis.receives_email ? "clear" : "warning");

    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = analysis.mx_status === "error"
        ? "Não foi possível concluir a consulta MX"
        : analysis.mx_status === "address_fallback"
            ? "Domínio recebe email por fallback A/AAAA"
            : analysis.mx_status === "null_mx"
                ? "O domínio declara que não recebe email"
                : analysis.receives_email
                    ? "Domínio preparado para receber email"
                    : "Nenhum servidor MX válido foi localizado";
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "Email normalizado", analysis.normalized);
    appendBreachMetric(metrics, "Domínio", analysis.domain);
    appendBreachMetric(metrics, "Tipo", domainLabels[analysis.domain_type] || analysis.domain_type);
    appendBreachMetric(metrics, "Pivô sugerido", analysis.suggested_pivot === "domain"
        ? "Domínio"
        : analysis.suggested_pivot === "username" ? "Username" : "Nenhum");
    card.appendChild(metrics);

    const comparison = document.createElement("p");
    comparison.className = "breach-message";
    comparison.textContent = analysis.comparison_key !== analysis.normalized
        ? "Equivalência para comparação: " + analysis.comparison_key + ". O endereço original foi preservado."
        : "O endereço original foi preservado e nenhuma regra especial de equivalência foi aplicada.";
    card.appendChild(comparison);

    const mx = document.createElement("div");
    mx.className = "result-meta";
    mx.textContent = Array.isArray(analysis.mx_hosts) && analysis.mx_hosts.length > 0
        ? "Servidores MX: " + analysis.mx_hosts.join(", ")
        : Array.isArray(analysis.fallback_addresses) && analysis.fallback_addresses.length > 0
            ? "Fallback A/AAAA: " + analysis.fallback_addresses.join(", ")
            : "Servidores MX: nenhum localizado";
    card.appendChild(mx);

    const warning = document.createElement("div");
    warning.className = "breach-disclaimer";
    warning.textContent = "MX ou fallback A/AAAA indicam somente que o domínio pode receber email. O sistema não faz sondagem SMTP nem tenta confirmar a caixa postal.";
    card.appendChild(warning);
    container.appendChild(card);
}


function createResultTab(label, panel, selected) {

    const button = document.createElement("button");
    button.type = "button";
    button.className = "result-tab" + (selected ? " active" : "");
    button.textContent = label;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-controls", panel.id);
    button.setAttribute("aria-selected", String(selected));
    button.tabIndex = selected ? 0 : -1;
    return button;
}


function renderEmailSummary(container, report) {

    const statusContent = {
        found: ["Exposição conhecida localizada", "warning"],
        not_found: ["Nenhum registro localizado", "clear"],
        error: ["Consulta indisponível", "error"]
    }[report.status] || ["Resultado desconhecido", "neutral"];

    const card = document.createElement("div");
    card.className = "result-card breach-summary " + statusContent[1];

    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = statusContent[0];
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "Ocorrências", String(report.count || 0));
    appendBreachMetric(metrics, "Primeiro registro", formatBreachDate(report.first_breach_date));
    appendBreachMetric(metrics, "Último registro", formatBreachDate(report.last_breach_date));
    appendBreachMetric(metrics, "Fonte", report.source === "xposedornot" ? "XposedOrNot" : (report.source || "Indisponível"));
    card.appendChild(metrics);

    const message = document.createElement("p");
    message.className = "breach-message";
    message.textContent = report.message || "A consulta foi concluída.";
    card.appendChild(message);

    const disclaimer = document.createElement("div");
    disclaimer.className = "breach-disclaimer";
    disclaimer.textContent = "Este resultado indica exposição histórica conhecida. Não avalia a reputação do titular nem confirma que uma senha atual esteja comprometida. A consulta gratuita envia o endereço completo ao XposedOrNot.";
    card.appendChild(disclaimer);
    container.appendChild(card);
}


function appendBreachMetric(container, label, value) {

    const metric = document.createElement("div");
    metric.className = "breach-metric";
    const name = document.createElement("span");
    name.textContent = label;
    const content = document.createElement("strong");
    content.textContent = value || "Não informado";
    metric.appendChild(name);
    metric.appendChild(content);
    container.appendChild(metric);
}


function renderBreachesPanel(container, report) {

    if (report.status !== "found" || !Array.isArray(report.breaches) || report.breaches.length === 0) {
        const empty = document.createElement("div");
        empty.className = "results-empty breach-empty";
        empty.textContent = report.message || "Nenhuma ocorrência disponível para exibição.";
        container.appendChild(empty);
        return;
    }

    report.breaches.forEach(function (breach) {
        const card = document.createElement("article");
        card.className = "result-card breach-card";

        const heading = document.createElement("div");
        heading.className = "result-source";
        heading.textContent = breach.title || breach.name || "Incidente sem nome";
        if (breach.verified) {
            const badge = document.createElement("span");
            badge.className = "breach-badge verified";
            badge.textContent = "Verificado";
            heading.appendChild(badge);
        }
        card.appendChild(heading);

        const detail = document.createElement("div");
        detail.className = "breach-detail";
        detail.textContent = [
            breach.domain || "Domínio não informado",
            "Incidente: " + formatBreachDate(breach.breach_date),
            "Adicionado: " + formatBreachDate(breach.added_date)
        ].join(" · ");
        card.appendChild(detail);

        if (breach.sensitive) {
            const sensitive = document.createElement("div");
            sensitive.className = "breach-sensitive";
            sensitive.textContent = "Incidente classificado como sensível; detalhes adicionais foram ocultados.";
            card.appendChild(sensitive);
        } else if (Array.isArray(breach.data_classes) && breach.data_classes.length > 0) {
            const classes = document.createElement("div");
            classes.className = "breach-data-classes";
            breach.data_classes.forEach(function (dataClass) {
                const chip = document.createElement("span");
                chip.textContent = dataClass;
                classes.appendChild(chip);
            });
            card.appendChild(classes);
        }

        const password = document.createElement("div");
        password.className = "result-meta breach-password";
        password.textContent = breach.passwords_exposed
            ? "O incidente inclui dados classificados como senha; isso não confirma o estado da senha atual."
            : "A fonte não classificou senhas entre os dados expostos deste incidente.";
        card.appendChild(password);
        container.appendChild(card);
    });
}


function formatBreachDate(value) {

    if (!value) {
        return "Não informado";
    }
    const normalized = /^\d{4}-\d{2}-\d{2}$/.test(value) ? value + "T00:00:00" : value;
    const date = new Date(normalized);
    return Number.isNaN(date.getTime())
        ? value
        : new Intl.DateTimeFormat("pt-BR", { dateStyle: "medium" }).format(date);
}


function appendFindingCard(finding) {

        const card = document.createElement("div");
        card.className = "result-card";

        const source = document.createElement("div");
        source.className = "result-source";
        source.textContent = (finding.sources || []).join(", ") || "fonte desconhecida";

        const value = finding.type === "profile_url"
            ? document.createElement("a")
            : document.createElement("div");
        value.className = "result-value";
        value.textContent = finding.value || "(sem valor)";

        if (finding.type === "profile_url") {
            value.href = finding.value;
            value.target = "_blank";
            value.rel = "noopener noreferrer";
        }

        const meta = document.createElement("div");
        meta.className = "result-meta";
        meta.textContent = "tipo: " + findingTypeLabel(finding.type) + " · estado: " + evidenceStateLabel(finding.state) + " · confiança: " + finding.confidence;

        card.appendChild(source);
        card.appendChild(value);
        card.appendChild(meta);

        (finding.correlations || []).forEach(function (correlation) {
            const explanation = document.createElement("div");
            explanation.className = "result-meta";
            const label = correlation.kind === "cross_platform_username"
                ? "Username exato observado em plataformas diferentes"
                : "Username derivado coincide com o perfil";
            explanation.textContent = label + ": @" + correlation.signal +
                " · " + correlation.independent_sources + " fonte(s) independente(s)";
            card.appendChild(explanation);
        });

        resultsContainer.appendChild(card);
}


function evidenceStateLabel(state) {

    return {
        observed: "observada",
        verified: "verificada",
        corroborated: "corroborada",
        derived: "derivada",
        contradicted: "contraditória"
    }[state] || "não classificada";
}


function renderLiveProgress(progress, findings, candidates) {

    const signature = progress.checked + ":" + progress.total + ":" + findings.length + ":" + candidates.length;
    if (signature === lastProgressSignature) {
        return;
    }
    lastProgressSignature = signature;

    const previousScrollTop = resultsContainer.scrollTop;
    const wasNearBottom = resultsContainer.scrollHeight - resultsContainer.clientHeight - previousScrollTop < 32;
    resultsContainer.classList.add("is-live");
    resultsContainer.innerHTML = "";

    const card = document.createElement("div");
    card.className = "result-card result-summary progress-card";

    const title = document.createElement("div");
    title.className = "result-source";
    title.textContent = "Investigação em andamento";

    const counter = document.createElement("div");
    counter.className = "progress-counter";
    counter.textContent = progress.checked + " de " + progress.total + " fontes verificadas";

    const track = document.createElement("div");
    track.className = "progress-track";

    const bar = document.createElement("div");
    bar.className = "progress-bar";
    bar.style.width = Math.min(100, (progress.checked / progress.total) * 100) + "%";
    track.appendChild(bar);

    const detail = document.createElement("div");
    detail.className = "result-meta progress-detail";
    detail.textContent = progress.found + " evidência(s) · " +
        progress.not_found + " inexistente(s) · " +
        progress.unconfirmed + " não confirmado(s) · " +
        progress.blocked + " bloqueado(s)";

    card.appendChild(title);
    card.appendChild(counter);
    card.appendChild(track);
    card.appendChild(detail);
    resultsContainer.appendChild(card);

    if (candidates.length > 0) {
        renderPersonCandidates(candidates.slice(0, RESULTS_BATCH_SIZE), false);
    } else {
        findings.slice(0, RESULTS_BATCH_SIZE).forEach(appendFindingCard);
    }

    if (wasNearBottom) {
        resultsContainer.scrollTop = resultsContainer.scrollHeight;
    } else {
        resultsContainer.scrollTop = previousScrollTop;
    }
}


function renderPersonCandidates(candidates, allowExpansion, container) {
	container = container || resultsContainer;

    const visibleCandidates = allowExpansion
        ? candidates.slice(0, candidateRenderLimit)
        : candidates;

    visibleCandidates.forEach(function (candidate) {
        const card = document.createElement("div");
        card.className = "result-card person-candidate";

        const heading = document.createElement("div");
        heading.className = "result-source";
        heading.textContent = candidate.display_name || "Possível correspondência";

        const score = document.createElement("span");
        score.className = "candidate-score";
        score.textContent = Math.round((candidate.score || 0) * 100) + "% compatível";
        heading.appendChild(score);
        card.appendChild(heading);

		const assessment = document.createElement("div");
		assessment.className = "candidate-assessment candidate-assessment-" + (candidate.assessment || "indeterminate");
		assessment.textContent = candidateAssessmentLabel(candidate.assessment);
		card.appendChild(assessment);
		if (candidate.assessment_reason) {
			const reason = document.createElement("p");
			reason.className = "candidate-assessment-reason";
			reason.textContent = candidate.assessment_reason;
			card.appendChild(reason);
		}

        (candidate.evidence || []).forEach(function (evidence) {
            const item = document.createElement("div");
            item.className = "candidate-evidence";

            const link = document.createElement("a");
            link.href = evidence.url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = evidence.title || evidence.url;
            item.appendChild(link);

            if (evidence.snippet) {
                const snippet = document.createElement("p");
                snippet.textContent = evidence.snippet;
                item.appendChild(snippet);
            }

            const source = document.createElement("div");
            source.className = "result-meta";
            source.textContent = "fonte: " + evidence.source + " · estado: " + evidenceStateLabel(evidence.state);
            item.appendChild(source);
            card.appendChild(item);
        });

        if (candidate.contradictions && candidate.contradictions.length > 0) {
            const warning = document.createElement("div");
            warning.className = "result-meta candidate-warning";
            warning.textContent = "Atenção: " + candidate.contradictions.join(" · ");
            card.appendChild(warning);
        }

        const scoreReasons = Array.isArray(candidate.score_reasons) ? candidate.score_reasons : [];
		if (scoreReasons.length > 0) {
			const details = document.createElement("details");
			details.className = "candidate-score-details";
			const summary = document.createElement("summary");
			summary.textContent = "por que esta pontuação?";
			details.appendChild(summary);
			const version = document.createElement("div");
			version.className = "candidate-score-version";
			version.textContent = "regra " + (candidate.score_version || "não informada");
			details.appendChild(version);
			scoreReasons.forEach(function (item) {
				const row = document.createElement("div");
				row.className = "candidate-score-reason";
				const label = document.createElement("span");
				label.textContent = item.label || String(item.rule || "sinal").replaceAll("_", " ");
				const points = document.createElement("strong");
				const value = Math.round(Number(item.points) || 0);
				points.textContent = (value > 0 ? "+" : "") + value;
				row.appendChild(label);
				row.appendChild(points);
				if (item.detail) {
					const detail = document.createElement("small");
					detail.textContent = item.detail;
					row.appendChild(detail);
				}
				details.appendChild(row);
			});
			card.appendChild(details);
		}

		container.appendChild(card);
    });

    if (allowExpansion) {
        appendLoadMore(
            candidates.length,
            visibleCandidates.length,
            function () {
                candidateRenderLimit += RESULTS_BATCH_SIZE;
                const previousScrollTop = resultsContainer.scrollTop;
				container.innerHTML = "";
				renderPersonCandidates(candidates, true, container);
				resultsContainer.scrollTop = previousScrollTop;
			},
			container
        );
    }
}

function renderGuidedControls(job) {
	const candidates = job.candidates || [];
	if (job.mode !== "guided") {
		if (candidates.length < 2) return;
		const prompt = document.createElement("section");
		prompt.className = "guided-prompt";
		const copy = document.createElement("div");
		copy.innerHTML = "<strong>candidatos semelhantes</strong><span>refine por contexto sem iniciar outra coleta</span>";
		const button = document.createElement("button");
		button.type = "button";
		button.textContent = "investigação guiada";
		button.addEventListener("click", function () { activateGuidedMode(job, {}); });
		prompt.appendChild(copy);
		prompt.appendChild(button);
		resultsContainer.appendChild(prompt);
		return;
	}

	const guided = job.guided || { facets: [], applied_filters: {} };
	const panel = document.createElement("section");
	panel.className = "guided-panel";
	const heading = document.createElement("header");
	heading.innerHTML = "<div><strong>investigação guiada</strong><span>selecione o contexto que você reconhece</span></div>";
	const direct = document.createElement("button");
	direct.type = "button";
	direct.textContent = "ver todos";
	direct.addEventListener("click", function () {
		updateGuidedMode(job, "direct", {});
	});
	heading.appendChild(direct);
	panel.appendChild(heading);
	if (guided.suggested_question) {
		const question = document.createElement("p");
		question.className = "guided-question";
		question.textContent = guided.suggested_question;
		panel.appendChild(question);
	}
	(guided.facets || []).forEach(function (facet) {
		const group = document.createElement("div");
		group.className = "guided-facet";
		const label = document.createElement("span");
		label.textContent = facet.label || facet.key;
		group.appendChild(label);
		(facet.values || []).forEach(function (value) {
			const chip = document.createElement("button");
			chip.type = "button";
			const selected = ((guided.applied_filters || {})[facet.key] || []).includes(value.value);
			chip.className = selected ? "is-active" : "";
			chip.textContent = value.value + " (" + value.count + ")";
			chip.addEventListener("click", function () {
				const filters = cloneGuidedFilters(guided.applied_filters || {});
				const values = new Set(filters[facet.key] || []);
				if (values.has(value.value)) values.delete(value.value); else values.add(value.value);
				if (values.size) filters[facet.key] = Array.from(values); else delete filters[facet.key];
				activateGuidedMode(job, filters);
			});
			group.appendChild(chip);
		});
		panel.appendChild(group);
	});
	const count = document.createElement("div");
	count.className = "guided-count";
	count.textContent = filterGuidedCandidates(candidates, guided).length + " de " + candidates.length + " candidatos visíveis";
	panel.appendChild(count);
	resultsContainer.appendChild(panel);
}

async function activateGuidedMode(job, filters) {
	return updateGuidedMode(job, "guided", filters);
}

async function updateGuidedMode(job, mode, filters) {
	try {
		const response = await apiFetch(API_BASE + "/investigate/" + encodeURIComponent(job.id) + "/guided", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ mode: mode, filters: filters })
		});
		if (!response.ok) {
			const body = await safeJson(response);
			throw new Error(body.error || "não foi possível aplicar o refinamento");
		}
		const updated = await response.json();
		job.mode = updated.mode;
		job.guided = updated.guided;
		lastCompletedJob = job;
		renderResults(job);
	} catch (error) {
		setStatus("Erro ao refinar: " + error.message, true);
	}
}

function cloneGuidedFilters(filters) {
	const output = {};
	Object.keys(filters || {}).forEach(function (key) { output[key] = (filters[key] || []).slice(); });
	return output;
}

function filterGuidedCandidates(candidates, guided) {
	const filters = (guided && guided.applied_filters) || {};
	const keys = Object.keys(filters);
	if (keys.length === 0) return candidates;
	const facets = new Map(((guided && guided.facets) || []).map(function (facet) { return [facet.key, facet]; }));
	return candidates.filter(function (candidate) {
		return keys.every(function (key) {
			const facet = facets.get(key);
			if (!facet) return false;
			const allowed = new Set();
			(facet.values || []).forEach(function (value) {
				if ((filters[key] || []).includes(value.value)) {
					(value.candidate_ids || []).forEach(function (id) { allowed.add(id); });
				}
			});
			return allowed.has(candidate.id);
		});
	});
}

function candidateAssessmentLabel(value) {
	switch (value) {
	case "supported_match": return "correspondência sustentada";
	case "possible_match": return "correspondência possível";
	default: return "indeterminado";
	}
}


function appendLoadMore(total, visible, onClick, container) {

    if (visible >= total) {
        return;
    }

    const remaining = total - visible;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "load-more-button";
    button.textContent = "Mostrar mais " + Math.min(RESULTS_BATCH_SIZE, remaining) +
        " · " + remaining + " restante(s)";
    button.addEventListener("click", onClick);
	(container || resultsContainer).appendChild(button);
}


function getUsernameProfiles(job) {

    const module = (job.raw || []).find(function (item) {
        return item.source === "username_recon";
    });

    return module && Array.isArray(module.data) ? module.data : [];
}


function renderUsernameSummary(profiles) {

    const counts = profiles.reduce(function (summary, profile) {
        const status = profile.status || "error";
        summary[status] = (summary[status] || 0) + 1;
        return summary;
    }, {});

    const categories = new Set(profiles.map(function (profile) {
        return profile.category;
    }).filter(Boolean));

    const card = document.createElement("div");
    card.className = "result-card result-summary";

    const title = document.createElement("div");
    title.className = "result-source";
    title.textContent = "Cobertura da busca de username";

    const text = document.createElement("div");
    text.className = "result-value";
    text.textContent = profiles.length + " fontes em " + categories.size + " categorias · " + [
        (counts.found || 0) + " confirmado(s)",
        (counts.not_found || 0) + " não encontrado(s)",
        (counts.unconfirmed || 0) + " não confirmado(s)",
        (counts.blocked || 0) + " bloqueado(s)",
        (counts.error || 0) + " erro(s)"
    ].join(" · ");

    card.appendChild(title);
    card.appendChild(text);
    resultsContainer.appendChild(card);
}


function renderGitHubIntelligence(report) {

    const section = document.createElement("section");
    section.className = "github-intelligence";
    section.setAttribute("aria-label", "Inteligência pública do GitHub");

    const heading = document.createElement("div");
    heading.className = "github-intelligence-heading";
    const title = document.createElement("div");
    title.className = "github-intelligence-title";
    title.textContent = "GITHUB / PERFIL PÚBLICO";
    const state = document.createElement("span");
    state.className = "github-intelligence-state";
    state.textContent = report.found ? "localizado" : "não localizado";
    heading.appendChild(title);
    heading.appendChild(state);
    section.appendChild(heading);

    if (!report.found) {
        const empty = document.createElement("p");
        empty.className = "github-intelligence-empty";
        empty.textContent = "Nenhum perfil exato para @" + (report.username || "alvo") + ".";
        section.appendChild(empty);
        resultsContainer.appendChild(section);
        return;
    }

    const identity = document.createElement("div");
    identity.className = "github-identity";
    if (report.avatar_url) {
        const avatar = document.createElement("img");
        avatar.className = "github-avatar";
        avatar.src = report.avatar_url;
        avatar.alt = "";
        avatar.loading = "lazy";
        identity.appendChild(avatar);
    }
    const identityText = document.createElement("div");
    const profile = document.createElement("a");
    profile.className = "github-profile-link";
    profile.href = report.profile_url;
    profile.target = "_blank";
    profile.rel = "noopener noreferrer";
    profile.textContent = "@" + report.username;
    identityText.appendChild(profile);
    if (report.name) {
        const name = document.createElement("span");
        name.className = "github-profile-name";
        name.textContent = report.name;
        identityText.appendChild(name);
    }
    const context = [report.company, report.location].filter(Boolean);
    if (context.length) {
        const metadata = document.createElement("span");
        metadata.className = "github-profile-meta";
        metadata.textContent = context.join(" · ");
        identityText.appendChild(metadata);
    }
    identity.appendChild(identityText);
    section.appendChild(identity);

    const metrics = document.createElement("dl");
    metrics.className = "github-metrics";
    [
        ["repositórios", report.public_repos],
        ["seguidores", report.followers],
        ["seguindo", report.following],
        ["desde", shortDomainDate(report.created_at)]
    ].forEach(function (entry) {
        const group = document.createElement("div");
        const value = document.createElement("dd");
        value.textContent = String(entry[1]);
        const label = document.createElement("dt");
        label.textContent = entry[0];
        group.appendChild(value);
        group.appendChild(label);
        metrics.appendChild(group);
    });
    section.appendChild(metrics);

    if (report.bio) {
        appendGitHubBlock(section, "BIO", report.bio);
    }

    const organizations = report.organizations || [];
    if (organizations.length) {
        const links = document.createElement("div");
        links.className = "github-inline-list";
        organizations.forEach(function (organization) {
            const link = document.createElement("a");
            link.href = organization.url || ("https://github.com/" + organization.login);
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = organization.login;
            links.appendChild(link);
        });
        appendGitHubBlock(section, "ORGANIZAÇÕES PÚBLICAS", links);
    }

    const languageEntries = Object.entries(report.languages || {}).sort(function (left, right) {
        return right[1] - left[1] || left[0].localeCompare(right[0]);
    });
    if (languageEntries.length) {
        const languages = document.createElement("div");
        languages.className = "github-language-list";
        languageEntries.forEach(function (entry) {
            const item = document.createElement("span");
            item.textContent = entry[0] + " " + entry[1];
            languages.appendChild(item);
        });
        appendGitHubBlock(section, "LINGUAGENS · REPOSITÓRIOS PRÓPRIOS NA AMOSTRA", languages);
    }

    const repositories = (report.repositories || []).slice(0, 10);
    if (repositories.length) {
        const list = document.createElement("ol");
        list.className = "github-repository-list";
        repositories.forEach(function (repository) {
            const item = document.createElement("li");
            const link = document.createElement("a");
            link.href = repository.url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = repository.name;
            const meta = document.createElement("span");
            meta.textContent = [repository.language, "★ " + repository.stars, "forks " + repository.forks, repository.fork ? "fork" : "próprio", repository.archived ? "arquivado" : ""].filter(Boolean).join(" · ");
            item.appendChild(link);
            item.appendChild(meta);
            list.appendChild(item);
        });
        appendGitHubBlock(section, "REPOSITÓRIOS RECENTES · AMOSTRA", list);
    }

    const keys = report.keys || [];
    if (keys.length) {
        const keyList = document.createElement("ul");
        keyList.className = "github-key-list";
        keys.forEach(function (key) {
            const item = document.createElement("li");
            const kind = key.kind === "gpg" ? "GPG" : (key.kind === "ssh_signing" ? "SSH assinatura" : "SSH autenticação");
            item.textContent = kind + " · " + key.fingerprint + (key.revoked ? " · revogada" : "");
            keyList.appendChild(item);
        });
        appendGitHubBlock(section, "CHAVES PÚBLICAS · IDENTIFICADORES", keyList);
    }

    const signatures = report.commit_signatures || [];
    const signatureText = signatures.length
        ? report.verified_commits + " verificado(s) · " + report.unverified_commits + " não verificado(s) · " + signatures.length + " commit(s) na amostra"
        : "nenhum commit elegível observado na amostra";
    appendGitHubBlock(section, "ASSINATURAS DE COMMIT", signatureText);

    if (report.observed_errors && report.observed_errors.length) {
        const errors = document.createElement("p");
        errors.className = "github-partial-errors";
        errors.textContent = "coleta parcial · " + report.observed_errors.join(" · ");
        section.appendChild(errors);
    }

    const caveat = document.createElement("p");
    caveat.className = "github-caveat";
    caveat.textContent = "perfil, organização, chave ou assinatura são sinais públicos; não confirmam por si só a identidade civil";
    section.appendChild(caveat);
    resultsContainer.appendChild(section);
}


function appendGitHubBlock(container, label, content) {

    const block = document.createElement("div");
    block.className = "github-data-block";
    const heading = document.createElement("h3");
    heading.textContent = label;
    block.appendChild(heading);
    if (typeof content === "string") {
        const text = document.createElement("p");
        text.textContent = content;
        block.appendChild(text);
    } else {
        block.appendChild(content);
    }
    container.appendChild(block);
}


function renderPackageIntelligence(report) {
    const section = document.createElement("section");
    section.className = "package-intelligence";
    section.setAttribute("aria-label", "Pacotes públicos associados ao username");

    const header = document.createElement("div");
    header.className = "package-intelligence-header";
    const title = document.createElement("strong");
    title.textContent = "PACOTES / REGISTROS PÚBLICOS";
    const count = document.createElement("span");
    const packages = Array.isArray(report.packages) ? report.packages : [];
    count.textContent = packages.length + (packages.length === 1 ? " pacote" : " pacotes");
    header.appendChild(title);
    header.appendChild(count);
    section.appendChild(header);

    const registryLine = document.createElement("div");
    registryLine.className = "package-registry-line";
    (report.registries || []).forEach(function (registry) {
        const item = document.createElement(registry.url ? "a" : "span");
        item.className = "package-registry-status package-registry-" + registry.status;
        item.textContent = registry.registry + " " + registry.count + " · " + packageRegistryStatusLabel(registry.status);
        if (registry.url) {
            item.href = registry.url;
            item.target = "_blank";
            item.rel = "noopener noreferrer";
        }
        registryLine.appendChild(item);
    });
    section.appendChild(registryLine);

    if (packages.length) {
        const list = document.createElement("ol");
        list.className = "package-list";
        packages.forEach(function (pkg) {
            const item = document.createElement("li");
            const main = document.createElement("div");
            main.className = "package-main";
            const link = document.createElement("a");
            link.href = pkg.url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = pkg.name;
            const meta = document.createElement("span");
            meta.textContent = [pkg.registry, pkg.version ? "v" + pkg.version : "", pkg.downloads ? new Intl.NumberFormat("pt-BR").format(pkg.downloads) + " downloads" : "", pkg.published_at ? "atualizado " + shortDomainDate(pkg.published_at) : ""].filter(Boolean).join(" · ");
            main.appendChild(link);
            main.appendChild(meta);
            item.appendChild(main);
            if (pkg.description) {
                const description = document.createElement("p");
                description.textContent = pkg.description;
                item.appendChild(description);
            }
            if (pkg.repository_url) {
                const repository = document.createElement("a");
                repository.className = "package-repository-link";
                repository.href = pkg.repository_url;
                repository.target = "_blank";
                repository.rel = "noopener noreferrer";
                repository.textContent = "código-fonte ↗";
                item.appendChild(repository);
            }
            list.appendChild(item);
        });
        section.appendChild(list);
    } else {
        const empty = document.createElement("p");
        empty.className = "package-empty";
        empty.textContent = "Nenhum pacote com associação exata a @" + (report.username || "alvo") + " foi localizado.";
        section.appendChild(empty);
    }

    if (report.observed_errors && report.observed_errors.length) {
        const partial = document.createElement("p");
        partial.className = "package-partial-errors";
        partial.textContent = "coleta parcial · " + report.observed_errors.join(" · ");
        section.appendChild(partial);
    }

    const caveat = document.createElement("p");
    caveat.className = "package-caveat";
    caveat.textContent = "mantenedor público vincula uma conta técnica ao pacote; não confirma identidade civil";
    section.appendChild(caveat);
    resultsContainer.appendChild(section);
}


function packageRegistryStatusLabel(status) {
    return {
        ok: "consultado",
        not_found: "sem resultado",
        error: "indisponível"
    }[status] || status;
}


function renderStackOverflowPresence(report) {
    const section = document.createElement("section");
    section.className = "technical-presence";
    section.setAttribute("aria-label", "Presença técnica pública no Stack Overflow");

    const header = document.createElement("div");
    header.className = "technical-presence-header";
    const title = document.createElement("strong");
    title.textContent = "STACK OVERFLOW / CANDIDATOS";
    const profiles = Array.isArray(report.profiles) ? report.profiles : [];
    const count = document.createElement("span");
    count.textContent = profiles.length + (profiles.length === 1 ? " perfil" : " perfis");
    header.appendChild(title);
    header.appendChild(count);
    section.appendChild(header);

    if (!profiles.length) {
        const empty = document.createElement("p");
        empty.className = "technical-presence-empty";
        empty.textContent = "nenhuma correspondência exata para " + (report.query || "o alvo");
        section.appendChild(empty);
    } else {
        const list = document.createElement("ol");
        list.className = "technical-presence-list";
        profiles.forEach(function (profile) {
            const item = document.createElement("li");
            const identity = document.createElement("div");
            identity.className = "technical-presence-identity";
            const link = document.createElement("a");
            link.href = profile.profile_url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = profile.display_name || "perfil público";
            const reason = document.createElement("span");
            reason.textContent = profile.match_reason || "correspondência pública";
            identity.appendChild(link);
            identity.appendChild(reason);

            const metrics = document.createElement("div");
            metrics.className = "technical-presence-metrics";
            metrics.textContent = new Intl.NumberFormat("pt-BR").format(profile.reputation || 0) + " reputação · " + Math.round((profile.confidence || 0) * 100) + "% sinal";
            item.appendChild(identity);
            item.appendChild(metrics);

            if (profile.website_url) {
                const declared = document.createElement("a");
                declared.className = "technical-presence-declared";
                declared.href = profile.website_url;
                declared.target = "_blank";
                declared.rel = "noopener noreferrer";
                declared.textContent = "link declarado ↗";
                item.appendChild(declared);
            }
            list.appendChild(item);
        });
        section.appendChild(list);
    }

    const footer = document.createElement("p");
    footer.className = "technical-presence-caveat";
    footer.textContent = "nome idêntico = candidato · link público coincidente = sinal mais forte · nenhum deles confirma identidade";
    section.appendChild(footer);
    resultsContainer.appendChild(section);
}


function renderInvestigationTimeline(events, destination) {

    if (!Array.isArray(events) || events.length === 0) {
        return;
    }

    const section = document.createElement("section");
    section.className = "investigation-timeline";
    section.setAttribute("aria-label", "Linha do tempo pública da investigação");

    const header = document.createElement("div");
    header.className = "timeline-header";
    const heading = document.createElement("div");
    const kicker = document.createElement("span");
    kicker.className = "timeline-kicker";
    kicker.textContent = "LINHA DO TEMPO";
    const count = document.createElement("span");
    count.className = "timeline-count";
    count.textContent = events.length + (events.length === 1 ? " evento público" : " eventos públicos");
    heading.appendChild(kicker);
    heading.appendChild(count);

    const sortButton = document.createElement("button");
    sortButton.type = "button";
    sortButton.className = "timeline-sort";
    sortButton.setAttribute("aria-label", "Alterar ordem da linha do tempo");
    header.appendChild(heading);
    header.appendChild(sortButton);
    section.appendChild(header);

    const filters = document.createElement("div");
    filters.className = "timeline-filters";
    filters.setAttribute("aria-label", "Filtrar eventos da linha do tempo");
    const list = document.createElement("ol");
    list.className = "timeline-list";

    let activeFilter = "all";
    let newestFirst = true;
    const filterSpecs = [
        ["all", "todos"],
        ["identity", "contas"],
        ["domain", "domínio"],
        ["technical", "técnico"],
        ["incident", "incidentes"]
    ];

    function categoryForEvent(event) {
        if (event.kind === "breach") return "incident";
        if (event.entity_type === "account" || event.entity_type === "repository" || event.entity_type === "package") return "identity";
        if (event.entity_type === "domain" || event.entity_type === "company") return "domain";
        return "technical";
    }

    function renderList() {
        list.innerHTML = "";
        sortButton.textContent = newestFirst ? "recentes primeiro ↓" : "antigos primeiro ↑";
        const visible = events.filter(function (event) {
            return activeFilter === "all" || categoryForEvent(event) === activeFilter;
        }).slice().sort(function (left, right) {
            const difference = new Date(left.at).getTime() - new Date(right.at).getTime();
            return newestFirst ? -difference : difference;
        });

        visible.forEach(function (event) {
            const item = document.createElement("li");
            item.className = "timeline-event timeline-event-" + categoryForEvent(event);

            const date = document.createElement("time");
            date.dateTime = event.at;
            date.textContent = formatTimelineDate(event.at);

            const body = document.createElement("div");
            body.className = "timeline-event-body";
            const title = event.url ? document.createElement("a") : document.createElement("span");
            title.className = "timeline-event-title";
            title.textContent = timelineEventTitle(event);
            if (event.url) {
                title.href = event.url;
                title.target = "_blank";
                title.rel = "noopener noreferrer";
            }
            const meta = document.createElement("span");
            meta.className = "timeline-event-meta";
            meta.textContent = [timelineMeaningLabel(event.meaning), event.source, event.detail].filter(Boolean).join(" · ");
            body.appendChild(title);
            body.appendChild(meta);
            item.appendChild(date);
            item.appendChild(body);
            list.appendChild(item);
        });

        if (!visible.length) {
            const empty = document.createElement("li");
            empty.className = "timeline-empty";
            empty.textContent = "nenhum evento nesta categoria";
            list.appendChild(empty);
        }
    }

    filterSpecs.forEach(function (spec) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "timeline-filter";
        button.textContent = spec[1];
        button.classList.toggle("active", spec[0] === activeFilter);
        button.setAttribute("aria-pressed", String(spec[0] === activeFilter));
        button.addEventListener("click", function () {
            activeFilter = spec[0];
            filters.querySelectorAll(".timeline-filter").forEach(function (candidate) {
                const selected = candidate === button;
                candidate.classList.toggle("active", selected);
                candidate.setAttribute("aria-pressed", String(selected));
            });
            renderList();
        });
        filters.appendChild(button);
    });

    sortButton.addEventListener("click", function () {
        newestFirst = !newestFirst;
        renderList();
    });

    const note = document.createElement("p");
    note.className = "timeline-note";
    note.textContent = "datas declaradas e observações públicas · uma captura não prova a data de criação";

    section.appendChild(filters);
    section.appendChild(list);
    section.appendChild(note);
    (destination || resultsContainer).appendChild(section);
    renderList();
}


function timelineEventTitle(event) {

    const entity = event.entity ? " · " + event.entity : "";
    const labels = {
        account_created: "conta criada",
        account_updated: "perfil atualizado",
        repository_created: "repositório criado",
        package_first_published: "pacote publicado",
        package_updated: "pacote atualizado",
        domain_registered: "domínio registrado",
        domain_updated: "registro atualizado",
        domain_expiration: "expiração informada",
        archive_first_seen: "primeira observação no arquivo",
        archive_last_seen: "última observação no arquivo",
        certificate_valid_from: "certificado válido desde",
        certificate_valid_to: "certificado válido até",
        breach: "incidente público",
        company_opened: "empresa aberta",
        company_status: "situação cadastral atualizada"
    };
    return (labels[event.kind] || event.title || "evento público") + entity;
}


function timelineMeaningLabel(meaning) {

    return {
        declared: "declarado pela fonte",
        observed: "observado em arquivo",
        validity: "janela de validade"
    }[meaning] || "data pública";
}


function formatTimelineDate(value) {

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value || "—");
    return new Intl.DateTimeFormat("pt-BR", {
        day: "2-digit", month: "short", year: "numeric", timeZone: "UTC"
    }).format(date).replace(/\./g, "");
}


function renderBlockedUsernameProfiles(profiles) {

    profiles.filter(function (profile) {
        return profile.status === "blocked";
    }).forEach(function (profile) {
        const card = document.createElement("div");
        card.className = "result-card";

        const source = document.createElement("div");
        source.className = "result-source";
        source.textContent = profile.platform + " · consulta bloqueada";

        const value = document.createElement("a");
        value.className = "result-value";
        value.textContent = profile.url;
        value.href = profile.url;
        value.target = "_blank";
        value.rel = "noopener noreferrer";

        const meta = document.createElement("div");
        meta.className = "result-meta";
        meta.textContent = "A plataforma impediu a confirmação automática. Abra o link para verificar manualmente.";

        card.appendChild(source);
        card.appendChild(value);
        card.appendChild(meta);
        resultsContainer.appendChild(card);
    });
}


function setSearching(isSearching, label) {

    searchBtn.disabled = isSearching;
    cpfOfficialBtn.disabled = isSearching;

    const idleLabel = detectInputType(searchInput.value).type === "cpf"
        ? "Validar localmente"
        : "Consultar";

    searchBtn.textContent = isSearching
        ? (detectInputType(searchInput.value).type === "cpf" ? "Validando..." : "Consultando " + (label || "") + "...")
        : idleLabel;
}


function setStatus(text, isError) {

    statusLine.textContent = text;
    statusLine.classList.add("visible");
    statusLine.classList.toggle("error", !!isError);
    panelStatus.textContent = text;
    panelStatus.classList.add("visible");
    panelStatus.classList.toggle("error", !!isError);
}


function countEmailResults(job) {

    const analysisCount = job.email_analysis ? 1 : 0;
    const breachCount = job.breach_report ? Number(job.breach_report.count) || 0 : 0;
    return analysisCount + breachCount + getEmailProfiles(job).length;
}


function renderEmailOverview(container, report, analysis, profileCount, pivotCount) {

    const card = document.createElement("div");
    card.className = "result-card breach-summary " + (analysis && analysis.receives_email ? "clear" : "warning");
    const heading = document.createElement("div");
    heading.className = "result-source";
    heading.textContent = analysis && analysis.receives_email
        ? "Domínio de email reconhecido"
        : "Validação técnica incompleta";
    card.appendChild(heading);

    const domainLabels = {
        corporate: "Corporativo ou próprio",
        free_provider: "Provedor gratuito",
        disposable: "Descartável",
        privacy_relay: "Relay de privacidade"
    };
    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "Domínio", analysis ? analysis.domain : "Não identificado");
    appendBreachMetric(metrics, "Tipo", analysis ? (domainLabels[analysis.domain_type] || analysis.domain_type) : "Indisponível");
    appendBreachMetric(metrics, "Recebe email", analysis && analysis.receives_email ? "Sim, segundo o DNS" : "Não confirmado");
    appendBreachMetric(metrics, "Perfis públicos", String(profileCount));
    appendBreachMetric(metrics, "Pivôs", String(pivotCount));
    appendBreachMetric(metrics, "Vazamentos", report.status === "error" ? "Fonte indisponível" : String(report.count || 0));
    card.appendChild(metrics);

    const message = document.createElement("p");
    message.className = "breach-message";
    message.textContent = profileCount === 0 && (report.count || 0) === 0
        ? "A análise do provedor foi concluída. A ausência de perfis ou exposições públicas não significa que o endereço seja inválido."
        : "A análise técnica e as fontes públicas retornaram dados para este endereço.";
    card.appendChild(message);
    container.appendChild(card);
}


function findingTypeLabel(type) {
    return {
        domain: "domínio observado no DNS",
        cname: "destino DNS",
        subdomain: "endereço relacionado",
        profile_url: "perfil público",
        email_domain: "domínio de email"
    }[type] || type;
}


function openInvestigationPanel(targetType) {
    const isCPFValidation = targetType === "cpf";
    casePanelStandalone = false;
    investigationPanel.classList.toggle("cpf-validation-mode", isCPFValidation);
    investigationKicker.textContent = isCPFValidation ? "utilitário local" : "investigação";
    investigationTitle.textContent = isCPFValidation ? "validação de CPF" : "resultado da consulta";
    panelCaseButton.hidden = true;
    document.body.classList.add("has-results");
    investigationPanel.setAttribute("aria-hidden", "false");
}


function closeInvestigationPanel() {
    document.body.classList.remove("has-results");
    investigationPanel.setAttribute("aria-hidden", "true");
    searchInput.focus();
}


function sleep(ms) {
    return new Promise(function (resolve) {
        setTimeout(resolve, ms);
    });
}


async function safeJson(resp) {
    try {
        return await resp.json();
    } catch {
        return {};
    }
}


async function apiFetch(url, options) {

    const requestOptions = Object.assign({}, options || {});
    const headers = new Headers(requestOptions.headers || {});
    if (sessionApiKey) {
        headers.set("X-API-Key", sessionApiKey);
    }
    requestOptions.headers = headers;

    let response = await fetch(url, requestOptions);
    if (response.status !== 401) {
        return response;
    }

    const suppliedKey = window.prompt("Esta instalação exige uma API key:");
    if (!suppliedKey) {
        return response;
    }

    sessionApiKey = suppliedKey.trim();
    sessionStorage.setItem("heisenbergApiKey", sessionApiKey);
    headers.set("X-API-Key", sessionApiKey);
    return fetch(url, requestOptions);
}


async function loadSourceStatus(showLoading) {
    if (showLoading) {
        sourceStatusList.textContent = "consultando diagnóstico...";
    }
    try {
        const response = await apiFetch(API_BASE + "/sources/status");
        if (!response.ok) {
            throw new Error("status " + response.status);
        }
        renderSourceStatus(await response.json());
    } catch (error) {
        sourceStatusSummary.textContent = "diagnóstico indisponível";
        sourceStatusList.textContent = "não foi possível consultar o estado das fontes";
    }
}


function renderSourceStatus(summary) {
    const sources = Array.isArray(summary.sources) ? summary.sources : [];
    sourceStatusSummary.textContent = summary.checked > 0
        ? summary.online + "/" + summary.checked + " fontes online"
        : summary.total + " fontes cadastradas · aguardando consultas";
    sourceStatusButton.textContent = summary.checked > 0
        ? summary.online + "/" + summary.checked + " fontes online"
        : summary.total + " fontes cadastradas";
    sourceStatusButton.classList.toggle("has-failures", Number(summary.unavailable) > 0);
    sourceStatusList.innerHTML = "";

    if (sources.length === 0) {
        sourceStatusList.textContent = "nenhuma fonte registrada";
        return;
    }

    let currentGroup = "";
    sources.forEach(function (source) {
        if (source.group !== currentGroup) {
            currentGroup = source.group;
            const group = document.createElement("div");
            group.className = "source-status-group";
            group.textContent = currentGroup;
            sourceStatusList.appendChild(group);
        }
        const row = document.createElement("div");
        row.className = "source-status-row";
        row.dataset.state = source.state || "unchecked";

        const identity = document.createElement("div");
        const label = document.createElement("strong");
        label.textContent = source.label || source.id;
        const detail = document.createElement("span");
        detail.textContent = sourceHealthLabel(source.state) +
            (source.latency_ms ? " · " + source.latency_ms + " ms" : "");
        identity.append(label, detail);

        const checks = document.createElement("span");
        checks.className = "source-status-checks";
        checks.textContent = source.checks ? source.checks + "×" : "—";
        row.append(identity, checks);
        sourceStatusList.appendChild(row);
    });
}


function sourceHealthLabel(state) {
    return {
        unchecked: "não verificada",
        confirmed: "respondeu · resultado confirmado",
        no_result: "respondeu · sem resultado",
        unconfirmed: "respondeu · inconclusivo",
        unavailable: "indisponível"
    }[state] || "estado desconhecido";
}


function toggleSourceStatus(forceOpen) {
    const shouldOpen = typeof forceOpen === "boolean" ? forceOpen : sourceStatusPanel.hidden;
    sourceStatusPanel.hidden = !shouldOpen;
    sourceStatusButton.setAttribute("aria-expanded", String(shouldOpen));
    if (shouldOpen) {
        loadSourceStatus(true);
    }
}


searchBtn.addEventListener(
    "click",
    performSearch
);

sourceStatusButton.addEventListener("click", function () {
    toggleSourceStatus();
});
sourceStatusRefresh.addEventListener("click", function () {
    loadSourceStatus(true);
});


closeInvestigation.addEventListener("click", closeInvestigationPanel);
caseDockButton.addEventListener("click", openCaseGraphPanel);
caseDockButton.addEventListener("pointerdown", function (event) {
    if (event.button === 0) {
        openCaseGraphPanel();
    }
});

investigationPanel.addEventListener("click", function (event) {
    if (event.target === investigationPanel) {
        closeInvestigationPanel();
    }
});

document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !sourceStatusPanel.hidden) {
        toggleSourceStatus(false);
        sourceStatusButton.focus();
        return;
    }
    if (event.key === "Escape" && document.body.classList.contains("has-results")) {
        closeInvestigationPanel();
    }
});

document.addEventListener("click", function (event) {
    if (!sourceStatusPanel.hidden && !sourceStatusPanel.contains(event.target) && event.target !== sourceStatusButton) {
        toggleSourceStatus(false);
    }
});


cpfOfficialBtn.addEventListener(
    "click",
    function () {
        const detected = detectInputType(searchInput.value);

        if (detected.type !== "cpf" || !detected.valid) {
            setStatus("Informe um CPF com dígitos verificadores válidos antes de abrir a consulta oficial.", true);
            searchInput.focus();
            return;
        }

        if (!cpfAuthorized.checked) {
            setStatus("Confirme que você tem autorização para consultar este CPF.", true);
            cpfAuthorized.focus();
            return;
        }

        window.open(RECEITA_CPF_URL, "_blank", "noopener,noreferrer");
        setStatus("Consulta oficial aberta em outra aba. Informe o CPF e a data de nascimento diretamente no site da Receita.", false);
    }
);


searchInput.addEventListener(
    "keydown",
    function (event) {

        if (event.key === "Enter") {
            performSearch();
        }

    }
);


updateCaseDock();
