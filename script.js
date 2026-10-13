const searchInput = document.getElementById("searchInput");
const searchBtn = document.getElementById("searchBtn");
const inputHint = document.getElementById("inputHint");
const statusLine = document.getElementById("statusLine");
const resultsContainer = document.getElementById("resultsContainer");
const personContext = document.getElementById("personContext");
const personCity = document.getElementById("personCity");
const personState = document.getElementById("personState");
const personOrganization = document.getElementById("personOrganization");
const personUsernames = document.getElementById("personUsernames");
const cpfConsent = document.getElementById("cpfConsent");
const cpfAuthorized = document.getElementById("cpfAuthorized");

// Trocar pela URL real do orquestrador em produção (ou usar variável de
// ambiente/config injetada no build, em vez de hardcode).
const API_BASE = "http://localhost:8080";

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 180000;
const RESULTS_BATCH_SIZE = 8;

let lastProgressSignature = "";
let sessionApiKey = sessionStorage.getItem("heisenbergApiKey") || "";
let candidateRenderLimit = RESULTS_BATCH_SIZE;
let findingRenderLimit = RESULTS_BATCH_SIZE;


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
            label: "CPF",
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
    document.body.classList.add("has-results");
    lastProgressSignature = "";
    candidateRenderLimit = RESULTS_BATCH_SIZE;
    findingRenderLimit = RESULTS_BATCH_SIZE;
    setStatus("Iniciando investigação...", false);
    setSearching(true, detected.label);

    try {
        const jobId = await startInvestigation(value, detected);
        const job = await pollJobUntilDone(jobId);

        renderResults(job);
        const resultCount = job.target_type === "person"
            ? (job.candidates ? job.candidates.length : 0)
            : job.target_type === "email"
                ? (job.breach_report ? job.breach_report.count : 0) + getEmailProfiles(job).length
                : job.target_type === "cnpj"
                    ? (job.cnpj_report && job.cnpj_report.status === "found" ? 1 : 0)
                : job.target_type === "cpf"
                    ? (job.cpf_report && job.cpf_report.valid ? 1 : 0)
                : (job.findings ? job.findings.length : 0);
        setStatus("Concluído — " + resultCount + " resultado(s)", false);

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

    resultsContainer.classList.remove("is-live");
    resultsContainer.innerHTML = "";
	appendReportExport(job);
	appendPivotSummary(job.pivots);

    const usernameProfiles = getUsernameProfiles(job);

    if (job.target_type === "email") {
        renderEmailReport(job.breach_report, job.email_analysis, getEmailProfiles(job), job.findings || []);
        return;
    }

    if (job.target_type === "cnpj") {
        renderCNPJReport(job.cnpj_report, job.findings || []);
        return;
    }

    if (job.target_type === "cpf") {
        renderCPFReport(job.cpf_report);
        return;
    }

    if (job.target_type === "person") {
        renderPersonCandidates(job.candidates || [], true);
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
        return;
    }

    if (usernameProfiles.length > 0) {
        renderUsernameSummary(usernameProfiles);
    }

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
    heading.textContent = "Exportar relatório";
    const description = document.createElement("span");
    description.textContent = "Resumo para leitura rápida ou técnico com evidências, módulos e linha do tempo.";
    copy.appendChild(heading);
    copy.appendChild(description);

    const controls = document.createElement("div");
    controls.className = "report-export-controls";
    const label = document.createElement("label");
    label.textContent = "Conteúdo";
    const view = document.createElement("select");
    view.setAttribute("aria-label", "Conteúdo do relatório");
    [
        ["summary", "Resumo"],
        ["technical", "Técnico"]
    ].forEach(function (entry) {
        const option = document.createElement("option");
        option.value = entry[0];
        option.textContent = entry[1];
        view.appendChild(option);
    });
    label.appendChild(view);
    controls.appendChild(label);

    [
        ["json", "Baixar JSON"],
        ["pdf", "Baixar PDF"]
    ].forEach(function (entry) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "report-export-button";
        button.textContent = entry[1];
        button.addEventListener("click", function () {
            downloadReport(job.id, entry[0], view.value, button, message);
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
    heading.textContent = "CPF com dígitos verificadores válidos";
    card.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "breach-metrics";
    appendBreachMetric(metrics, "CPF", report.masked_cpf);
    appendBreachMetric(metrics, "Validação", "Local");
    appendBreachMetric(metrics, "Consulta externa", report.network_use ? "Sim" : "Não");
    card.appendChild(metrics);

    const detail = document.createElement("p");
    detail.className = "breach-message";
    detail.textContent = report.message;
    card.appendChild(detail);
    resultsContainer.appendChild(card);

    const privacy = document.createElement("div");
    privacy.className = "breach-disclaimer";
    privacy.textContent = "A validade matemática não confirma existência, situação cadastral nem identidade. O número completo não foi incluído no relatório.";
    resultsContainer.appendChild(privacy);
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
        meta.textContent = "tipo: " + finding.type + " · estado: " + evidenceStateLabel(finding.state) + " · confiança: " + finding.confidence;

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


function renderPersonCandidates(candidates, allowExpansion) {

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
        score.textContent = Math.round((candidate.score || 0) * 100) + "% de confiança";
        heading.appendChild(score);
        card.appendChild(heading);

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

        const explanation = Object.entries(candidate.score_breakdown || {})
            .filter(function (entry) { return entry[1] !== 0; })
            .map(function (entry) { return entry[0].replaceAll("_", " ") + ": " + Math.round(entry[1]); });
        if (explanation.length > 0) {
            const meta = document.createElement("div");
            meta.className = "result-meta";
            meta.textContent = explanation.join(" · ");
            card.appendChild(meta);
        }

        resultsContainer.appendChild(card);
    });

    if (allowExpansion) {
        appendLoadMore(
            candidates.length,
            visibleCandidates.length,
            function () {
                candidateRenderLimit += RESULTS_BATCH_SIZE;
                const previousScrollTop = resultsContainer.scrollTop;
                resultsContainer.innerHTML = "";
                renderPersonCandidates(candidates, true);
                resultsContainer.scrollTop = previousScrollTop;
            }
        );
    }
}


function appendLoadMore(total, visible, onClick) {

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
    resultsContainer.appendChild(button);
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


function setSearching(isSearching, label) {

    searchBtn.disabled = isSearching;

    searchBtn.textContent = isSearching
        ? "Consultando " + (label || "") + "..."
        : "Consultar";

    searchBtn.style.background = isSearching
        ? "var(--chemical-green)"
        : "var(--crystal-blue)";
}


function setStatus(text, isError) {

    statusLine.textContent = text;
    statusLine.classList.add("visible");
    statusLine.classList.toggle("error", !!isError);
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


searchBtn.addEventListener(
    "click",
    performSearch
);


searchInput.addEventListener(
    "keydown",
    function (event) {

        if (event.key === "Enter") {
            performSearch();
        }

    }
);
