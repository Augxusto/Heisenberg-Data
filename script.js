const searchInput = document.getElementById("searchInput");
const searchBtn = document.getElementById("searchBtn");
const inputHint = document.getElementById("inputHint");
const statusLine = document.getElementById("statusLine");
const resultsContainer = document.getElementById("resultsContainer");

// Trocar pela URL real do orquestrador em produção (ou usar variável de
// ambiente/config injetada no build, em vez de hardcode).
const API_BASE = "http://localhost:8080";

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 180000;

let lastProgressSignature = "";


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
            valid: true
        };
    }


    // CNPJ
    if (
        /^\d{14}$/.test(input.replace(/\D/g, "")) &&
        /^[\d./-]+$/.test(input)
    ) {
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

    resultsContainer.innerHTML = "";
    lastProgressSignature = "";
    setStatus("Iniciando investigação...", false);
    setSearching(true, detected.label);

    try {
        const jobId = await startInvestigation(value);
        const job = await pollJobUntilDone(jobId);

        renderResults(job);
        setStatus("Concluído — " + (job.findings ? job.findings.length : 0) + " achado(s)", false);

    } catch (err) {

        console.error("Falha na investigação:", err);
        setStatus("Erro: " + err.message, true);

    } finally {
        setSearching(false);
    }
}


async function startInvestigation(target) {

    const resp = await fetch(API_BASE + "/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target })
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

        const resp = await fetch(API_BASE + "/investigate/" + jobId + "/status");

        if (!resp.ok) {
            throw new Error("falha ao consultar status (status " + resp.status + ")");
        }

        const status = await resp.json();

        if (status.progress && status.progress.total > 0) {
            const progress = status.progress;
            setStatus(
                "Consultando fontes: " + progress.checked + "/" + progress.total +
                " · " + progress.found + " perfil(is) confirmado(s)",
                false
            );
            renderLiveProgress(progress, status.findings || []);
        } else {
            setStatus("Status: " + status.status, false);
        }

        if (status.status === "done") {

            const reportResp = await fetch(API_BASE + "/investigate/" + jobId + "/report");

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

    resultsContainer.innerHTML = "";

    const usernameProfiles = getUsernameProfiles(job);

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

    job.findings.forEach(appendFindingCard);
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
        meta.textContent = "tipo: " + finding.type + " · confiança: " + finding.confidence;

        card.appendChild(source);
        card.appendChild(value);
        card.appendChild(meta);

        resultsContainer.appendChild(card);
}


function renderLiveProgress(progress, findings) {

    const signature = progress.checked + ":" + progress.total + ":" + findings.length;
    if (signature === lastProgressSignature) {
        return;
    }
    lastProgressSignature = signature;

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
    detail.textContent = progress.found + " encontrado(s) · " +
        progress.not_found + " inexistente(s) · " +
        progress.unconfirmed + " não confirmado(s) · " +
        progress.blocked + " bloqueado(s)";

    card.appendChild(title);
    card.appendChild(counter);
    card.appendChild(track);
    card.appendChild(detail);
    resultsContainer.appendChild(card);

    findings.forEach(appendFindingCard);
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
