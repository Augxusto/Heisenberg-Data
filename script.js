const searchInput = document.getElementById("searchInput");
const searchBtn = document.getElementById("searchBtn");
const inputHint = document.getElementById("inputHint");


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


function performSearch() {

    const value = searchInput.value.trim();

    const detected = detectInputType(value);


    // Entrada inválida
    if (!detected.valid) {

        searchInput.style.borderColor = "#ff4444";

        searchInput.style.animation = "shake 0.5s";


        setTimeout(function () {

            searchInput.style.borderColor = "transparent";
            searchInput.style.animation = "";

        }, 500);

        return;
    }


    console.log("Consulta:", {
        valor: value,
        tipo: detected.type,
        descricao: detected.label
    });


    searchBtn.textContent =
        "Consultando " + detected.label + "...";

    searchBtn.style.background =
        "var(--chemical-green)";

    searchBtn.disabled = true;


    setTimeout(function () {

        searchBtn.textContent = "Consultar";

        searchBtn.style.background =
            "var(--crystal-blue)";

        searchBtn.disabled = false;

    }, 1500);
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