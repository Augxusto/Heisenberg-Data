const test = require("node:test");
const assert = require("node:assert/strict");
const cases = require("./case-graph.js");

test("CPF completo nunca entra no snapshot", function () {
    const snapshot = cases.snapshotInvestigation({
        id: "job-cpf",
        target_type: "cpf",
        target: "529.982.247-25",
        cpf_report: { valid: true, masked_cpf: "***.***.***-25" }
    });
    assert.equal(snapshot.target, "***.***.***-25");
    assert.equal(JSON.stringify(snapshot).includes("529.982.247-25"), false);
});

test("CPF não participa do grafo de vínculos", function () {
    let caseFile = cases.createCase("Importado");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-cpf-graph",
        target_type: "cpf",
        target: "529.982.247-25",
        cpf_report: { valid: true, masked_cpf: "***.***.***-25" }
    }));
    const graph = cases.buildGraph(caseFile);
    assert.equal(graph.nodes.length, 0);
    assert.equal(graph.edges.length, 0);
});

test("adicionar a mesma investigação atualiza em vez de duplicar", function () {
    let caseFile = cases.createCase("Teste");
    const first = { id: "job-1", target_type: "domain", target: "example.com" };
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation(first));
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation(first));
    assert.equal(caseFile.investigations.length, 1);
});

test("exportação e importação preservam o caso", function () {
    let caseFile = cases.createCase("Caso exportável");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-2",
        target_type: "username",
        target: "@exemplo",
        findings: [{ type: "profile_url", value: "https://example.com/exemplo", sources: ["Example"], confidence: 0.8 }]
    }));
    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.title, "Caso exportável");
    assert.equal(restored.investigations.length, 1);
});

test("exportação do caso preserva a linha do tempo pública", function () {
    let caseFile = cases.createCase("Caso temporal");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-timeline",
        target_type: "username",
        target: "@exemplo",
        timeline: [{
            at: "2020-01-02T00:00:00Z",
            kind: "account_created",
            meaning: "declared",
            entity_type: "account",
            entity: "@exemplo",
            title: "Conta criada",
            source: "GitHub",
            url: "https://github.com/exemplo"
        }]
    }));
    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.investigations[0].timeline.length, 1);
    assert.equal(restored.investigations[0].timeline[0].kind, "account_created");
    assert.equal(restored.investigations[0].timeline[0].url, "https://github.com/exemplo");
});

test("grafo cria vínculos verificáveis sem inventar identidade", function () {
    let caseFile = cases.createCase("Empresa");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-3",
        target_type: "cnpj",
        target: "00.000.000/0001-00",
        cnpj_report: {
            status: "found",
            formatted_cnpj: "00.000.000/0001-00",
            trade_name: "Empresa Exemplo",
            registration_status: "ATIVA",
            institutional_domain: "example.com"
        }
    }));
    const graph = cases.buildGraph(caseFile);
    assert.ok(graph.nodes.some(function (node) { return node.label === "Empresa Exemplo"; }));
    assert.ok(graph.nodes.some(function (node) { return node.label === "example.com"; }));
    assert.ok(graph.edges.some(function (edge) { return edge.label === "cadastro empresarial"; }));
});

test("arquivo incompatível é rejeitado", function () {
    assert.throws(function () {
        cases.parseCase('{"schema":"outro/v1","investigations":[]}');
    }, /compatível/);
});

test("importação remascara CPF editado manualmente", function () {
    const restored = cases.parseCase(JSON.stringify({
        schema: cases.SCHEMA,
        id: "case-importado",
        title: "Importado",
        investigations: [{
            id: "cpf-importado",
            target_type: "cpf",
            target: "529.982.247-25",
            cpf: { valid: true, masked_cpf: "***.***.***-25" }
        }]
    }));
    assert.equal(restored.investigations[0].target, "***.***.***-25");
    assert.equal(JSON.stringify(restored).includes("529.982.247-25"), false);
});

test("fluxo do caso permite adicionar, exportar, reabrir e remover", function () {
    let caseFile = cases.createCase("Fluxo principal");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-fluxo",
        target_type: "username",
        target: "@exemplo",
        findings: [{
            type: "profile_url",
            value: "https://example.com/exemplo",
            sources: ["Example"],
            confidence: 0.8,
            state: "observed"
        }]
    }));
    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.investigations.length, 1);
    const empty = cases.removeInvestigation(restored, "job-fluxo");
    assert.equal(empty.investigations.length, 0);
});

test("filtro do grafo mantém somente relações e nós do estado escolhido", function () {
    const graph = {
        nodes: [
            { id: "a", label: "A" },
            { id: "b", label: "B" },
            { id: "c", label: "C" }
        ],
        edges: [
            { from: "a", to: "b", state: "verified" },
            { from: "a", to: "c", state: "derived" }
        ]
    };
    const filtered = cases.filterGraph(graph, "verified");
    assert.deepEqual(filtered.edges, [graph.edges[0]]);
    assert.deepEqual(filtered.nodes.map(function (node) { return node.id; }), ["a", "b"]);
});

test("fonte pública conserva apenas URL navegável no grafo", function () {
    let caseFile = cases.createCase("Fonte");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-source",
        target_type: "person",
        target: "Pessoa Exemplo",
        candidates: [{
            id: "candidate-1",
            display_name: "Pessoa Exemplo",
            score: 0.7,
            evidence: [{ source: "Example", title: "Perfil público", url: "https://example.com/perfil" }]
        }]
    }));
    const source = cases.buildGraph(caseFile).nodes.find(function (node) {
        return node.kind === "source";
    });
    assert.equal(source.url, "https://example.com/perfil");
});

test("email aponta claramente para a conta do GitHub sem duplicar a URL", function () {
    let caseFile = cases.createCase("Email e GitHub");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-email-github",
        target_type: "email",
        target: "pessoa@example.com",
        findings: [{
            type: "profile_url",
            value: "https://github.com/pessoa",
            sources: ["github_email"],
            confidence: 1,
            state: "verified"
        }]
    }, [{
        source: "GitHub",
        username: "pessoa",
        profile_url: "https://github.com/pessoa"
    }]));
    const graph = cases.buildGraph(caseFile);
    assert.equal(graph.nodes.filter(function (node) { return node.url === "https://github.com/pessoa"; }).length, 1);
    assert.ok(graph.edges.some(function (edge) { return edge.label === "conta no GitHub"; }));
});

test("domínio observado no DNS não duplica o próprio alvo no mapa", function () {
    let caseFile = cases.createCase("Domínio");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-domain",
        target_type: "domain",
        target: "project.vercel.app",
        findings: [
            { type: "domain", value: "project.vercel.app", sources: ["dns_domain"], state: "observed" },
            { type: "cname", value: "cname.vercel-dns.com", sources: ["dns_domain"], state: "derived" }
        ]
    }));
    const graph = cases.buildGraph(caseFile);
    assert.equal(graph.nodes.filter(function (node) { return node.label === "project.vercel.app"; }).length, 1);
    assert.ok(graph.edges.some(function (edge) { return edge.label === "aponta via CNAME"; }));
});

test("infraestrutura do domínio preserva a cadeia IP, prefixo e ASN", function () {
    let caseFile = cases.createCase("Infraestrutura");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-infra",
        target_type: "domain",
        target: "example.com",
        findings: [
            { type: "ip_address", value: "1.1.1.1", sources: ["dns_domain"], state: "observed" },
            { type: "network_prefix", value: "1.1.1.0/24", sources: ["domain_network"], state: "observed" },
            { type: "asn", value: "AS13335", sources: ["domain_network"], state: "observed" }
        ],
        domain_network: {
            addresses: [{ address: "1.1.1.1", prefix: "1.1.1.0/24", asns: [13335] }],
            asns: [{ number: 13335, holder: "Cloudflare, Inc.", registry: "ARIN" }]
        }
    }));
    const graph = cases.buildGraph(caseFile);
    const labels = graph.edges.map(function (edge) { return edge.label; });
    assert.ok(labels.includes("resolve para"));
    assert.ok(labels.includes("pertence ao prefixo"));
    assert.ok(labels.includes("anunciado por"));
    assert.equal(graph.nodes.filter(function (node) { return node.label === "1.1.1.1"; }).length, 1);
    assert.equal(graph.nodes.find(function (node) { return node.label === "AS13335"; }).detail, "Cloudflare, Inc.");
});

test("comparação separa sinais compartilhados e exclusivos", function () {
    let caseFile = cases.createCase("Comparação");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-left",
        target_type: "email",
        target: "ana@example.com",
        email_analysis: { domain: "example.com", username_candidate: "ana" },
        findings: [
            { type: "profile_url", value: "https://github.com/ana", sources: ["GitHub"], state: "verified" },
            { type: "ip_address", value: "192.0.2.10", sources: ["DNS"], state: "observed" }
        ]
    }));
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-right",
        target_type: "username",
        target: "@ana",
        findings: [
            { type: "profile_url", value: "https://github.com/ana/", sources: ["GitHub"], state: "observed" },
            { type: "domain", value: "outro.example", sources: ["busca pública"], state: "derived" }
        ]
    }));

    const comparison = cases.compareInvestigations(caseFile, "job-left", "job-right");
    const sharedProfile = comparison.shared.find(function (item) { return item.value === "https://github.com/ana"; });
    assert.ok(sharedProfile);
    assert.equal(sharedProfile.left_state, "verified");
    assert.equal(sharedProfile.right_state, "observed");
    assert.ok(comparison.left_only.some(function (item) { return item.value === "192.0.2.10"; }));
    assert.ok(comparison.right_only.some(function (item) { return item.value === "outro.example"; }));
    assert.ok(comparison.distinct_categories.some(function (item) { return item.category === "domain"; }));
});

test("comparação recusa o mesmo alvo e nunca expõe CPF", function () {
    let caseFile = cases.createCase("Privacidade");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-cpf-compare",
        target_type: "cpf",
        target: "529.982.247-25",
        cpf_report: { valid: true, masked_cpf: "***.***.***-25" }
    }));
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "job-domain-compare",
        target_type: "domain",
        target: "example.com",
        findings: [{ type: "domain", value: "example.com", sources: ["DNS"] }]
    }));
    assert.throws(function () {
        cases.compareInvestigations(caseFile, "job-domain-compare", "job-domain-compare");
    }, /duas investigações diferentes/);
    assert.equal(JSON.stringify(cases.comparisonSignals(caseFile.investigations[0])).includes("529.982.247-25"), false);
});

test("pacotes públicos permanecem no caso, no grafo e na comparação", function () {
    function packageJob(id, target) {
        return {
            id: id,
            target_type: "username",
            target: target,
            findings: [{ type: "package", value: "npm:shared-tool", sources: ["package_intelligence"], state: "observed" }],
            packages: {
                username: target.replace(/^@/, ""),
                packages: [{
                    registry: "npm",
                    name: "shared-tool",
                    version: "1.2.0",
                    url: "https://www.npmjs.com/package/shared-tool",
                    repository_url: "https://github.com/example/shared-tool",
                    maintainers: [target.replace(/^@/, "")],
                    match_type: "maintainer"
                }]
            }
        };
    }

    let caseFile = cases.createCase("Pacotes");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation(packageJob("pkg-a", "@alice")));
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation(packageJob("pkg-b", "@bob")));
    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.investigations[0].packages.packages[0].name, "shared-tool");

    const graph = cases.buildGraph(restored);
    assert.equal(graph.nodes.filter(function (node) { return node.label === "shared-tool"; }).length, 1);
    assert.ok(graph.edges.some(function (edge) { return edge.label === "mantém pacote no npm"; }));

    const comparison = cases.compareInvestigations(restored, "pkg-a", "pkg-b");
    assert.ok(comparison.shared.some(function (signal) { return signal.category === "package"; }));
});

test("candidato do Stack Overflow preserva a origem e o link declarado", function () {
    let caseFile = cases.createCase("Presença técnica");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "stack-alice",
        target_type: "username",
        target: "@alice",
        findings: [{ type: "profile_url", value: "https://stackoverflow.com/users/42/alice", sources: ["stack_overflow"], state: "observed" }],
        stack_overflow: {
            query: "alice",
            status: "found",
            profiles: [{
                user_id: 42,
                display_name: "Alice Dev",
                profile_url: "https://stackoverflow.com/users/42/alice",
                website_url: "https://github.com/alice",
                reputation: 1200,
                match_type: "linked_profile",
                match_reason: "link público aponta para o mesmo username",
                confidence: 0.9,
                created_at: "2021-01-01T00:00:00Z"
            }]
        }
    }));

    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.investigations[0].stack_overflow.profiles[0].user_id, 42);
    const graph = cases.buildGraph(restored);
    assert.equal(graph.nodes.filter(function (node) { return node.url === "https://stackoverflow.com/users/42/alice"; }).length, 1);
    assert.ok(graph.edges.some(function (edge) { return edge.label === "perfil candidato no Stack Overflow"; }));
    assert.ok(graph.edges.some(function (edge) { return edge.label === "declara link"; }));
    assert.ok(cases.comparisonSignals(restored.investigations[0]).some(function (signal) {
        return signal.value === "https://stackoverflow.com/users/42/alice";
    }));
});

test("documentos públicos preservam hash e vínculos citados no caso", function () {
    let caseFile = cases.createCase("Documentos");
    caseFile = cases.addInvestigation(caseFile, cases.snapshotInvestigation({
        id: "document-example",
        target_type: "domain",
        target: "example.com",
        documents: {
            domain: "example.com",
            documents: [{
                url: "https://example.com/relatorio.pdf",
                filename: "relatorio.pdf",
                format: "pdf",
                title: "Relatório público",
                author: "Equipe",
                sha256: "a".repeat(64),
                emails: ["contato@example.com"],
                domains: ["cdn.example.com"],
                source: "sitemap.xml"
            }]
        }
    }));

    const restored = cases.parseCase(cases.serializeCase(caseFile));
    assert.equal(restored.investigations[0].documents.documents[0].sha256, "a".repeat(64));
    const graph = cases.buildGraph(restored);
    assert.ok(graph.edges.some(function (edge) { return edge.label === "publica documento"; }));
    assert.ok(graph.edges.some(function (edge) { return edge.label === "menciona email"; }));
    assert.ok(graph.edges.some(function (edge) { return edge.label === "menciona domínio"; }));
    assert.ok(cases.comparisonSignals(restored.investigations[0]).some(function (signal) {
        return signal.category === "document" && signal.value === "https://example.com/relatorio.pdf";
    }));
});
