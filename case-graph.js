(function (root, factory) {
    const api = factory();
    if (typeof module === "object" && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.HeisenbergCases = api;
    }
}(typeof window !== "undefined" ? window : globalThis, function () {
    "use strict";

    const SCHEMA = "heisenberg-case/v1";

    function now() {
        return new Date().toISOString();
    }

    function makeId(prefix) {
        const random = typeof crypto !== "undefined" && crypto.randomUUID
            ? crypto.randomUUID()
            : Math.random().toString(36).slice(2) + Date.now().toString(36);
        return prefix + "-" + random;
    }

    function cleanText(value, fallback) {
        const text = String(value || "").trim();
        return text || fallback || "";
    }

    function createCase(title) {
        const timestamp = now();
        return {
            schema: SCHEMA,
            id: makeId("case"),
            title: cleanText(title, "Caso sem título").slice(0, 120),
            created_at: timestamp,
            updated_at: timestamp,
            investigations: []
        };
    }

    function safeTarget(job) {
        if (job.target_type === "cpf") {
            return job.cpf_report && job.cpf_report.masked_cpf
                ? job.cpf_report.masked_cpf
                : "CPF mascarado";
        }
        if (job.target_type === "cnpj" && job.cnpj_report && job.cnpj_report.formatted_cnpj) {
            return job.cnpj_report.formatted_cnpj;
        }
        return cleanText(job.target, "Alvo não informado").slice(0, 320);
    }

    function copyFinding(finding) {
        return {
            type: cleanText(finding.type, "evidence"),
            value: cleanText(finding.value, "(sem valor)").slice(0, 1000),
            sources: Array.isArray(finding.sources) ? finding.sources.map(String).slice(0, 20) : [],
            confidence: Number(finding.confidence) || 0,
            state: cleanText(finding.state, "observed"),
            fetched_at: finding.fetched_at || null
        };
    }

    function copyCandidate(candidate) {
        return {
            id: cleanText(candidate.id, makeId("candidate")),
            display_name: cleanText(candidate.display_name, "Possível correspondência").slice(0, 240),
            score: Number(candidate.score) || 0,
            contradictions: Array.isArray(candidate.contradictions)
                ? candidate.contradictions.map(String).slice(0, 20)
                : [],
            evidence: Array.isArray(candidate.evidence) ? candidate.evidence.map(function (evidence) {
                return {
                    source: cleanText(evidence.source, "fonte desconhecida"),
                    url: cleanText(evidence.url).slice(0, 1500),
                    title: cleanText(evidence.title).slice(0, 320),
                    state: cleanText(evidence.state, "observed")
                };
            }).slice(0, 50) : []
        };
    }

    function copyProfiles(profiles) {
        return Array.isArray(profiles) ? profiles.map(function (profile) {
            return {
                source: cleanText(profile.source, "fonte desconhecida"),
                display_name: cleanText(profile.display_name).slice(0, 240),
                username: cleanText(profile.username).slice(0, 160),
                profile_url: cleanText(profile.profile_url).slice(0, 1500),
                company: cleanText(profile.company).slice(0, 240),
                location: cleanText(profile.location).slice(0, 240)
            };
        }).slice(0, 50) : [];
    }

    function copyDomainNetwork(network) {
        if (!network || typeof network !== "object") {
            return null;
        }
        return {
            addresses: Array.isArray(network.addresses) ? network.addresses.map(function (item) {
                return {
                    address: cleanText(item.address).slice(0, 80),
                    prefix: cleanText(item.prefix).slice(0, 80),
                    asns: Array.isArray(item.asns) ? item.asns.map(Number).filter(Number.isFinite).slice(0, 8) : []
                };
            }).filter(function (item) { return item.address; }).slice(0, 12) : [],
            asns: Array.isArray(network.asns) ? network.asns.map(function (item) {
                return {
                    number: Number(item.number) || 0,
                    holder: cleanText(item.holder).slice(0, 240),
                    registry: cleanText(item.registry).slice(0, 80)
                };
            }).filter(function (item) { return item.number > 0; }).slice(0, 12) : []
        };
    }

    function copyTimeline(events) {
        return Array.isArray(events) ? events.map(function (event) {
            const url = cleanText(event.url);
            return {
                at: event.at || null,
                kind: cleanText(event.kind, "event").slice(0, 80),
                meaning: cleanText(event.meaning, "observed").slice(0, 40),
                entity_type: cleanText(event.entity_type, "entity").slice(0, 80),
                entity: cleanText(event.entity).slice(0, 320),
                title: cleanText(event.title, "Evento público").slice(0, 320),
                detail: cleanText(event.detail).slice(0, 500),
                source: cleanText(event.source, "fonte pública").slice(0, 160),
                url: /^https?:\/\//i.test(url) ? url.slice(0, 1500) : "",
                state: cleanText(event.state, "observed").slice(0, 40)
            };
        }).filter(function (event) {
            return event.at && !Number.isNaN(new Date(event.at).getTime());
        }).slice(0, 100) : [];
    }

    function snapshotInvestigation(job, profiles) {
        if (!job || !job.id || !job.target_type) {
            throw new Error("Investigação inválida para inclusão no caso.");
        }

        const report = job.cnpj_report || null;
        return {
            id: String(job.id),
            target_type: String(job.target_type),
            target: safeTarget(job),
            created_at: job.created_at || now(),
            added_at: now(),
            findings: Array.isArray(job.findings) ? job.findings.map(copyFinding).slice(0, 250) : [],
            candidates: Array.isArray(job.candidates) ? job.candidates.map(copyCandidate).slice(0, 50) : [],
            profiles: copyProfiles(profiles),
            cpf: job.cpf_report ? {
                valid: !!job.cpf_report.valid,
                masked_cpf: cleanText(job.cpf_report.masked_cpf, "CPF mascarado"),
                checked_at: job.cpf_report.checked_at || null
            } : null,
            cnpj: report ? {
                status: cleanText(report.status),
                legal_name: cleanText(report.legal_name).slice(0, 320),
                trade_name: cleanText(report.trade_name).slice(0, 320),
                institutional_domain: cleanText(report.institutional_domain).slice(0, 320),
                registration_status: cleanText(report.registration_status).slice(0, 160)
            } : null,
            email: job.email_analysis ? {
                domain: cleanText(job.email_analysis.domain).slice(0, 320),
                domain_type: cleanText(job.email_analysis.domain_type).slice(0, 120),
                username_candidate: cleanText(job.email_analysis.username_candidate).slice(0, 160)
            } : null,
            domain_network: copyDomainNetwork(job.domain_network),
            timeline: copyTimeline(job.timeline)
        };
    }

    function normalizeStoredInvestigation(item) {
        const targetType = cleanText(item.target_type, "unknown");
        let target = cleanText(item.target, "Alvo não informado").slice(0, 320);
        const cpf = item.cpf && typeof item.cpf === "object" ? {
            valid: !!item.cpf.valid,
            masked_cpf: cleanText(item.cpf.masked_cpf, "CPF mascarado").slice(0, 40),
            checked_at: item.cpf.checked_at || null
        } : null;
        if (targetType === "cpf") {
            target = cpf && cpf.masked_cpf ? cpf.masked_cpf : "CPF mascarado";
        }
        const cnpj = item.cnpj && typeof item.cnpj === "object" ? {
            status: cleanText(item.cnpj.status).slice(0, 80),
            legal_name: cleanText(item.cnpj.legal_name).slice(0, 320),
            trade_name: cleanText(item.cnpj.trade_name).slice(0, 320),
            institutional_domain: cleanText(item.cnpj.institutional_domain).slice(0, 320),
            registration_status: cleanText(item.cnpj.registration_status).slice(0, 160)
        } : null;
        const email = item.email && typeof item.email === "object" ? {
            domain: cleanText(item.email.domain).slice(0, 320),
            domain_type: cleanText(item.email.domain_type).slice(0, 120),
            username_candidate: cleanText(item.email.username_candidate).slice(0, 160)
        } : null;
		const domainNetwork = copyDomainNetwork(item.domain_network);

        return {
            id: cleanText(item.id, makeId("investigation")),
            target_type: targetType,
            target: target,
            created_at: item.created_at || now(),
            added_at: item.added_at || now(),
            findings: Array.isArray(item.findings) ? item.findings.map(copyFinding).slice(0, 250) : [],
            candidates: Array.isArray(item.candidates) ? item.candidates.map(copyCandidate).slice(0, 50) : [],
            profiles: copyProfiles(item.profiles),
            cpf: cpf,
            cnpj: cnpj,
            email: email,
            domain_network: domainNetwork,
            timeline: copyTimeline(item.timeline)
        };
    }

    function addInvestigation(caseFile, snapshot) {
        const normalized = normalizeCase(caseFile);
        const index = normalized.investigations.findIndex(function (item) {
            return item.id === snapshot.id;
        });
        if (index >= 0) {
            normalized.investigations[index] = snapshot;
        } else {
            normalized.investigations.push(snapshot);
        }
        normalized.updated_at = now();
        return normalized;
    }

    function removeInvestigation(caseFile, investigationId) {
        const normalized = normalizeCase(caseFile);
        const id = cleanText(investigationId);
        normalized.investigations = normalized.investigations.filter(function (item) {
            return item.id !== id;
        });
        normalized.updated_at = now();
        return normalized;
    }

    function normalizeCase(value) {
        if (!value || value.schema !== SCHEMA || !Array.isArray(value.investigations)) {
            throw new Error("O arquivo não é um caso Heisenberg compatível.");
        }
        return {
            schema: SCHEMA,
            id: cleanText(value.id, makeId("case")),
            title: cleanText(value.title, "Caso sem título").slice(0, 120),
            created_at: value.created_at || now(),
            updated_at: value.updated_at || now(),
            investigations: value.investigations.filter(function (item) {
                return item && item.id && item.target_type && item.target;
            }).slice(0, 100).map(normalizeStoredInvestigation)
        };
    }

    function serializeCase(caseFile) {
        return JSON.stringify(normalizeCase(caseFile), null, 2);
    }

    function parseCase(text) {
        let value;
        try {
            value = JSON.parse(text);
        } catch (error) {
            throw new Error("O arquivo selecionado não contém JSON válido.");
        }
        return normalizeCase(value);
    }

    function graphNode(nodes, id, label, kind, detail, url) {
        if (!nodes.has(id)) {
            nodes.set(id, {
                id: id,
                label: cleanText(label, "Sem identificação").slice(0, 120),
                kind: kind,
                detail: cleanText(detail).slice(0, 180),
                url: /^https?:\/\//i.test(cleanText(url)) ? cleanText(url).slice(0, 1500) : ""
            });
        } else if (!nodes.get(id).url && /^https?:\/\//i.test(cleanText(url))) {
            nodes.get(id).url = cleanText(url).slice(0, 1500);
        }
        return id;
    }

    function edgeKey(from, to, label) {
        return [from, to, label].join("|");
    }

    function publicServiceName(source, url) {
        const value = (cleanText(source) + " " + cleanText(url)).toLowerCase();
        if (value.includes("github")) {
            return "GitHub";
        }
        if (value.includes("gitlab")) {
            return "GitLab";
        }
        if (value.includes("linkedin")) {
            return "LinkedIn";
        }
        return cleanText(source, "serviço público");
    }

    function findingRelationshipLabel(type) {
        return {
            cname: "aponta via CNAME",
            subdomain: "subdomínio relacionado",
            profile_url: "perfil público",
            email_domain: "domínio do email",
            legal_name: "razão social",
            trade_name: "nome comercial",
            username: "nome de usuário",
            username_candidate: "possível nome de usuário",
            ip_address: "resolve para",
            network_prefix: "pertence ao prefixo",
            asn: "anunciado por"
        }[type] || "evidência pública";
    }

    function buildGraph(caseFile) {
        const normalized = normalizeCase(caseFile);
        const nodes = new Map();
        const edges = new Map();

        function connect(from, to, label, state) {
            const key = edgeKey(from, to, label);
            if (!edges.has(key)) {
                edges.set(key, { from: from, to: to, label: label, state: state || "observed" });
            }
        }

        normalized.investigations.forEach(function (investigation) {
            if (investigation.target_type === "cpf") {
                return;
            }

            const targetId = graphNode(
                nodes,
                "target:" + investigation.id,
                investigation.target,
                "target",
                investigation.target_type.toUpperCase()
            );

            const profileURLs = new Set((investigation.profiles || []).map(function (profile) {
                return cleanText(profile.profile_url).toLowerCase();
            }).filter(Boolean));
			const hasNetworkChain = investigation.domain_network && investigation.domain_network.addresses.length;

            (investigation.findings || []).forEach(function (finding, index) {
				if (hasNetworkChain && ["ip_address", "network_prefix", "asn"].includes(finding.type)) {
					return;
				}
                if (finding.type === "profile_url" && profileURLs.has(cleanText(finding.value).toLowerCase())) {
                    return;
                }
                if (finding.type === "domain" && cleanText(finding.value).toLowerCase() === cleanText(investigation.target).toLowerCase()) {
                    return;
                }
                const identity = finding.type + ":" + finding.value;
                const findingId = graphNode(
                    nodes,
                    "finding:" + identity,
                    finding.value,
                    "entity",
                    finding.type + (finding.sources && finding.sources.length ? " · " + finding.sources.join(", ") : "")
                );
                connect(targetId, findingId, findingRelationshipLabel(finding.type), finding.state);
            });

			if (hasNetworkChain) {
				const asnDetails = new Map((investigation.domain_network.asns || []).map(function (item) {
					return [item.number, item];
				}));
				investigation.domain_network.addresses.forEach(function (address) {
					const ipId = graphNode(nodes, "ip:" + address.address, address.address, "entity", "endereço IP público");
					connect(targetId, ipId, "resolve para", "observed");
					let parentId = ipId;
					if (address.prefix) {
						const prefixId = graphNode(nodes, "prefix:" + address.prefix, address.prefix, "entity", "prefixo de rede");
						connect(ipId, prefixId, "pertence ao prefixo", "observed");
						parentId = prefixId;
					}
					(address.asns || []).forEach(function (number) {
						const details = asnDetails.get(number) || {};
						const asnId = graphNode(nodes, "asn:" + number, "AS" + number, "entity", details.holder || details.registry || "sistema autônomo");
						connect(parentId, asnId, "anunciado por", "observed");
					});
				});
			}

            (investigation.candidates || []).forEach(function (candidate) {
                const candidateId = graphNode(
                    nodes,
                    "candidate:" + candidate.id,
                    candidate.display_name,
                    "entity",
                    Math.round((candidate.score || 0) * 100) + "% de confiança"
                );
                connect(targetId, candidateId, "possível correspondência", candidate.contradictions && candidate.contradictions.length ? "contradicted" : "observed");
                (candidate.evidence || []).forEach(function (evidence) {
                    const sourceId = graphNode(
                        nodes,
                        "source:" + (evidence.url || evidence.source),
                        evidence.title || evidence.source,
                        "source",
                        evidence.url || evidence.source,
                        evidence.url
                    );
                    connect(candidateId, sourceId, "fonte", evidence.state);
                });
            });

            (investigation.profiles || []).forEach(function (profile) {
                const label = profile.display_name || profile.username || profile.source;
                const service = publicServiceName(profile.source, profile.profile_url);
                const profileId = graphNode(nodes, "profile:" + (profile.profile_url || profile.source + label), label, "entity", "conta no " + service, profile.profile_url);
                connect(targetId, profileId, "conta no " + service, "observed");
                if (profile.company) {
                    const companyId = graphNode(nodes, "organization:" + profile.company.toLowerCase(), profile.company, "entity", "organização declarada");
                    connect(profileId, companyId, "declara vínculo", "observed");
                }
            });

            if (investigation.cnpj && investigation.cnpj.status === "found") {
                const companyLabel = investigation.cnpj.trade_name || investigation.cnpj.legal_name || "Empresa localizada";
                const companyId = graphNode(nodes, "organization:" + companyLabel.toLowerCase(), companyLabel, "entity", investigation.cnpj.registration_status);
                connect(targetId, companyId, "cadastro empresarial", "verified");
                if (investigation.cnpj.institutional_domain) {
                    const domain = investigation.cnpj.institutional_domain;
                    const domainId = graphNode(nodes, "domain:" + domain.toLowerCase(), domain, "entity", "domínio institucional");
                    connect(companyId, domainId, "domínio", "derived");
                }
            }

            if (investigation.email && investigation.email.domain) {
                const domain = investigation.email.domain;
                const domainId = graphNode(nodes, "domain:" + domain.toLowerCase(), domain, "entity", investigation.email.domain_type);
                connect(targetId, domainId, "domínio do email", "derived");
            }
        });

        return { nodes: Array.from(nodes.values()), edges: Array.from(edges.values()) };
    }

    function filterGraph(graph, state) {
        const selectedState = cleanText(state, "all");
        if (!graph || !Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
            return { nodes: [], edges: [] };
        }
        if (selectedState === "all") {
            return { nodes: graph.nodes.slice(), edges: graph.edges.slice() };
        }
        const edges = graph.edges.filter(function (edge) {
            return edge.state === selectedState;
        });
        const connected = new Set();
        edges.forEach(function (edge) {
            connected.add(edge.from);
            connected.add(edge.to);
        });
        return {
            nodes: graph.nodes.filter(function (node) { return connected.has(node.id); }),
            edges: edges
        };
    }

    return {
        SCHEMA: SCHEMA,
        createCase: createCase,
        snapshotInvestigation: snapshotInvestigation,
        addInvestigation: addInvestigation,
        removeInvestigation: removeInvestigation,
        normalizeCase: normalizeCase,
        serializeCase: serializeCase,
        parseCase: parseCase,
        buildGraph: buildGraph,
        filterGraph: filterGraph,
        publicServiceName: publicServiceName,
        findingRelationshipLabel: findingRelationshipLabel
    };
}));
