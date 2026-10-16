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

    function copyPackageReport(report) {
        if (!report || typeof report !== "object") {
            return null;
        }
        return {
            username: cleanText(report.username).slice(0, 160),
            packages: Array.isArray(report.packages) ? report.packages.map(function (item) {
                const url = cleanText(item.url);
                const repositoryURL = cleanText(item.repository_url);
                return {
                    registry: cleanText(item.registry).slice(0, 40),
                    name: cleanText(item.name).slice(0, 240),
                    version: cleanText(item.version).slice(0, 80),
                    description: cleanText(item.description).slice(0, 500),
                    url: /^https?:\/\//i.test(url) ? url.slice(0, 1500) : "",
                    repository_url: /^https?:\/\//i.test(repositoryURL) ? repositoryURL.slice(0, 1500) : "",
                    maintainers: Array.isArray(item.maintainers) ? item.maintainers.map(String).slice(0, 20) : [],
                    match_type: cleanText(item.match_type).slice(0, 80),
                    first_published_at: item.first_published_at || null,
                    published_at: item.published_at || null,
                    downloads: Math.max(0, Number(item.downloads) || 0)
                };
            }).filter(function (item) { return item.registry && item.name; }).slice(0, 40) : []
        };
    }

    function copyStackOverflowReport(report) {
        if (!report || typeof report !== "object") {
            return null;
        }
        return {
            query: cleanText(report.query).slice(0, 160),
            status: cleanText(report.status).slice(0, 40),
            profiles: Array.isArray(report.profiles) ? report.profiles.map(function (profile) {
                const profileURL = cleanText(profile.profile_url);
                const websiteURL = cleanText(profile.website_url);
                return {
                    user_id: Number(profile.user_id) || 0,
                    display_name: cleanText(profile.display_name).slice(0, 240),
                    profile_url: /^https?:\/\//i.test(profileURL) ? profileURL.slice(0, 1500) : "",
                    website_url: /^https?:\/\//i.test(websiteURL) ? websiteURL.slice(0, 1500) : "",
                    reputation: Number(profile.reputation) || 0,
                    match_type: cleanText(profile.match_type).slice(0, 80),
                    match_reason: cleanText(profile.match_reason).slice(0, 240),
                    confidence: Math.max(0, Math.min(1, Number(profile.confidence) || 0)),
                    created_at: profile.created_at || null
                };
            }).filter(function (profile) { return profile.profile_url; }).slice(0, 20) : []
        };
    }

    function copyDocumentReport(report) {
        if (!report || typeof report !== "object") {
            return null;
        }
        return {
            domain: cleanText(report.domain).slice(0, 320),
            documents: Array.isArray(report.documents) ? report.documents.map(function (document) {
                const url = cleanText(document.url);
                return {
                    url: /^https?:\/\//i.test(url) ? url.slice(0, 1500) : "",
                    filename: cleanText(document.filename).slice(0, 320),
                    format: cleanText(document.format).slice(0, 20),
                    title: cleanText(document.title).slice(0, 320),
                    author: cleanText(document.author).slice(0, 240),
                    sha256: cleanText(document.sha256).slice(0, 128),
                    emails: Array.isArray(document.emails) ? document.emails.map(String).slice(0, 20) : [],
                    domains: Array.isArray(document.domains) ? document.domains.map(String).slice(0, 30) : [],
                    source: cleanText(document.source).slice(0, 120)
                };
            }).filter(function (document) { return document.url; }).slice(0, 12) : []
        };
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
            packages: copyPackageReport(job.packages),
            stack_overflow: copyStackOverflowReport(job.stack_overflow),
            documents: copyDocumentReport(job.documents),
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
		const packages = copyPackageReport(item.packages);
		const stackOverflow = copyStackOverflowReport(item.stack_overflow);
		const documents = copyDocumentReport(item.documents);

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
            packages: packages,
            stack_overflow: stackOverflow,
            documents: documents,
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

    function canonicalComparisonValue(value, category) {
        let normalized = cleanText(value).toLowerCase();
        if (category === "profile") {
            try {
                const parsed = new URL(normalized);
                parsed.hash = "";
                parsed.search = "";
                normalized = parsed.toString().replace(/\/$/, "");
            } catch (error) {
                normalized = normalized.replace(/\/$/, "");
            }
        }
        if (category === "username") {
            normalized = normalized.replace(/^@/, "");
        }
        return normalized;
    }

    function comparisonCategory(type) {
        const value = cleanText(type).toLowerCase();
        if (["domain", "cname", "email_domain", "institutional_domain"].includes(value)) {
            return "domain";
        }
        if (value === "profile_url") {
            return "profile";
        }
        if (["username", "username_candidate"].includes(value)) {
            return "username";
        }
        if (["ip_address", "network_prefix", "asn"].includes(value)) {
            return "network";
        }
        if (["legal_name", "trade_name", "company", "organization"].includes(value)) {
            return "organization";
        }
        if (value === "location") {
            return "location";
        }
        if (value === "package") {
            return "package";
        }
        return "evidence";
    }

    function strongestState(first, second) {
        const rank = { contradicted: 0, derived: 1, observed: 2, corroborated: 3, verified: 4 };
        return (rank[second] || 0) > (rank[first] || 0) ? second : first;
    }

    function comparisonSignals(investigation) {
        if (!investigation || investigation.target_type === "cpf") {
            return [];
        }
        const signals = new Map();

        function add(category, value, type, state, sources) {
            const cleanValue = cleanText(value);
            if (!cleanValue || category === "cpf") {
                return;
            }
            const canonical = canonicalComparisonValue(cleanValue, category);
            if (!canonical) {
                return;
            }
            const key = category + ":" + canonical;
            const sourceList = Array.isArray(sources) ? sources.map(String).filter(Boolean) : [];
            if (signals.has(key)) {
                const current = signals.get(key);
                current.state = strongestState(current.state, cleanText(state, "observed"));
                current.sources = Array.from(new Set(current.sources.concat(sourceList))).slice(0, 20);
                return;
            }
            signals.set(key, {
                key: key,
                category: category,
                type: cleanText(type, "evidence"),
                value: cleanValue.slice(0, 1000),
                state: cleanText(state, "observed"),
                sources: sourceList.slice(0, 20)
            });
        }

        (investigation.findings || []).forEach(function (finding) {
            if (cleanText(finding.type).toLowerCase() === "cpf") {
                return;
            }
            add(comparisonCategory(finding.type), finding.value, finding.type, finding.state, finding.sources);
        });
        (investigation.profiles || []).forEach(function (profile) {
            add("profile", profile.profile_url, "profile_url", "observed", [profile.source]);
            add("username", profile.username, "username", "observed", [profile.source]);
            add("organization", profile.company, "company", "observed", [profile.source]);
            add("location", profile.location, "location", "observed", [profile.source]);
        });
        if (investigation.email) {
            add("domain", investigation.email.domain, "email_domain", "derived", ["análise de email"]);
            add("username", investigation.email.username_candidate, "username_candidate", "derived", ["análise de email"]);
        }
        if (investigation.cnpj && investigation.cnpj.status === "found") {
            add("organization", investigation.cnpj.legal_name, "legal_name", "verified", ["cadastro empresarial"]);
            add("organization", investigation.cnpj.trade_name, "trade_name", "verified", ["cadastro empresarial"]);
            add("domain", investigation.cnpj.institutional_domain, "institutional_domain", "derived", ["cadastro empresarial"]);
        }
        if (investigation.domain_network) {
            (investigation.domain_network.addresses || []).forEach(function (address) {
                add("network", address.address, "ip_address", "observed", ["rede pública"]);
                add("network", address.prefix, "network_prefix", "observed", ["rede pública"]);
                (address.asns || []).forEach(function (number) {
                    add("network", "AS" + number, "asn", "observed", ["rede pública"]);
                });
            });
        }
        if (investigation.packages) {
            (investigation.packages.packages || []).forEach(function (pkg) {
                add("package", pkg.registry + ":" + pkg.name, "package", "observed", [pkg.registry]);
                add("profile", pkg.repository_url, "package_repository", "derived", [pkg.registry]);
            });
        }
        if (investigation.stack_overflow) {
            (investigation.stack_overflow.profiles || []).forEach(function (profile) {
                add("profile", profile.profile_url, "stack_overflow_profile", "observed", ["Stack Overflow"]);
                add("profile", profile.website_url, "declared_profile", "derived", ["Stack Overflow"]);
            });
        }
        if (investigation.documents) {
            (investigation.documents.documents || []).forEach(function (document) {
                add("document", document.url, "public_document", "observed", [document.source || "documento público"]);
                document.emails.forEach(function (email) {
                    add("email", email, "document_email", "observed", [document.url]);
                });
                document.domains.forEach(function (domain) {
                    add("domain", domain, "document_domain", "observed", [document.url]);
                });
            });
        }
        return Array.from(signals.values()).sort(function (a, b) {
            return a.category.localeCompare(b.category) || a.value.localeCompare(b.value);
        });
    }

    function compareInvestigations(caseFile, leftId, rightId) {
        const normalized = normalizeCase(caseFile);
        const eligible = normalized.investigations.filter(function (item) {
            return item.target_type !== "cpf";
        });
        const left = eligible.find(function (item) { return item.id === leftId; });
        const right = eligible.find(function (item) { return item.id === rightId; });
        if (!left || !right || left.id === right.id) {
            throw new Error("Selecione duas investigações diferentes para comparar.");
        }

        const leftSignals = comparisonSignals(left);
        const rightSignals = comparisonSignals(right);
        const leftByKey = new Map(leftSignals.map(function (signal) { return [signal.key, signal]; }));
        const rightByKey = new Map(rightSignals.map(function (signal) { return [signal.key, signal]; }));
        const shared = leftSignals.filter(function (signal) { return rightByKey.has(signal.key); }).map(function (signal) {
            const other = rightByKey.get(signal.key);
            return {
                key: signal.key,
                category: signal.category,
                type: signal.type,
                value: signal.value,
                left_state: signal.state,
                right_state: other.state,
                sources: Array.from(new Set(signal.sources.concat(other.sources))).slice(0, 20)
            };
        });
        const leftOnly = leftSignals.filter(function (signal) { return !rightByKey.has(signal.key); });
        const rightOnly = rightSignals.filter(function (signal) { return !leftByKey.has(signal.key); });
        const distinctCategories = Array.from(new Set(leftOnly.map(function (item) { return item.category; }))).filter(function (category) {
            return rightOnly.some(function (item) { return item.category === category; });
        }).map(function (category) {
            return {
                category: category,
                left: leftOnly.filter(function (item) { return item.category === category; }),
                right: rightOnly.filter(function (item) { return item.category === category; })
            };
        });

        return {
            left: { id: left.id, target: left.target, target_type: left.target_type, signal_count: leftSignals.length },
            right: { id: right.id, target: right.target, target_type: right.target_type, signal_count: rightSignals.length },
            shared: shared,
            left_only: leftOnly,
            right_only: rightOnly,
            distinct_categories: distinctCategories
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
            asn: "anunciado por",
            package: "pacote público",
			public_document: "documento público",
			document_email: "email citado no documento",
			document_domain: "domínio citado no documento"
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
            }).concat(investigation.stack_overflow ? investigation.stack_overflow.profiles.map(function (profile) {
                return cleanText(profile.profile_url).toLowerCase();
            }) : []).filter(Boolean));
			const hasNetworkChain = investigation.domain_network && investigation.domain_network.addresses.length;
			const hasPackageChain = investigation.packages && investigation.packages.packages.length;

            (investigation.findings || []).forEach(function (finding, index) {
				if (hasNetworkChain && ["ip_address", "network_prefix", "asn"].includes(finding.type)) {
					return;
				}
				if (hasPackageChain && finding.type === "package") {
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

            if (investigation.stack_overflow) {
                investigation.stack_overflow.profiles.forEach(function (profile) {
                    const profileId = graphNode(
                        nodes,
                        "profile:" + profile.profile_url.toLowerCase(),
                        profile.display_name || "Stack Overflow",
                        "entity",
                        "Stack Overflow · " + profile.match_reason,
                        profile.profile_url
                    );
                    connect(targetId, profileId, "perfil candidato no Stack Overflow", "observed");
                    if (profile.website_url) {
                        const websiteId = graphNode(nodes, "source:" + profile.website_url.toLowerCase(), profile.website_url, "source", "link declarado no perfil", profile.website_url);
                        connect(profileId, websiteId, "declara link", "derived");
                    }
                });
            }

            if (hasPackageChain) {
                investigation.packages.packages.forEach(function (pkg) {
                    const packageId = graphNode(
                        nodes,
                        "package:" + pkg.registry.toLowerCase() + ":" + pkg.name.toLowerCase(),
                        pkg.name,
                        "entity",
                        pkg.registry + (pkg.version ? " · " + pkg.version : ""),
                        pkg.url
                    );
                    connect(targetId, packageId, "mantém pacote no " + pkg.registry, "observed");
                    if (pkg.repository_url) {
                        const repositoryId = graphNode(
                            nodes,
                            "source:" + pkg.repository_url.toLowerCase(),
                            "código-fonte · " + pkg.name,
                            "source",
                            pkg.repository_url,
                            pkg.repository_url
                        );
                        connect(packageId, repositoryId, "repositório declarado", "derived");
                    }
                });
            }

            if (investigation.documents) {
                investigation.documents.documents.forEach(function (document) {
                    const documentId = graphNode(
                        nodes,
                        "document:" + document.url.toLowerCase(),
                        document.title || document.filename || document.url,
                        "source",
                        (document.format || "documento").toUpperCase() + (document.author ? " · " + document.author : ""),
                        document.url
                    );
                    connect(targetId, documentId, "publica documento", "observed");
                    document.emails.forEach(function (email) {
                        const emailId = graphNode(nodes, "email:" + email.toLowerCase(), email, "entity", "email citado");
                        connect(documentId, emailId, "menciona email", "observed");
                    });
                    document.domains.forEach(function (domain) {
                        const domainId = graphNode(nodes, "domain:" + domain.toLowerCase(), domain, "entity", "domínio citado");
                        connect(documentId, domainId, "menciona domínio", "observed");
                    });
                });
            }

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
        comparisonSignals: comparisonSignals,
        compareInvestigations: compareInvestigations,
        publicServiceName: publicServiceName,
        findingRelationshipLabel: findingRelationshipLabel
    };
}));
