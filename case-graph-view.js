(function (root, factory) {
    const api = factory();
    if (typeof module === "object" && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.HeisenbergGraphView = api;
    }
}(typeof window !== "undefined" ? window : globalThis, function () {
    "use strict";

    function layoutGraph(graph) {
        const columns = { target: [], entity: [], status: [], source: [] };
        graph.nodes.forEach(function (node) {
            (columns[node.kind] || columns.entity).push(node);
        });
        const middle = columns.entity.concat(columns.status);
        const groups = [columns.target, middle, columns.source];
        const xValues = [155, 520, 885];
        const maxRows = Math.max(1, groups[0].length, groups[1].length, groups[2].length);
        const height = Math.max(330, maxRows * 94 + 64);
        const positions = new Map();
        groups.forEach(function (nodes, columnIndex) {
            const spacing = height / (nodes.length + 1);
            nodes.forEach(function (node, index) {
                positions.set(node.id, { x: xValues[columnIndex], y: spacing * (index + 1) });
            });
        });
        return { height: height, positions: positions };
    }

    function nodeInitial(node) {
        if (node.kind === "target") {
            return "A";
        }
        if (node.kind === "source") {
            return "F";
        }
        if (node.kind === "status") {
            return "✓";
        }
        return (node.label || "I").trim().charAt(0).toUpperCase();
    }

    function kindLabel(kind) {
        return {
            target: "Alvo da investigação",
            entity: "Entidade relacionada",
            source: "Fonte pública",
            status: "Resultado de validação"
        }[kind] || "Item relacionado";
    }

    function stateLabel(state) {
        return {
            verified: "Verificado",
            corroborated: "Corroborado",
            derived: "Derivado",
            contradicted: "Contraditório",
            observed: "Observado"
        }[state] || "Observado";
    }

    function truncate(value, limit) {
        const text = String(value || "");
        return text.length > limit ? text.slice(0, limit - 1) + "…" : text;
    }

    function connectionsForNode(graph, nodeId) {
        const nodes = new Map((graph.nodes || []).map(function (node) {
            return [node.id, node];
        }));
        return (graph.edges || []).filter(function (edge) {
            return edge.from === nodeId || edge.to === nodeId;
        }).map(function (edge) {
            const outgoing = edge.from === nodeId;
            return {
                edge: edge,
                node: nodes.get(outgoing ? edge.to : edge.from),
                direction: outgoing ? "outgoing" : "incoming"
            };
        }).filter(function (connection) {
            return !!connection.node;
        });
    }

    return {
        layoutGraph: layoutGraph,
        nodeInitial: nodeInitial,
        kindLabel: kindLabel,
        stateLabel: stateLabel,
        truncate: truncate,
        connectionsForNode: connectionsForNode
    };
}));
