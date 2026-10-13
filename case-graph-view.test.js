const test = require("node:test");
const assert = require("node:assert/strict");
const view = require("./case-graph-view.js");

test("layout distribui alvos, entidades e fontes em colunas estáveis", function () {
    const graph = { nodes: [
        { id: "target", kind: "target" },
        { id: "entity", kind: "entity" },
        { id: "source", kind: "source" }
    ] };
    const layout = view.layoutGraph(graph);
    assert.equal(layout.positions.get("target").x, 155);
    assert.equal(layout.positions.get("entity").x, 520);
    assert.equal(layout.positions.get("source").x, 885);
    assert.ok(layout.height >= 330);
});

test("rótulos visuais possuem fallback legível", function () {
    assert.equal(view.kindLabel("source"), "Fonte pública");
    assert.equal(view.stateLabel("verified"), "Verificado");
    assert.equal(view.stateLabel("unknown"), "Observado");
});

test("texto longo é truncado sem ultrapassar o limite", function () {
    assert.equal(view.truncate("abcdefghijkl", 6), "abcde…");
    assert.equal(view.truncate("abc", 6), "abc");
});
