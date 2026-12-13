"use strict";
/* Run: node tests/analyzer.test.js */
const assert = require("assert");
const { analyze } = require("../analyzer.js");
const EXAMPLES = require("../examples.js");

let passed = 0;
function check(name, fn) {
  fn();
  passed += 1;
  console.log("ok - " + name);
}

for (const example of EXAMPLES) {
  check("example " + example.id + " verdicts " + example.expectedVerdict, () => {
    const result = analyze(example.request);
    assert.strictEqual(result.verdict, example.expectedVerdict,
      "findings: " + JSON.stringify(result.findings.map((f) => f.code)));
  });
}

check("hidden drain names the attacker transfer", () => {
  const ex = EXAMPLES.find((e) => e.id === "hidden-drain");
  const result = analyze(ex.request);
  const hit = result.findings.find((f) => f.code === "HIDDEN_DANGEROUS_SUBINVOCATION");
  assert.ok(hit, "expected hidden sub-invocation finding");
  assert.ok(hit.detail.includes("5000"), "detail should carry the amount");
  assert.ok(hit.detail.includes("GATTACKER"), "detail should carry the recipient");
});

check("unbound payload flags network, nonce and tree binding", () => {
  const ex = EXAMPLES.find((e) => e.id === "unbound-payload");
  const codes = analyze(ex.request).findings.map((f) => f.code);
  for (const code of ["PAYLOAD_NOT_BOUND_NETWORK", "PAYLOAD_NOT_BOUND_NONCE",
                      "PAYLOAD_NOT_BOUND_INVOCATIONTREE", "MISSING_NONCE", "NETWORK_UNSPECIFIED"]) {
    assert.ok(codes.includes(code), "missing " + code + " in " + codes.join(","));
  }
});

check("display mismatch is critical", () => {
  const ex = JSON.parse(JSON.stringify(EXAMPLES[0].request));
  ex.displayed.contract = "CSOMETHINGELSEXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
  const result = analyze(ex);
  assert.strictEqual(result.verdict, "BLOCK");
  assert.ok(result.findings.some((f) => f.code === "DISPLAY_CONTRACT_MISMATCH"));
});

check("amount above display is critical", () => {
  const ex = JSON.parse(JSON.stringify(EXAMPLES[0].request));
  ex.invocation.args.amount = 10000;
  const result = analyze(ex);
  assert.ok(result.findings.some((f) => f.code === "AMOUNT_EXCEEDS_DISPLAY"));
  assert.strictEqual(result.verdict, "BLOCK");
});

check("duplicate nonce is flagged", () => {
  const ex = JSON.parse(JSON.stringify(EXAMPLES[0].request));
  ex.authEntries.push(JSON.parse(JSON.stringify(ex.authEntries[0])));
  const result = analyze(ex);
  assert.ok(result.findings.some((f) => f.code === "DUPLICATE_NONCE"));
});

check("empty request blocks instead of crashing", () => {
  assert.strictEqual(analyze(null).verdict, "BLOCK");
  assert.strictEqual(analyze({}).verdict, "BLOCK");
  assert.strictEqual(analyze({ invocation: "nope" }).verdict, "BLOCK");
});

check("safe example has zero critical or high findings", () => {
  const result = analyze(EXAMPLES[0].request);
  assert.strictEqual(result.counts.critical, 0);
  assert.strictEqual(result.counts.high, 0);
  assert.strictEqual(result.score, 100);
});

console.log("\n" + passed + " checks passed");
