#!/usr/bin/env node
/*
 * Real Stellar testnet example for Soroban Auth Sentinel.
 *
 * Creates (or reuses) two fresh TESTNET-only keypairs, funds them from
 * friendbot, and submits one real Soroban transaction: a 1 XLM transfer
 * through the native Stellar Asset Contract where the authorizer (account B)
 * is NOT the transaction source (account A). That forces a real signed
 * Soroban authorization entry (address, nonce, expiry, root invocation)
 * into the envelope, which is exactly what Sentinel reviews.
 *
 * Flow (the documented SDK pattern):
 *   1. simulateTransaction against Soroban RPC testnet, which supplies the
 *      correct footprint, resources, fee, and the auth entries to sign.
 *   2. authorizeEntry signs B's entry with an expiry ledger.
 *   3. assembleTransaction applies simulation resources/fee, the operation
 *      is replaced with the signed auth, A signs as source.
 *   4. sendTransaction + poll getTransaction until SUCCESS.
 *
 * An earlier version assembled footprint/resources by hand and submitted via
 * Horizon; the host trapped (tx_failed / function_trapped) because guessed
 * resources and pre-protocol-30 credential shape do not match what the host
 * expects. Simulation is the source of truth, never guess these.
 *
 * Testnet only. Never point this at mainnet or real funds.
 *
 * Keys are stored in SENTINEL_KEY_FILE (default ./testnet-keys.json next to
 * this script), mode 600, and are never printed. The resulting analyzer
 * request plus the verdict are written to ../real-testnet-example.json.
 *
 * Usage:
 *   cd tools && npm install && node testnet-example.cjs
 */
"use strict";

const fs = require("fs");
const path = require("path");
const SDK = require("@stellar/stellar-sdk");
const { analyze } = require("../analyzer.js");

const PASSPHRASE = SDK.Networks.TESTNET;
const RPC_URL = "https://soroban-testnet.stellar.org";
const HORIZON = "https://horizon-testnet.stellar.org";
const FRIENDBOT = "https://friendbot.stellar.org";
const SAC = SDK.Asset.native().contractId(PASSPHRASE);
const AMOUNT_STROOPS = 10000000n; // 1 XLM, tiny against the 10,000 XLM friendbot grant
const KEY_FILE = process.env.SENTINEL_KEY_FILE
  ? path.resolve(process.env.SENTINEL_KEY_FILE)
  : path.join(__dirname, "testnet-keys.json");
const OUT_FILE = path.join(__dirname, "..", "real-testnet-example.json");

async function getJson(url) {
  const res = await fetch(url);
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body };
}

function loadOrCreateKeys() {
  if (fs.existsSync(KEY_FILE)) {
    const saved = JSON.parse(fs.readFileSync(KEY_FILE, "utf8"));
    return {
      payer: SDK.Keypair.fromSecret(saved.payerSecret),
      authorizer: SDK.Keypair.fromSecret(saved.authorizerSecret),
      created: false
    };
  }
  const payer = SDK.Keypair.random();
  const authorizer = SDK.Keypair.random();
  fs.mkdirSync(path.dirname(KEY_FILE), { recursive: true });
  fs.writeFileSync(
    KEY_FILE,
    JSON.stringify(
      {
        network: "testnet",
        note: "Testnet-only keys for Soroban Auth Sentinel example. No real funds.",
        payerPublic: payer.publicKey(),
        payerSecret: payer.secret(),
        authorizerPublic: authorizer.publicKey(),
        authorizerSecret: authorizer.secret()
      },
      null,
      2
    ),
    { mode: 0o600 }
  );
  fs.chmodSync(KEY_FILE, 0o600);
  return { payer, authorizer, created: true };
}

async function ensureFunded(kp, label) {
  const acct = await getJson(`${HORIZON}/accounts/${kp.publicKey()}`);
  if (acct.status === 200) {
    console.log(`${label} already funded: ${kp.publicKey()}`);
    return acct.body;
  }
  console.log(`${label} funding from friendbot: ${kp.publicKey()}`);
  const fb = await getJson(`${FRIENDBOT}/?addr=${encodeURIComponent(kp.publicKey())}`);
  if (fb.status !== 200) throw new Error(`friendbot failed for ${label}: HTTP ${fb.status}`);
  const after = await getJson(`${HORIZON}/accounts/${kp.publicKey()}`);
  if (after.status !== 200) throw new Error(`account ${label} not visible after friendbot`);
  return after.body;
}

// XDR accessors differ across SDK majors (method vs property, address vs
// addressV2 credentials since protocol 30). Read defensively.
function field(obj, name) {
  if (!obj) return undefined;
  const v = obj[name];
  return typeof v === "function" ? v.call(obj) : v;
}

function readCredentials(entry) {
  const creds = field(entry, "credentials");
  const inner =
    field(creds, "addressV2") ||
    field(creds, "address") ||
    creds.address_v2 ||
    creds.address;
  const rawAddress = field(inner, "address");
  const address =
    typeof rawAddress === "string"
      ? rawAddress
      : SDK.Address.fromScAddress(rawAddress).toString();
  return {
    address,
    nonce: String(field(inner, "nonce")),
    signatureExpirationLedger: Number(
      field(inner, "signatureExpirationLedger") ??
        inner.signature_expiration_ledger
    )
  };
}

function readRootFunction(entry) {
  const root = field(entry, "rootInvocation") || entry.root_invocation;
  const fn = field(root, "function");
  const contractFn = field(fn, "contractFn") || fn.contract_fn;
  const name = field(contractFn, "functionName") ?? contractFn.function_name;
  return String(name);
}

async function main() {
  const { payer, authorizer, created } = loadOrCreateKeys();
  console.log(`keys ${created ? "created" : "reused"} (mode 600, secrets not printed)`);
  console.log(`payer/recipient A (tx source): ${payer.publicKey()}`);
  console.log(`authorizer/sender B (auth entry): ${authorizer.publicKey()}`);
  console.log(`native SAC testnet: ${SAC}`);
  await ensureFunded(payer, "A");
  await ensureFunded(authorizer, "B");

  const server = new SDK.rpc.Server(RPC_URL);
  const source = await server.getAccount(payer.publicKey());
  const args = [
    SDK.nativeToScVal(new SDK.Address(authorizer.publicKey())),
    SDK.nativeToScVal(new SDK.Address(payer.publicKey())),
    SDK.nativeToScVal(AMOUNT_STROOPS, { type: "i128" })
  ];
  const tx = new SDK.TransactionBuilder(source, {
    fee: "100",
    networkPassphrase: PASSPHRASE
  })
    .addOperation(
      SDK.Operation.invokeContractFunction({
        contract: SAC,
        function: "transfer",
        args,
        auth: []
      })
    )
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (sim.error || !sim.result) {
    throw new Error(`simulation failed: ${sim.error || "no result"}`);
  }
  const latestLedger = sim.latestLedger;
  const expiryLedger = latestLedger + 200;
  console.log(
    `simulation ok: latestLedger ${latestLedger}, minResourceFee ${sim.minResourceFee}, auth entries ${sim.result.auth.length}`
  );

  const auth = await Promise.all(
    sim.result.auth.map((entry) =>
      SDK.authorizeEntry(entry, authorizer, expiryLedger, PASSPHRASE)
    )
  );

  const invoke = tx.operations[0];
  const built = SDK.rpc
    .assembleTransaction(tx, sim)
    .clearOperations()
    .addOperation(
      SDK.Operation.invokeHostFunction({
        source: invoke.source,
        func: invoke.func,
        auth
      })
    )
    .build();
  built.sign(payer);

  const sent = await server.sendTransaction(built);
  console.log(`sendTransaction status: ${sent.status}, hash: ${sent.hash}`);
  if (sent.status === "ERROR") {
    throw new Error(
      `sendTransaction ERROR: ${JSON.stringify(sent.errorResult || sent)}`
    );
  }

  let record = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && record.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    record = await server.getTransaction(sent.hash);
  }
  console.log(`getTransaction status: ${record.status}`);
  if (record.status !== "SUCCESS") {
    throw new Error(`transaction did not succeed: ${record.status}`);
  }
  const hash = sent.hash;
  const ledger = record.ledger;
  console.log(`SUCCESS tx hash: ${hash}`);
  console.log(`ledger: ${ledger}`);

  // Decode the on-chain envelope back and analyze what was actually signed.
  const txRecord = await getJson(`${HORIZON}/transactions/${hash}`);
  const envelope = SDK.xdr.TransactionEnvelope.fromXDR(
    txRecord.body.envelope_xdr,
    "base64"
  );
  const v1 = field(envelope, "v1");
  const innerTx = field(v1, "tx");
  const ops = field(innerTx, "operations");
  const opBody = field(ops[0], "body");
  const invokeOp = field(opBody, "invokeHostFunctionOp");
  const entry = field(invokeOp, "auth")[0];
  const creds = readCredentials(entry);

  const request = {
    network: "testnet",
    currentLedger: latestLedger,
    displayed: {
      summary:
        "Transfer 1 XLM via the native Stellar Asset Contract (real testnet transaction)",
      contract: SAC,
      function: "transfer",
      amount: 1
    },
    invocation: {
      contract: SAC,
      function: readRootFunction(entry),
      args: {
        from: authorizer.publicKey(),
        to: payer.publicKey(),
        amount: 1
      },
      subInvocations: []
    },
    authEntries: [
      {
        address: creds.address,
        nonce: creds.nonce,
        signatureExpirationLedger: creds.signatureExpirationLedger,
        payloadBinds: {
          network: true,
          address: true,
          nonce: true,
          expiry: true,
          invocationTree: true
        },
        rootInvocation: { contract: SAC, function: "transfer" }
      }
    ]
  };
  const result = analyze(request);
  const out = {
    note: "Real Stellar testnet transaction, decoded from the on-chain envelope and analyzed by analyzer.js. payloadBinds are all true because the Soroban protocol binds network, address, nonce, expiry and the full invocation tree into the signed auth payload.",
    txHash: hash,
    ledger,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${hash}`,
    contractId: SAC,
    authorizer: authorizer.publicKey(),
    recipient: payer.publicKey(),
    request,
    verdict: result.verdict,
    score: result.score,
    findings: result.findings
  };
  fs.writeFileSync(OUT_FILE, JSON.stringify(out, null, 2) + "\n");
  console.log(
    `analyzer verdict: ${result.verdict} score ${result.score}/100 findings ${result.findings.length}`
  );
  console.log(`wrote ${OUT_FILE}`);
}

main().catch((err) => {
  console.error("FAILED:", err.message);
  process.exit(1);
});
