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
 * The transaction is assembled manually and submitted through Horizon, so
 * the script does not depend on a Soroban RPC endpoint being reachable.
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
const crypto = require("crypto");
const SDK = require("@stellar/stellar-sdk");
const { analyze } = require("../analyzer.js");

const PASSPHRASE = SDK.Networks.TESTNET;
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

function ledgerKeys(payer, authorizer, includeBalanceKeys) {
  const xdr = SDK.xdr;
  const keys = [
    xdr.LedgerKey.account(
      new xdr.LedgerKeyAccount({ accountId: payer.xdrPublicKey() })
    ),
    xdr.LedgerKey.account(
      new xdr.LedgerKeyAccount({ accountId: authorizer.xdrPublicKey() })
    ),
    xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new SDK.Address(SAC).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent
      })
    )
  ];
  if (includeBalanceKeys) {
    for (const kp of [payer, authorizer]) {
      keys.push(
        xdr.LedgerKey.contractData(
          new xdr.LedgerKeyContractData({
            contract: new SDK.Address(SAC).toScAddress(),
            key: xdr.ScVal.scvVec([
              xdr.ScVal.scvSymbol("Balance"),
              SDK.nativeToScVal(new SDK.Address(kp.publicKey()))
            ]),
            durability: xdr.ContractDataDurability.persistent
          })
        )
      );
    }
  }
  return keys;
}

async function buildAndSubmit(payer, authorizer, includeBalanceKeys) {
  const xdr = SDK.xdr;
  const payerAcct = await getJson(`${HORIZON}/accounts/${payer.publicKey()}`);
  const ledgers = await getJson(`${HORIZON}/ledgers?order=desc&limit=1`);
  const latestLedger = ledgers.body._embedded.records[0].sequence;
  const expiryLedger = latestLedger + 200;
  const nonce = BigInt("0x" + crypto.randomBytes(6).toString("hex")).toString();

  const transferArgs = [
    SDK.nativeToScVal(new SDK.Address(authorizer.publicKey())),
    SDK.nativeToScVal(new SDK.Address(payer.publicKey())),
    SDK.nativeToScVal(AMOUNT_STROOPS, { type: "i128" })
  ];
  const rootInvocation = new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({
        contractAddress: new SDK.Address(SAC).toScAddress(),
        functionName: "transfer",
        args: transferArgs
      })
    ),
    subInvocations: []
  });
  const unsignedEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new SDK.Address(authorizer.publicKey()).toScAddress(),
        nonce: xdr.Int64.fromString(nonce),
        signatureExpirationLedger: expiryLedger,
        signature: xdr.ScVal.scvVoid()
      })
    ),
    rootInvocation
  });
  const signedEntry = await SDK.authorizeEntry(
    unsignedEntry,
    authorizer,
    expiryLedger,
    PASSPHRASE
  );

  const resourceFee = 2000000; // stroops, generous cap; unused part is refunded
  const sorobanData = new xdr.SorobanTransactionData({
    ext: xdr.SorobanTransactionDataExt.v0(),
    resources: new xdr.SorobanResources({
      footprint: new xdr.LedgerFootprint({
        readOnly: [],
        readWrite: ledgerKeys(payer, authorizer, includeBalanceKeys)
      }),
      instructions: 5000000,
      diskReadBytes: 50000,
      writeBytes: 50000
    }),
    resourceFee: xdr.Int64.fromString(String(resourceFee))
  });

  const account = new SDK.Account(payer.publicKey(), payerAcct.body.sequence);
  const tx = new SDK.TransactionBuilder(account, {
    fee: String(100 + resourceFee),
    networkPassphrase: PASSPHRASE
  })
    .addOperation(
      SDK.Operation.invokeContractFunction({
        contract: SAC,
        function: "transfer",
        args: transferArgs,
        auth: [signedEntry]
      })
    )
    .setSorobanData(sorobanData)
    .setTimeout(300)
    .build();
  tx.sign(payer);

  const res = await fetch(`${HORIZON}/transactions`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ tx: tx.toEnvelope().toXdr("base64") })
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body, latestLedger, expiryLedger, nonce };
}

async function main() {
  const { payer, authorizer, created } = loadOrCreateKeys();
  console.log(`keys ${created ? "created" : "reused"} at ${KEY_FILE} (mode 600, secrets not printed)`);
  console.log(`payer/recipient A: ${payer.publicKey()}`);
  console.log(`authorizer/sender B: ${authorizer.publicKey()}`);
  console.log(`native SAC testnet: ${SAC}`);
  await ensureFunded(payer, "A");
  await ensureFunded(authorizer, "B");

  let attempt = await buildAndSubmit(payer, authorizer, false);
  console.log(`submit attempt 1 (account+instance footprint): HTTP ${attempt.status}`);
  if (attempt.status !== 200) {
    const codes = attempt.body.extras && attempt.body.extras.result_codes;
    console.log("result_codes:", JSON.stringify(codes));
    attempt = await buildAndSubmit(payer, authorizer, true);
    console.log(`submit attempt 2 (+balance keys footprint): HTTP ${attempt.status}`);
    if (attempt.status !== 200) {
      const codes2 = attempt.body.extras && attempt.body.extras.result_codes;
      console.log("result_codes:", JSON.stringify(codes2));
      throw new Error("testnet submission failed on both footprint variants");
    }
  }

  const hash = attempt.body.hash;
  const ledger = attempt.body.ledger;
  console.log(`SUCCESS tx hash: ${hash}`);
  console.log(`ledger: ${ledger}`);

  // Decode the on-chain envelope back and analyze what was actually signed.
  const txRecord = await getJson(`${HORIZON}/transactions/${hash}`);
  const envelope = SDK.xdr.TransactionEnvelope.fromXDR(
    txRecord.body.envelope_xdr,
    "base64"
  );
  const op = envelope.v1().tx().operations()[0].body().invokeHostFunctionOp();
  const entry = op.auth()[0];
  const creds = entry.credentials().address();
  const rootFn = entry.rootInvocation().function().contractFn();

  const request = {
    network: "testnet",
    currentLedger: attempt.latestLedger,
    displayed: {
      summary: "Transfer 1 XLM via the native Stellar Asset Contract (real testnet transaction)",
      contract: SAC,
      function: "transfer",
      amount: 1
    },
    invocation: {
      contract: SAC,
      function: rootFn.functionName().toString(),
      args: {
        from: authorizer.publicKey(),
        to: payer.publicKey(),
        amount: 1
      },
      subInvocations: []
    },
    authEntries: [
      {
        address: SDK.Address.fromScAddress(creds.address()).toString(),
        nonce: creds.nonce().toString(),
        signatureExpirationLedger: creds.signatureExpirationLedger(),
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
  console.log(`analyzer verdict: ${result.verdict} score ${result.score}/100 findings ${result.findings.length}`);
  console.log(`wrote ${OUT_FILE}`);
}

main().catch((err) => {
  console.error("FAILED:", err.message);
  process.exit(1);
});
