# Soroban Auth Sentinel

**Review the whole invocation tree before one signature authorizes all of it.**

A developer tool for Stellar/Soroban that inspects an authorization request
*before* it is signed, built for Stellar Hacks: Full Orbit.

## The problem

Soroban authorization is recursive. When you sign an auth entry, you authorize
the root invocation **and every nested sub-invocation** under it. The signed
payload is supposed to bind five things: the network id, your address, a
nonce, an expiry ledger, and the entire invocation tree. Nonces are consumed
on-ledger to stop replay, and expiry bounds how long a signature stays usable.

Wallets, dApps, and AI agents usually show a one-line summary: "Swap 100 XLM".
That summary can hide a nested `transfer` to an attacker, an auth entry that
actually authorizes an unlimited `approve`, a payload that binds neither the
network nor the tree, or a signature that stays valid for months. The gap
between *what was displayed* and *what the signature authorizes* is where
users and agents get drained.

Sentinel closes that gap at review time. It takes the authorization request,
flattens the invocation tree, and compares:

- **Display vs signature** - contract, function, and amount in the summary
  against the root invocation.
- **Hidden sub-invocations** - nested `transfer`, `transfer_from`, `approve`,
  `withdraw`, `mint`, `burn`, `set_admin`, `upgrade`, signer changes, with
  recipient and amount surfaced.
- **Payload binding** - network, address, nonce, expiry, and the full tree
  must all be bound into the signed payload.
- **Replay and expiry** - missing or duplicated nonces, missing expiry,
  already-expired entries, and expiry windows that keep a signature usable
  for an unreasonable time.
- **Auth scope** - an entry authorizing a nested call, or a call outside the
  headline action, is broader than displayed and is called out.

The output is a verdict (`SAFE` / `REVIEW` / `BLOCK`), a 0-100 score, the
full flattened tree, and findings with severity and a plain-language reason.

## Try the demo

Live demo: https://phee24.github.io/soroban-auth-sentinel/
Source: https://github.com/phee24/soroban-auth-sentinel

The demo is a static page with five built-in scenarios: a safe swap, a hidden
drain, an unbound payload, an over-broad auth, and an agent payment that needs
human review. It opens on the hidden-drain scenario, which verdicts `BLOCK`.
You can also paste your own authorization request JSON and analyze it.
Everything runs client-side; there is no wallet, no keys, and no network call.

Run it yourself with one command from the repo root:

```bash
python3 -m http.server 8000
# then open http://localhost:8000
```

Or simply open `index.html` in a browser.

## Real testnet example

`tools/testnet-example.cjs` creates two fresh Stellar **testnet** keypairs,
funds them from friendbot, and submits one real Soroban transaction: a 1 XLM
transfer through the native Stellar Asset Contract
(`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) where the
authorizer is not the transaction source, so the envelope carries a real
signed authorization entry with address, nonce, expiry, and root invocation.
The script then decodes the on-chain envelope back, runs it through
`analyzer.js`, and writes `real-testnet-example.json` with the transaction
hash judges can verify on a testnet explorer.

```bash
cd tools && npm install && node testnet-example.cjs
```

Testnet only; the script never touches mainnet or real funds. Keys are
written to a local file with mode 600 and are never printed.

Verified run (14 Dec 2026, ledger 6234333): transaction
[`b002ab10cb71466863047668eb780b3d75b56520a0d925486497ab69ba654ba6`](https://stellar.expert/explorer/testnet/tx/b002ab10cb71466863047668eb780b3d75b56520a0d925486497ab69ba654ba6)
on Stellar testnet, a 1 XLM SAC transfer authorized by
`GAFGUVC3R44AIBDQWMSTYDZEFKG4B3O2Y6CL7VC3QYSMRXPHB6IJJBJN` (not the
transaction source) to `GCU57SWNR3LBCJKKBGWC4VZAUWW64SSIXASLQTLL6F4GA4FMLG2ZLGF3`.
Decoded from the on-chain envelope and analyzed by `analyzer.js`, the verdict
is **SAFE, score 100/100, zero findings**; the full record is in
[`real-testnet-example.json`](real-testnet-example.json).

## Use the analyzer in code

`analyzer.js` is dependency-free and works in the browser and in Node. That
makes it easy to embed as a pre-signing gate in a wallet flow or in an agent
that pays for API calls on Stellar:

```js
const { analyze } = require("./analyzer.js");

const result = analyze({
  network: "testnet",
  currentLedger: 1000000,
  displayed: { summary: "Swap 100 XLM", contract: "C...", function: "swap", amount: 100 },
  invocation: {
    contract: "C...", function: "swap", args: { amount: 100 },
    subInvocations: [ /* nested calls */ ]
  },
  authEntries: [{
    address: "G...",
    nonce: "918273645",
    signatureExpirationLedger: 1000100,
    payloadBinds: { network: true, address: true, nonce: true, expiry: true, invocationTree: true },
    rootInvocation: { contract: "C...", function: "swap" }
  }]
});

if (result.verdict === "BLOCK") {
  // refuse to sign, show result.findings to the user or the agent operator
}
```

### Input format

| Field | Meaning |
|---|---|
| `network` | Network the signature is for (`testnet`, `mainnet`, or passphrase). |
| `currentLedger` | Optional; enables expiry checks. |
| `displayed` | What the signer was shown: `summary`, `contract`, `function`, `amount`. |
| `invocation` | Root invocation: `contract`, `function`, `args`, nested `subInvocations`. |
| `authEntries[]` | `address`, `nonce`, `signatureExpirationLedger`, `payloadBinds` (five booleans), and `rootInvocation` the entry authorizes. |

## Tests

```bash
node tests/analyzer.test.js
```

The suite checks every built-in scenario against its expected verdict, plus
display mismatches, amount inflation, duplicate nonces, and malformed input.

## Honest limits

Sentinel is a **review aid, not a security guarantee**. It checks structure
and payload binding: what the tree contains, what the summary claimed, and
whether the signed payload is tied to network, address, nonce, expiry, and
the full tree. It does not simulate execution, does not audit contract code,
and cannot prove a contract is safe. A `SAFE` verdict means "nothing
structurally wrong was found", never "this is guaranteed harmless". Always
read the tree it shows you; that is the point of the tool.

## Why this, for Full Orbit

Agent payments are an official theme of the event, and agents sign far more
often than humans, with far less scrutiny per signature. A small, embeddable,
pre-signing gate that speaks plain language is exactly the layer an agent
wallet needs before it pays an invoice it was handed. The same gate protects
a human whose wallet summary says "claim rewards" while the tree says
"approve everything, forever".

## License

MIT.
