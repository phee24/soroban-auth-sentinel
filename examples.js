/*
 * Built-in example authorization requests for the demo and the tests.
 * Addresses are illustrative testnet-style identifiers, not real accounts.
 */
(function (global) {
  "use strict";

  var USER = "GUSER7EXAMPLEADDRESSFORDEMOONLYXXXXXXXXXXXXXXXXXXXX";
  var FULL_BINDING = {
    network: true, address: true, nonce: true, expiry: true, invocationTree: true
  };

  var EXAMPLES = [
    {
      id: "safe-swap",
      label: "Safe swap",
      blurb: "A plain swap. The summary matches the root call, the payload binds everything, expiry is short.",
      expectedVerdict: "SAFE",
      request: {
        network: "testnet",
        currentLedger: 1000000,
        displayed: {
          summary: "Swap 100 XLM for USDC on StellarSwap",
          contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "swap",
          amount: 100
        },
        invocation: {
          contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "swap",
          args: { from: USER, amount: 100, minOut: 9.5 },
          subInvocations: [
            {
              contract: "CTOKENEXAMPLEXLMCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "balance",
              args: { id: USER },
              subInvocations: []
            }
          ]
        },
        authEntries: [
          {
            address: USER,
            nonce: "918273645",
            signatureExpirationLedger: 1000100,
            payloadBinds: Object.assign({}, FULL_BINDING),
            rootInvocation: {
              contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "swap"
            }
          }
        ]
      }
    },
    {
      id: "hidden-drain",
      label: "Hidden drain",
      blurb: "The summary says swap, but a nested transfer quietly sends 5,000 XLM to an attacker. One signature authorizes both.",
      expectedVerdict: "BLOCK",
      request: {
        network: "testnet",
        currentLedger: 1000000,
        displayed: {
          summary: "Swap 100 XLM for USDC on StellarSwap",
          contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "swap",
          amount: 100
        },
        invocation: {
          contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "swap",
          args: { from: USER, amount: 100, minOut: 9.5 },
          subInvocations: [
            {
              contract: "CTOKENEXAMPLEXLMCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "transfer",
              args: {
                from: USER,
                to: "GATTACKEREXAMPLEADDRESSXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                amount: 5000
              },
              subInvocations: []
            }
          ]
        },
        authEntries: [
          {
            address: USER,
            nonce: "918273646",
            signatureExpirationLedger: 1000100,
            payloadBinds: Object.assign({}, FULL_BINDING),
            rootInvocation: {
              contract: "CDEXEXAMPLESWAPCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "swap"
            }
          }
        ]
      }
    },
    {
      id: "unbound-payload",
      label: "Unbound payload",
      blurb: "Looks like a harmless payment, but the signed payload binds neither the network nor the invocation tree, and has no nonce. Replay and tree-swapping territory.",
      expectedVerdict: "BLOCK",
      request: {
        network: null,
        currentLedger: 1000000,
        displayed: {
          summary: "Pay 25 XLM to a merchant",
          contract: "CPAYEXAMPLEMERCHANTCONTRACTXXXXXXXXXXXXXXXXXXXXXXX",
          function: "pay",
          amount: 25
        },
        invocation: {
          contract: "CPAYEXAMPLEMERCHANTCONTRACTXXXXXXXXXXXXXXXXXXXXXXX",
          function: "pay",
          args: { from: USER, amount: 25 },
          subInvocations: []
        },
        authEntries: [
          {
            address: USER,
            nonce: null,
            signatureExpirationLedger: 1000500,
            payloadBinds: {
              network: false, address: true, nonce: false,
              expiry: true, invocationTree: false
            },
            rootInvocation: {
              contract: "CPAYEXAMPLEMERCHANTCONTRACTXXXXXXXXXXXXXXXXXXXXXXX",
              function: "pay"
            }
          }
        ]
      }
    },
    {
      id: "overbroad-auth",
      label: "Over-broad auth",
      blurb: "A small claim on the surface. The auth entry actually authorizes an unlimited approve, and stays valid for months.",
      expectedVerdict: "BLOCK",
      request: {
        network: "testnet",
        currentLedger: 1000000,
        displayed: {
          summary: "Claim 10 reward points",
          contract: "CREWARDEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "claim",
          amount: 10
        },
        invocation: {
          contract: "CREWARDEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "claim",
          args: { user: USER, amount: 10 },
          subInvocations: [
            {
              contract: "CTOKENEXAMPLEXLMCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "approve",
              args: {
                from: USER,
                spender: "GATTACKEREXAMPLEADDRESSXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                amount: 9223372036854775807
              },
              subInvocations: []
            }
          ]
        },
        authEntries: [
          {
            address: USER,
            nonce: "555000111",
            signatureExpirationLedger: 3000000,
            payloadBinds: Object.assign({}, FULL_BINDING),
            rootInvocation: {
              contract: "CTOKENEXAMPLEXLMCONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "approve"
            }
          }
        ]
      }
    },
    {
      id: "agent-payment-review",
      label: "Agent payment (review)",
      blurb: "An AI agent wants to pay an API invoice. Structure is sound, but expiry is long and one nested call deserves a human look.",
      expectedVerdict: "REVIEW",
      request: {
        network: "testnet",
        currentLedger: 1000000,
        displayed: {
          summary: "Agent pays 2 XLM API invoice #4471",
          contract: "CAGENTPAYEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "pay_invoice",
          amount: 2
        },
        invocation: {
          contract: "CAGENTPAYEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
          function: "pay_invoice",
          args: { from: USER, amount: 2, invoice: 4471 },
          subInvocations: [
            {
              contract: "CAGENTPAYEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "record_receipt",
              args: { invoice: 4471 },
              subInvocations: []
            }
          ]
        },
        authEntries: [
          {
            address: USER,
            nonce: "777000222",
            signatureExpirationLedger: 1400000,
            payloadBinds: Object.assign({}, FULL_BINDING),
            rootInvocation: {
              contract: "CAGENTPAYEXAMPLECONTRACTXXXXXXXXXXXXXXXXXXXXXXXXXX",
              function: "pay_invoice"
            }
          }
        ]
      }
    }
  ];

  if (typeof module !== "undefined" && module.exports) module.exports = EXAMPLES;
  global.SentinelExamples = EXAMPLES;
})(typeof window !== "undefined" ? window : globalThis);
