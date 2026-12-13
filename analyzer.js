/*
 * Soroban Auth Sentinel - core analyzer.
 *
 * Pure, dependency-free analysis of a Soroban authorization request BEFORE
 * it is signed. The input model mirrors what a wallet or an agent actually
 * signs on Stellar:
 *
 *   - the invocation tree (root invocation + nested sub-invocations), and
 *   - the authorization entries whose signed payload must bind the network,
 *     the authorizing address, a nonce, an expiry ledger, and the ENTIRE
 *     invocation tree.
 *
 * Design notes, grounded in how Soroban auth works in the host
 * (rs-soroban-env, auth.rs):
 *   - The signed payload binds network_id, address, nonce, expiry and the
 *     full invocation tree. If any of those is missing from what you were
 *     shown, you cannot know what your signature authorizes.
 *   - Nonces are consumed on-ledger; a reused or missing nonce is a replay
 *     risk, and an expiry far in the future keeps a signature usable for a
 *     long time.
 *   - Authorization is recursive: signing the root authorizes every nested
 *     sub-invocation, including ones a summary screen never displayed.
 *
 * This is a review aid. It flags structure and binding problems; it does
 * not prove a contract is safe and it is not a security guarantee.
 */

(function (global) {
  "use strict";

  var DANGEROUS_FUNCTIONS = {
    transfer: "moves tokens out of an account",
    transfer_from: "moves tokens using an allowance",
    approve: "grants a spending allowance to another address",
    mint: "creates new tokens",
    burn: "destroys tokens",
    withdraw: "withdraws funds from a contract",
    set_admin: "changes the contract admin",
    set_owner: "changes the contract owner",
    upgrade: "upgrades the contract code",
    update_wasm: "replaces the contract code",
    initialize: "initializes contract state",
    set_signer: "changes account signers",
    add_signer: "adds an account signer",
    remove_signer: "removes an account signer"
  };

  var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, info: 3 };

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function flattenTree(node, depth, path, out) {
    if (!isPlainObject(node)) return out;
    var entry = {
      contract: String(node.contract || "unknown-contract"),
      function: String(node.function || "unknown"),
      args: isPlainObject(node.args) ? node.args : {},
      depth: depth,
      path: path.slice()
    };
    out.push(entry);
    var subs = Array.isArray(node.subInvocations) ? node.subInvocations : [];
    subs.forEach(function (sub, i) {
      flattenTree(sub, depth + 1, path.concat(i), out);
    });
    return out;
  }

  function nodeKey(entry) {
    return entry.contract + "::" + entry.function;
  }

  function toNumber(v) {
    if (typeof v === "number" && isFinite(v)) return v;
    if (typeof v === "string" && v.trim() !== "" && isFinite(Number(v))) return Number(v);
    return null;
  }

  /*
   * analyze(request, options)
   *
   * request = {
   *   network: "testnet" | "mainnet" | passphrase string | null,
   *   currentLedger: number (optional, for expiry checks),
   *   displayed: { summary: string, contract, function, amount } what the
   *              wallet / agent UI showed the signer (optional),
   *   invocation: { contract, function, args, subInvocations: [...] },
   *   authEntries: [{
   *     address, nonce, signatureExpirationLedger,
   *     payloadBinds: { network, address, nonce, expiry, invocationTree },
   *     rootInvocation: { contract, function }  // what this entry authorizes
   *   }]
   * }
   *
   * Returns { verdict: "SAFE"|"REVIEW"|"BLOCK", score, findings, tree, stats }
   */
  function analyze(request, options) {
    options = options || {};
    var maxExpiryWindow = options.maxExpiryWindowLedgers || 100000; // ~5.8 days at 5s/ledger
    var findings = [];

    function add(severity, code, title, detail) {
      findings.push({ severity: severity, code: code, title: title, detail: detail });
    }

    if (!isPlainObject(request) || !isPlainObject(request.invocation)) {
      add("critical", "NO_INVOCATION", "No invocation to review",
        "The request carries no invocation tree. There is nothing safe to sign.");
      return finish(findings, [], request);
    }

    var tree = flattenTree(request.invocation, 0, [], []);
    var root = tree[0];
    var displayed = isPlainObject(request.displayed) ? request.displayed : null;

    /* ---- 1. What you were shown vs what you would sign ---- */
    if (displayed) {
      if (displayed.contract && displayed.contract !== root.contract) {
        add("critical", "DISPLAY_CONTRACT_MISMATCH",
          "Displayed contract does not match the root invocation",
          "The summary showed " + displayed.contract + " but the root invocation calls " +
          root.contract + ". You would sign something other than what was displayed.");
      }
      if (displayed.function && displayed.function !== root.function) {
        add("critical", "DISPLAY_FUNCTION_MISMATCH",
          "Displayed function does not match the root invocation",
          "The summary showed " + displayed.function + "() but the root invocation calls " +
          root.function + "().");
      }
      var shownAmount = toNumber(displayed.amount);
      var rootAmount = toNumber(root.args.amount);
      if (shownAmount !== null && rootAmount !== null && rootAmount > shownAmount) {
        add("critical", "AMOUNT_EXCEEDS_DISPLAY",
          "Root invocation amount exceeds the displayed amount",
          "Displayed amount is " + shownAmount + " but the invocation moves " + rootAmount + ".");
      }
    } else {
      add("medium", "NO_DISPLAYED_SUMMARY",
        "No displayed summary was provided",
        "Without a record of what the signer was shown, display-vs-signature mismatches cannot be checked.");
    }

    /* ---- 2. Hidden sub-invocations ---- */
    var nested = tree.filter(function (e) { return e.depth > 0; });
    nested.forEach(function (entry) {
      var danger = DANGEROUS_FUNCTIONS[entry.function];
      if (danger) {
        add("critical", "HIDDEN_DANGEROUS_SUBINVOCATION",
          "Hidden sub-invocation: " + entry.function + "() on " + entry.contract,
          "At depth " + entry.depth + " the tree calls " + entry.function + "(), which " + danger +
          ". Signing the root authorizes this too, even if no summary screen mentioned it." +
          (entry.args && entry.args.to ? " Recipient: " + entry.args.to + "." : "") +
          (entry.args && entry.args.amount !== undefined ? " Amount: " + entry.args.amount + "." : ""));
      } else {
        add("info", "SUBINVOCATION",
          "Sub-invocation: " + entry.function + "() on " + entry.contract,
          "Nested call at depth " + entry.depth + ". It is authorized by the same signature as the root.");
      }
    });
    if (nested.length >= 5) {
      add("medium", "DEEP_TREE",
        "Large invocation tree (" + tree.length + " calls)",
        "Deep trees are hard to review by eye. Every nested call is covered by one signature.");
    }

    /* ---- 3. Dangerous root function ---- */
    if (DANGEROUS_FUNCTIONS[root.function] && root.function !== "transfer") {
      add("high", "DANGEROUS_ROOT_FUNCTION",
        "Root invocation calls " + root.function + "()",
        "This function " + DANGEROUS_FUNCTIONS[root.function] +
        ". Make sure that is exactly what you intend to authorize.");
    }
    if (root.function === "approve") {
      var approveAmount = toNumber(root.args.amount);
      if (approveAmount !== null && approveAmount >= 1e15) {
        add("critical", "UNLIMITED_APPROVE",
          "Effectively unlimited approval",
          "approve() amount " + approveAmount + " gives the spender open-ended access. Prefer an exact amount.");
      }
    }

    /* ---- 4. Authorization entries: payload binding, nonce, expiry, scope ---- */
    var authEntries = Array.isArray(request.authEntries) ? request.authEntries : [];
    if (authEntries.length === 0) {
      add("high", "NO_AUTH_ENTRIES",
        "No authorization entries supplied",
        "The analyzer cannot verify payload binding, nonce, or expiry without the auth entries that will be signed.");
    }

    var seenNonces = {};
    authEntries.forEach(function (entry, idx) {
      var label = "Auth entry " + (idx + 1) +
        (entry && entry.address ? " (" + entry.address + ")" : "");
      if (!isPlainObject(entry)) {
        add("critical", "MALFORMED_AUTH_ENTRY", label + " is malformed",
          "An auth entry that cannot be parsed cannot be reviewed. Do not sign.");
        return;
      }

      var binds = isPlainObject(entry.payloadBinds) ? entry.payloadBinds : {};
      var bindingChecks = [
        ["network", "the network id", "the same signature could be replayed on another network"],
        ["address", "the authorizing address", "the signature is not tied to your account"],
        ["nonce", "a nonce", "the authorization could be replayed"],
        ["expiry", "an expiry ledger", "the authorization never expires"],
        ["invocationTree", "the entire invocation tree", "sub-invocations could be swapped after you sign"]
      ];
      bindingChecks.forEach(function (check) {
        if (binds[check[0]] !== true) {
          add("critical", "PAYLOAD_NOT_BOUND_" + check[0].toUpperCase(),
            label + ": signed payload does not bind " + check[1],
            "Soroban's signed payload must bind network, address, nonce, expiry and the full " +
            "invocation tree. Without " + check[1] + ", " + check[2] + ".");
        }
      });

      if (entry.nonce === undefined || entry.nonce === null || entry.nonce === "") {
        add("critical", "MISSING_NONCE", label + " has no nonce",
          "Soroban consumes auth nonces on-ledger to stop replay. A missing nonce removes that protection.");
      } else {
        var nonceKey = String(entry.address || "") + ":" + String(entry.nonce);
        if (seenNonces[nonceKey]) {
          add("high", "DUPLICATE_NONCE", label + " reuses a nonce",
            "Two entries for the same address share nonce " + entry.nonce +
            ". Only one can ever be consumed; the other will fail or, worse, confuse review.");
        }
        seenNonces[nonceKey] = true;
      }

      var expiry = toNumber(entry.signatureExpirationLedger);
      var current = toNumber(request.currentLedger);
      if (expiry === null) {
        add("high", "MISSING_EXPIRY", label + " has no expiry ledger",
          "Without signatureExpirationLedger there is no point at which this authorization stops being usable.");
      } else if (current !== null) {
        if (expiry <= current) {
          add("medium", "ALREADY_EXPIRED", label + " is already expired",
            "Expiry ledger " + expiry + " is at or before current ledger " + current +
            ". This authorization should be rejected by the network, but signing dead payloads trains bad habits.");
        } else if (expiry - current > maxExpiryWindow) {
          add("high", "EXPIRY_TOO_FAR", label + " stays valid for a very long time",
            "Expiry is " + (expiry - current) + " ledgers in the future (threshold " +
            maxExpiryWindow + "). A leaked or misused signature remains usable for that whole window.");
        }
      }

      /* Scope: does this entry authorize more than the root invocation? */
      if (isPlainObject(entry.rootInvocation)) {
        var authRoot = entry.rootInvocation;
        if (authRoot.contract !== root.contract || authRoot.function !== root.function) {
          var matchesNested = nested.some(function (e) {
            return e.contract === authRoot.contract && e.function === authRoot.function;
          });
          add(matchesNested ? "high" : "critical", "AUTH_SCOPE_BEYOND_ROOT",
            label + " authorizes " + authRoot.function + "() on " + authRoot.contract,
            matchesNested
              ? "That call sits inside the tree, not at its root. The auth entry is broader than the headline action."
              : "That call is not the root invocation at all. This entry authorizes something outside the displayed action.");
        }
      } else {
        add("medium", "AUTH_ROOT_UNSPECIFIED",
          label + " does not state which invocation it authorizes",
          "Scope cannot be compared against the root invocation.");
      }
    });

    /* ---- 5. Network sanity ---- */
    if (!request.network) {
      add("high", "NETWORK_UNSPECIFIED",
        "Network is not stated in the request",
        "A signature reviewed without a network can be presented on a network you never intended.");
    }

    return finish(findings, tree, request);

    function finish(list, flatTree, req) {
      list.sort(function (a, b) {
        return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      });
      var counts = { critical: 0, high: 0, medium: 0, info: 0 };
      list.forEach(function (f) { counts[f.severity] += 1; });
      var verdict = counts.critical > 0 ? "BLOCK"
        : (counts.high > 0 || counts.medium > 0) ? "REVIEW" : "SAFE";
      var score = Math.max(0, 100 - counts.critical * 40 - counts.high * 15 - counts.medium * 5);
      return {
        verdict: verdict,
        score: score,
        counts: counts,
        findings: list,
        tree: flatTree,
        stats: {
          totalCalls: flatTree.length,
          nestedCalls: flatTree.filter(function (e) { return e.depth > 0; }).length,
          contracts: Array.from(new Set(flatTree.map(function (e) { return e.contract; }))),
          authEntries: Array.isArray(req && req.authEntries) ? req.authEntries.length : 0
        }
      };
    }
  }

  var api = { analyze: analyze, DANGEROUS_FUNCTIONS: DANGEROUS_FUNCTIONS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.SorobanAuthSentinel = api;
})(typeof window !== "undefined" ? window : globalThis);
