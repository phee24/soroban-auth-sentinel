(function () {
  "use strict";

  var listEl = document.getElementById("example-list");
  var inputEl = document.getElementById("request-input");
  var errorEl = document.getElementById("input-error");
  var verdictEl = document.getElementById("verdict");
  var verdictWord = document.getElementById("verdict-word");
  var verdictScore = document.getElementById("verdict-score");
  var verdictNote = document.getElementById("verdict-note");
  var treeEl = document.getElementById("tree");
  var findingsEl = document.getElementById("findings");

  var currentExample = null;

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function selectExample(example, runAnalysis) {
    currentExample = example;
    Array.prototype.forEach.call(listEl.children, function (btn) {
      btn.classList.toggle("active", btn.dataset.id === example.id);
    });
    inputEl.value = JSON.stringify(example.request, null, 2);
    errorEl.hidden = true;
    if (runAnalysis) analyze();
  }

  SentinelExamples.forEach(function (example) {
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "example-btn";
    btn.dataset.id = example.id;
    btn.setAttribute("role", "option");
    btn.innerHTML =
      '<span class="ex-label"><span>' + esc(example.label) + '</span>' +
      '<span class="ex-expect ' + esc(example.expectedVerdict) + '">' +
      esc(example.expectedVerdict) + "</span></span>" +
      '<span class="ex-blurb">' + esc(example.blurb) + "</span>";
    btn.addEventListener("click", function () { selectExample(example, true); });
    listEl.appendChild(btn);
  });

  function render(result) {
    verdictEl.className = "verdict verdict-" + result.verdict;
    verdictWord.textContent = result.verdict;
    verdictScore.textContent = "score " + result.score + "/100";
    var notes = {
      SAFE: "Structure and payload binding look sound. Still read the tree: Sentinel cannot prove a contract is safe.",
      REVIEW: "Nothing outright blocking, but a human should look at the flagged items before signing.",
      BLOCK: "Do not sign this as-is. At least one critical problem would let this signature authorize more, or other, than displayed."
    };
    verdictNote.textContent = notes[result.verdict] +
      " Calls: " + result.stats.totalCalls +
      " (" + result.stats.nestedCalls + " nested), contracts: " +
      result.stats.contracts.length + ", auth entries: " + result.stats.authEntries + ".";

    if (result.tree.length === 0) {
      treeEl.innerHTML = '<p class="muted">No invocation tree in this request.</p>';
    } else {
      treeEl.innerHTML = result.tree.map(function (entry) {
        var danger = Boolean(SorobanAuthSentinel.DANGEROUS_FUNCTIONS[entry.function]) && entry.depth > 0;
        var args = Object.keys(entry.args).length
          ? '<div class="args">' + esc(JSON.stringify(entry.args)) + "</div>" : "";
        return '<div class="tree-node' + (danger ? " danger" : "") +
          '" style="margin-left:' + entry.depth * 26 + 'px">' +
          '<span class="depth-tag">' + (entry.depth === 0 ? "ROOT" : "depth " + entry.depth) + "</span>" +
          '<span class="fn">' + esc(entry.function) + "()</span> " +
          '<span class="contract">on ' + esc(entry.contract) + "</span>" + args + "</div>";
      }).join("");
    }

    if (result.findings.length === 0) {
      findingsEl.innerHTML = '<p class="muted">No findings. The tree matches the summary and the payload is fully bound.</p>';
    } else {
      findingsEl.innerHTML = result.findings.map(function (f) {
        return '<article class="finding ' + esc(f.severity) + '">' +
          '<div class="f-head"><span class="sev ' + esc(f.severity) + '">' + esc(f.severity) +
          '</span><span class="f-title">' + esc(f.title) + "</span></div>" +
          '<div class="f-detail">' + esc(f.detail) + "</div></article>";
      }).join("");
    }
  }

  function analyze() {
    var parsed;
    try {
      parsed = JSON.parse(inputEl.value);
    } catch (err) {
      errorEl.textContent = "JSON parse error: " + err.message;
      errorEl.hidden = false;
      return;
    }
    errorEl.hidden = true;
    render(SorobanAuthSentinel.analyze(parsed));
  }

  document.getElementById("analyze-btn").addEventListener("click", analyze);
  document.getElementById("reset-btn").addEventListener("click", function () {
    if (currentExample) selectExample(currentExample, true);
  });

  /* Start on the hidden-drain scenario: it shows the point of the tool fastest. */
  var start = SentinelExamples.filter(function (e) { return e.id === "hidden-drain"; })[0] ||
    SentinelExamples[0];
  selectExample(start, true);
})();
