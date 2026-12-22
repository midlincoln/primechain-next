// Practice for the hash-based signatures page: forge with a Lamport key used twice, forge a Winternitz
// digit without a checksum, and climb a Merkle tree. SHA-256 comes from the browser (crypto.subtle).
(function () {
  "use strict";
  var Z = window.PZ, H = Z.sha256Hex;
  var BITS = 16;

  function randHex(bytes) { var u = new Uint8Array(bytes); crypto.getRandomValues(u); return Array.prototype.map.call(u, function (b) { return (b < 16 ? "0" : "") + b.toString(16); }).join(""); }
  function line(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }
  function digestBits(m) {  // the first 16 bits of SHA-256(m), as a string of 0s and 1s
    return H(m).then(function (h) { return ("0000000000000000" + parseInt(h.slice(0, 4), 16).toString(2)).slice(-BITS); });
  }
  function hashN(x, n) { return n <= 0 ? Promise.resolve(x) : H(x).then(function (y) { return hashN(y, n - 1); }); }
  function cell(tag, nodes) { var c = Z.el(tag); Z.fill(c, nodes); return c; }
  function amount() { return String(Number(Z.randomBelow(900n)) + 9); }

  // 1. Lamport: two signatures under one key reveal both secrets wherever the digests differ.
  var lam = null;
  function newLamport() {
    var sk = [], i;
    for (i = 0; i < BITS; i++) sk.push([randHex(8), randHex(8)]);
    var flat = [];
    sk.forEach(function (pair) { flat.push(pair[0], pair[1]); });
    function tryMessages() {
      var m1 = "Pay Bob " + amount() + " P", m2 = "Pay Carol " + amount() + " P";
      return Promise.all([digestBits(m1), digestBits(m2)]).then(function (d) {
        var free = 0;
        for (var k = 0; k < BITS; k++) if (d[0][k] !== d[1][k]) free++;
        return free >= 6 ? { m1: m1, m2: m2, d1: d[0], d2: d[1], free: free } : tryMessages();
      });
    }
    Promise.all([Promise.all(flat.map(H)), tryMessages()]).then(function (r) {
      var pk = [], ms = r[1];
      for (i = 0; i < BITS; i++) pk.push([r[0][2 * i], r[0][2 * i + 1]]);
      var s1 = [], s2 = [];
      for (i = 0; i < BITS; i++) { s1.push(sk[i][+ms.d1[i]]); s2.push(sk[i][+ms.d2[i]]); }
      lam = { pk: pk, sk: sk, m1: ms.m1, m2: ms.m2, d1: ms.d1, d2: ms.d2, s1: s1, s2: s2 };
      var table = Z.el("table"); table.className = "ladder";
      table.appendChild(cell("tr", [cell("th", ["Bit"]), cell("th", ["“" + ms.m1 + "”: bit"]), cell("th", ["reveals"]), cell("th", ["“" + ms.m2 + "”: bit"]), cell("th", ["reveals"])]));
      for (i = 0; i < BITS; i++) table.appendChild(cell("tr", [cell("td", [String(i + 1)]), cell("td", [ms.d1[i]]), cell("td", [Z.code(s1[i])]), cell("td", [ms.d2[i]]), cell("td", [Z.code(s2[i])])]));
      var wrap = Z.el("div"); wrap.style = "overflow-x: auto"; wrap.appendChild(table);
      var pkList = Z.el("details"), pkTable = Z.el("table"); pkTable.className = "ladder";
      pkList.appendChild(Z.el("summary", "Alice’s public key (32 hashes)"));
      pkTable.appendChild(cell("tr", [cell("th", ["Bit"]), cell("th", ["for 0"]), cell("th", ["for 1"])]));
      for (i = 0; i < BITS; i++) pkTable.appendChild(cell("tr", [cell("td", [String(i + 1)]), cell("td", [Z.code(pk[i][0])]), cell("td", [Z.code(pk[i][1])])]));
      pkList.appendChild(pkTable);
      Z.fill(document.getElementById("hb-lpuzzle"), [Z.el("p", "The two signatures, bit by bit (" + ms.free + " of the 16 bits differ, so about one message in 2^" + (BITS - ms.free) + " = " + (1 << (BITS - ms.free)) + " can be forged):"), wrap, pkList]);
      Z.fill(document.getElementById("hb-lhint"), [Z.cmd("python3 - <<'EOF'\nimport hashlib, itertools\nd1, s1 = '" + ms.d1 + "', '" + s1.join(" ") + "'.split()\nd2, s2 = '" + ms.d2 + "', '" + s2.join(" ") + "'.split()\nfor i in itertools.count():\n    m = 'Pay Mallory ' + str(i) + ' P'\n    d = format(int(hashlib.sha256(m.encode()).hexdigest()[:4], 16), '016b')\n    if all(d[k] in (d1[k], d2[k]) for k in range(16)):\n        print(m)\n        print(' '.join(s1[k] if d[k] == d1[k] else s2[k] for k in range(16)))\n        break\nEOF")]);
      Z.copyButtons();
      document.getElementById("hb-lm").value = "";
      document.getElementById("hb-ls").value = "";
      document.getElementById("hb-lout").textContent = "";
    });
  }
  function checkLamport() {
    var out = document.getElementById("hb-lout");
    if (!lam) { out.textContent = "Make a key first."; return; }
    var m = document.getElementById("hb-lm").value, sig = document.getElementById("hb-ls").value.trim().toLowerCase().split(/[\s,]+/);
    if (m.indexOf("Pay Mallory ") !== 0) { out.textContent = "The message must start with “Pay Mallory ”."; return; }
    if (sig.length !== BITS || sig.some(function (v) { return !/^[0-9a-f]+$/.test(v); })) { out.textContent = "Enter 16 values in hex, separated by spaces."; return; }
    Promise.all([digestBits(m), Promise.all(sig.map(H))]).then(function (r) {
      var d = r[0], bad = [];
      for (var i = 0; i < BITS; i++) if (r[1][i] !== lam.pk[i][+d[i]]) bad.push(i + 1);
      if (!bad.length) { Z.fill(out, [Z.el("strong", "Valid signature."), " The digest of “" + m + "” is " + d + ", and every value hashes to Alice’s public key. She signed twice with a one-time key."]); return; }
      var uncovered = [];
      for (i = 0; i < BITS; i++) if (d[i] !== lam.d1[i] && d[i] !== lam.d2[i]) uncovered.push(i + 1);
      Z.fill(out, [Z.el("strong", "Not valid."), " The digest of “" + m + "” is " + d + "; the value for bit " + bad.join(", ") + " does not hash to the public key." +
        (uncovered.length ? " Neither signature revealed the secret for bit " + uncovered.join(", ") + ": try another message." : "")]);
    });
  }
  function solveLamport() {
    var out = document.getElementById("hb-lout");
    if (!lam) { out.textContent = "Make a key first."; return; }
    var L = lam, i = 0, t0 = Date.now();
    function batch() {
      var ms = [];
      for (var j = 0; j < 512; j++) ms.push("Pay Mallory " + (i++) + " P");
      Promise.all(ms.map(digestBits)).then(function (ds) {
        for (var j = 0; j < ds.length; j++) {
          var d = ds[j], k, fits = true;
          for (k = 0; k < BITS; k++) if (d[k] !== L.d1[k] && d[k] !== L.d2[k]) { fits = false; break; }
          if (!fits) continue;
          var sig = [];
          for (k = 0; k < BITS; k++) sig.push(d[k] === L.d1[k] ? L.s1[k] : L.s2[k]);
          document.getElementById("hb-lm").value = ms[j];
          document.getElementById("hb-ls").value = sig.join(" ");
          Z.fill(out, ["Found after " + (i - ds.length + j + 1) + " messages (" + (Date.now() - t0) + " ms): “" + ms[j] + "”, digest " + d + ". The signature takes each value from whichever of Alice’s signatures revealed it. Press Check."]);
          return;
        }
        setTimeout(batch, 0);
      });
    }
    batch();
  }

  // 2. Winternitz without a checksum: hashing a signature forward signs a larger digit.
  var W = 16, wots = null;
  function newWots() {
    var s = randHex(32), d = Number(Z.randomBelow(9n)), target = d + 1 + Number(Z.randomBelow(BigInt(W - 1 - d)));
    Promise.all([hashN(s, d), hashN(s, W - 1)]).then(function (r) {
      wots = { d: d, target: target, sig: r[0], pk: r[1] };
      Z.fill(document.getElementById("hb-wpuzzle"), [line("Public key (s hashed 15 times)", r[1]), line("Alice’s signature on the digit " + d, r[0]),
        Z.el("p", "Forge a signature on the digit " + target + ".")]);
      Z.fill(document.getElementById("hb-whint"), [Z.el("p", "How many more hashes does the verifier apply to a signature on " + d + ", and on " + target + "? The loop below hashes a value n times:"),
        Z.cmd("x=" + r[0] + "\nn=1\nfor i in $(seq 1 $n); do x=$(printf '%s' $x | sha256sum | cut -c1-64); done; echo $x")]);
      Z.copyButtons();
      document.getElementById("hb-ws").value = "";
      document.getElementById("hb-wout").textContent = "";
    });
  }
  function checkWots() {
    var out = document.getElementById("hb-wout");
    if (!wots) { out.textContent = "Make a key first."; return; }
    var w = wots, v = document.getElementById("hb-ws").value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(v)) { out.textContent = "Enter the signature as 64 hex digits."; return; }
    hashN(v, W - 1 - w.target).then(function (top) {
      if (top === w.pk) Z.fill(out, [Z.el("strong", "Valid signature on " + w.target + "."), " Hashed " + (W - 1 - w.target) + " more times it reaches the public key. With a checksum, Alice would also have signed 15 − " + w.d + " = " + (W - 1 - w.d) + " on a second chain; your digit needs the checksum " + (W - 1 - w.target) + ", lower, and going down a chain means inverting SHA-256."]);
      else Z.fill(out, [Z.el("strong", "Not valid."), " Hashed " + (W - 1 - w.target) + " times, it does not reach the public key."]);
    });
  }

  // 3. A Merkle tree of height 3: compute the root from a leaf and its authentication path.
  var tree = null;
  function newTree() {
    var salt = randHex(8), idx = Number(Z.randomBelow(9n)) - 1, leaves = [];
    for (var i = 0; i < 8; i++) leaves.push("one-time public key " + i + " " + salt);
    Promise.all(leaves.map(H)).then(function (l0) {
      var levels = [l0];
      function up(level) {
        var pairs = [];
        for (var k = 0; k < level.length; k += 2) pairs.push(H(level[k] + level[k + 1]));
        return Promise.all(pairs);
      }
      return up(l0).then(function (l1) { levels.push(l1); return up(l1); }).then(function (l2) { levels.push(l2); return up(l2); }).then(function (l3) { levels.push(l3); return levels; });
    }).then(function (levels) {
      var path = [], steps = [], j = idx, x = levels[0][idx];
      for (var k = 0; k < 3; k++, j >>= 1) {
        var sib = levels[k][j ^ 1];
        path.push(sib);
        x = levels[k + 1][j >> 1];
        steps.push("level " + (k + 1) + ": the node is " + (j & 1 ? "a right" : "a left") + " child, so hash " + (j & 1 ? "sibling ∥ node" : "node ∥ sibling") + " → " + x);
      }
      tree = { idx: idx, leaf: levels[0][idx], path: path, root: levels[3][0], steps: steps };
      Z.fill(document.getElementById("hb-mpuzzle"), [line("Leaf index", idx + " (binary " + ("00" + idx.toString(2)).slice(-3) + ")"), line("Leaf", levels[0][idx]),
        line("Sibling 1 (the leaf’s neighbour)", path[0]), line("Sibling 2", path[1]), line("Sibling 3 (just below the root)", path[2])]);
      Z.fill(document.getElementById("hb-mhint"), [Z.el("p", "The last bit of the index says whether the leaf is a left (0) or right (1) child; the next bit is for the level above, and so on. With a function h that hashes two values in order:"),
        Z.cmd("h() { printf '%s' \"$1$2\" | sha256sum | cut -c1-64; }\nh " + (idx & 1 ? path[0] + " " + levels[0][idx] : levels[0][idx] + " " + path[0]))]);
      Z.copyButtons();
      document.getElementById("hb-mr").value = "";
      document.getElementById("hb-mout").textContent = "";
    });
  }
  function checkTree() {
    var out = document.getElementById("hb-mout");
    if (!tree) { out.textContent = "Make a tree first."; return; }
    var v = document.getElementById("hb-mr").value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(v)) { out.textContent = "Enter the root as 64 hex digits."; return; }
    if (v === tree.root) Z.fill(out, [Z.el("strong", "Correct."), " That is the root: three hashes proved that this leaf is one of the eight keys. A tree of height 20 would hold a million keys with 20 hashes in each path."]);
    else Z.fill(out, [Z.el("strong", "Not the root."), " Check the order at each level: the bits of the index, from the last one up."]);
  }
  function showTree() {
    var out = document.getElementById("hb-mout");
    if (!tree) { out.textContent = "Make a tree first."; return; }
    document.getElementById("hb-mr").value = tree.root;
    Z.fill(out, tree.steps.map(function (s) { return Z.el("p", s); }));
  }

  document.getElementById("hb-lnew").addEventListener("click", newLamport);
  document.getElementById("hb-lcheck").addEventListener("click", checkLamport);
  document.getElementById("hb-lsolve").addEventListener("click", solveLamport);
  document.getElementById("hb-wnew").addEventListener("click", newWots);
  document.getElementById("hb-wcheck").addEventListener("click", checkWots);
  document.getElementById("hb-mnew").addEventListener("click", newTree);
  document.getElementById("hb-mcheck").addEventListener("click", checkTree);
  document.getElementById("hb-msolve").addEventListener("click", showTree);
  newLamport();
  newWots();
  newTree();
})();
