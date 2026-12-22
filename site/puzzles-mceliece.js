// Practice for the McEliece page: syndrome decoding of a random code (solved with Prange's information-set
// decoding), and decrypting a toy McEliece ciphertext with the secret key (Hamming (7, 4) code, t = 1).
// Columns of H are BigInts, bit i = row i. Sizes: MC_SIZES; the Hamming code: MC_HAMMING.
(function () {
  "use strict";
  var Z = window.PZ, el = Z.el, fill = Z.fill, code = Z.code;

  function rnd(n) { return Number(Z.randomBelow(BigInt(n) + 1n)) - 1; }  // in [0, n - 1]
  function shuffled(n) {
    var a = []; for (var i = 0; i < n; i++) a.push(i);
    for (i = n - 1; i > 0; i--) { var j = rnd(i + 1), t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
  }
  function randBitsBig(r) { var x = 0n; for (var i = 0; i < r; i += 16) x = (x << 16n) | BigInt(rnd(65536)); return x & ((1n << BigInt(r)) - 1n); }
  function para(nodes) { var e = el("p"); fill(e, nodes); return e; }
  function block(text) { var pre = el("pre"); pre.appendChild(code(text)); return pre; }
  function colBits(v, r) { var s = ""; for (var i = 0; i < r; i++) s += (v >> BigInt(i)) & 1n ? "1" : "0"; return s; }
  function weight(v) { var w = 0; while (v) { w += Number(v & 1n); v >>= 1n; } return w; }

  // 1. Syndrome decoding: H is r × n, e has weight t, s = H·e.
  var sd = null;
  function rowsOf(cols, r) {
    var rows = [];
    for (var i = 0; i < r; i++) rows.push(cols.map(function (c) { return (c >> BigInt(i)) & 1n ? "1" : "0"; }).join(""));
    return rows;
  }
  function ruler(n) { var s = ""; while (s.length < n) { var lab = String(s.length); s += (lab + "        ").slice(0, 8); } return s.slice(0, n); }
  function newSyndrome() {
    var z = MC_SIZES[Number(document.getElementById("mc-sd-size").value) || 0], cols = [];
    for (var j = 0; j < z.n; j++) cols.push(randBitsBig(z.r));
    var err = shuffled(z.n).slice(0, z.t).sort(function (a, b) { return a - b; }), s = 0n;
    err.forEach(function (j) { s ^= cols[j]; });
    sd = { z: z, cols: cols, s: s, err: err };
    var rows = rowsOf(cols, z.r);
    fill(document.getElementById("mc-sd-puzzle"), [
      para(["n = " + z.n + ", n − k = " + z.r + " rows, t = " + z.t + ". H (with column numbers above):"]),
      block(ruler(z.n) + "\n" + rows.join("\n")),
      para(["s, top to bottom = ", code(colBits(s, z.r))])]);
    fill(document.getElementById("mc-sd-hint"), [Z.cmd("python3 - <<'EOF'\nimport random\nH = \"\"\"\n" + rows.join("\n") + "\n\"\"\".split()\ns = \"" + colBits(s, z.r) + "\"\nt = " + z.t + "\n" +
      "r, n = len(H), len(H[0])\n" +
      "cols = [sum(int(H[i][j]) << i for i in range(r)) for j in range(n)]  # column j, bit i = row i\n" +
      "S = sum(int(b) << i for i, b in enumerate(s))\n" +
      "tries = 0\n" +
      "while True:\n" +
      "    tries += 1\n" +
      "    basis = {}  # top bit -> (vector, set of columns that add up to it)\n" +
      "    for j in random.sample(range(n), r):  # guess: the errors are among these r columns\n" +
      "        v, used = cols[j], {j}\n" +
      "        while v and v.bit_length() - 1 in basis:\n" +
      "            b = basis[v.bit_length() - 1]; v ^= b[0]; used ^= b[1]\n" +
      "        if v: basis[v.bit_length() - 1] = (v, used)\n" +
      "    v, used = S, set()\n" +
      "    while v and v.bit_length() - 1 in basis:\n" +
      "        b = basis[v.bit_length() - 1]; v ^= b[0]; used ^= b[1]\n" +
      "    if v == 0 and len(used) <= t:\n" +
      "        print(sorted(used), \"after\", tries, \"tries\"); break\n" +
      "EOF")]);
    Z.copyButtons();
    document.getElementById("mc-sd-e").value = "";
    document.getElementById("mc-sd-out").textContent = "";
  }
  function parsePositions(raw, n) {  // distinct whole numbers in [0, n - 1], or null
    var parts = String(raw).replace(/[()\[\]{}]/g, " ").split(/[\s,;]+/).filter(function (x) { return x !== ""; });
    if (!parts.length || !parts.every(function (x) { return /^[0-9]+$/.test(x); })) return null;
    var v = parts.map(Number);
    if (v.some(function (x) { return x >= n; }) || new Set(v).size !== v.length) return null;
    return v;
  }
  function checkSyndrome() {
    var out = document.getElementById("mc-sd-out");
    if (!sd) { out.textContent = "Make a puzzle first."; return; }
    var pos = parsePositions(document.getElementById("mc-sd-e").value, sd.z.n);
    if (!pos) { out.textContent = "Enter different column numbers from 0 to " + (sd.z.n - 1) + ", separated by commas."; return; }
    if (pos.length > sd.z.t) { out.textContent = "That is " + pos.length + " positions; the error has at most t = " + sd.z.t + "."; return; }
    var s = 0n; pos.forEach(function (j) { s ^= sd.cols[j]; });
    if (s === sd.s) fill(out, [el("strong", "Correct."), " The columns " + pos.slice().sort(function (a, b) { return a - b; }).join(", ") + " add up to s."]);
    else fill(out, [el("strong", "Not a solution."), " The sum of those columns differs from s in " + weight(s ^ sd.s) + " of the " + sd.z.r + " rows."]);
  }
  // Prange: pick r random columns, solve for s in their span; success when the solution uses at most t of them.
  function prange(cols, r, s, t, maxTries) {
    for (var tries = 1; tries <= maxTries; tries++) {
      var basis = new Map(), pick = shuffled(cols.length).slice(0, r);
      pick.forEach(function (j) {
        var v = cols[j], used = 1n << BigInt(j);
        for (;;) {
          if (v === 0n) return;
          var top = v.toString(2).length - 1, b = basis.get(top);
          if (!b) { basis.set(top, [v, used]); return; }
          v ^= b[0]; used ^= b[1];
        }
      });
      var v = s, used = 0n;
      while (v !== 0n) {
        var b = basis.get(v.toString(2).length - 1);
        if (!b) break;
        v ^= b[0]; used ^= b[1];
      }
      if (v === 0n && weight(used) <= t) {
        var pos = []; for (var j = 0; j < cols.length; j++) if ((used >> BigInt(j)) & 1n) pos.push(j);
        return { pos: pos, tries: tries };
      }
    }
    return null;
  }
  function solveSyndrome() {
    var out = document.getElementById("mc-sd-out");
    if (!sd) { out.textContent = "Make a puzzle first."; return; }
    out.textContent = "Working…";
    setTimeout(function () {
      var t0 = Date.now(), r = prange(sd.cols, sd.z.r, sd.s, sd.z.t, 100000), ms = Date.now() - t0;
      if (!r) { out.textContent = "Not found in 100000 tries (this should not happen)."; return; }
      document.getElementById("mc-sd-e").value = r.pos.join(", ");
      fill(out, [el("strong", "e has ones at " + r.pos.join(", ")), ". Prange’s method needed " + r.tries + " tries (about " + sd.z.tries +
        " expected at this size), in " + (ms / 1000).toFixed(2) + " s."]);
    }, 30);
  }

  // 2. Toy McEliece with the Hamming (7, 4) code: c = m·S·G·P + e, e of weight 1.
  var G = MC_HAMMING.G.map(function (r) { return parseInt(r.join(""), 2); }), DATA = MC_HAMMING.data;  // rows as 7-bit numbers, position 1 = top bit
  function bit(w, pos, len) { return (w >> (len - pos)) & 1; }                           // pos counted from 1 on the left
  function vecMat(v, rows, len) { var w = 0; for (var i = 0; i < rows.length; i++) if (bit(v, i + 1, rows.length)) w ^= rows[i]; return w; }
  function str(w, len) { var s = w.toString(2); while (s.length < len) s = "0" + s; return s; }
  function inverse4(M) {  // 4 × 4 over GF(2), rows as 4-bit numbers; null when singular
    var A = M.slice(), I = [8, 4, 2, 1];
    for (var c = 0; c < 4; c++) {
      var r = c; while (r < 4 && !bit(A[r], c + 1, 4)) r++;
      if (r === 4) return null;
      var t = A[c]; A[c] = A[r]; A[r] = t; t = I[c]; I[c] = I[r]; I[r] = t;
      for (r = 0; r < 4; r++) if (r !== c && bit(A[r], c + 1, 4)) { A[r] ^= A[c]; I[r] ^= I[c]; }
    }
    return I;
  }
  function locate(w) { var s = 0; for (var i = 1; i <= 7; i++) if (bit(w, i, 7)) s ^= i; return s; }
  var toy = null;
  function newToy() {
    var S, Si;
    do { S = [rnd(16), rnd(16), rnd(16), rnd(16)]; Si = inverse4(S); } while (!Si);
    var pi = shuffled(7).map(function (i) { return i + 1; });  // public column j = column pi[j - 1] of S·G
    var SG = S.map(function (row) { return vecMat(row, G, 7); });
    var Gpub = SG.map(function (w) { var o = 0; for (var j = 1; j <= 7; j++) o = (o << 1) | bit(w, pi[j - 1], 7); return o; });
    var m = rnd(16), epos = rnd(7) + 1, c = vecMat(m, Gpub, 7) ^ (1 << (7 - epos));
    toy = { m: m, S: S, Si: Si, pi: pi, Gpub: Gpub, c: c, epos: epos };
    fill(document.getElementById("mc-toy-puzzle"), [
      para(["Public key Ĝ, rows: ", code(Gpub.map(function (w) { return str(w, 7); }).join(" "))]),
      para(["Ciphertext c = ", code(str(c, 7))]),
      para(["Secret key: S", el("sup", "−1"), " has rows ", code(Si.map(function (w) { return str(w, 4); }).join(" ")),
        "; π = (" + pi.join(", ") + "): column j of Ĝ is column π(j) of S·G; G is the Hamming code above."])]);
    fill(document.getElementById("mc-toy-hint"), [Z.cmd("python3 - <<'EOF'\nG = \"" + Gpub.map(function (w) { return str(w, 7); }).join(" ") + "\".split()\nc = \"" + str(c, 7) + "\"\n" +
      "for m in range(16):\n" +
      "    w = 0\n" +
      "    for i in range(4):\n" +
      "        if m >> (3 - i) & 1: w ^= int(G[i], 2)\n" +
      "    if bin(w ^ int(c, 2)).count(\"1\") <= 1:\n" +
      "        print(\"m =\", format(m, \"04b\"))\n" +
      "EOF")]);
    Z.copyButtons();
    document.getElementById("mc-toy-m").value = "";
    document.getElementById("mc-toy-out").textContent = "";
  }
  function checkToy() {
    var out = document.getElementById("mc-toy-out");
    if (!toy) { out.textContent = "Make a key first."; return; }
    var raw = document.getElementById("mc-toy-m").value.replace(/[\s,]/g, "");
    if (!/^[01]{4}$/.test(raw)) { out.textContent = "Enter m as four bits, for example 1011."; return; }
    if (parseInt(raw, 2) === toy.m) fill(out, [el("strong", "Correct."), " m·Ĝ differs from c only at position " + toy.epos + "."]);
    else fill(out, [el("strong", "Not the message."), " m·Ĝ differs from c in " + weight(BigInt(vecMat(parseInt(raw, 2), toy.Gpub, 7) ^ toy.c)) + " places; it should be one."]);
  }
  function solveToy() {
    var out = document.getElementById("mc-toy-out");
    if (!toy) { out.textContent = "Make a key first."; return; }
    var cs = 0;
    for (var j = 1; j <= 7; j++) if (bit(toy.c, j, 7)) cs |= 1 << (7 - toy.pi[j - 1]);
    var p = locate(cs), fixed = p ? cs ^ (1 << (7 - p)) : cs, u = 0;
    DATA.forEach(function (i) { u = (u << 1) | bit(fixed, i, 7); });
    var m = vecMat(u, toy.Si, 4);
    document.getElementById("mc-toy-m").value = str(m, 4);
    fill(out, [el("strong", "m = " + str(m, 4)), ". Undo π: " + str(cs, 7) + "; XOR of the positions of the 1 bits = " + p + ", flip it: " + str(fixed, 7) +
      "; bits 3, 5, 6, 7 give m·S = " + str(u, 4) + "; times S⁻¹ gives m."]);
  }

  document.getElementById("mc-sd-new").addEventListener("click", newSyndrome);
  document.getElementById("mc-sd-size").addEventListener("change", newSyndrome);
  document.getElementById("mc-sd-check").addEventListener("click", checkSyndrome);
  document.getElementById("mc-sd-solve").addEventListener("click", solveSyndrome);
  document.getElementById("mc-toy-new").addEventListener("click", newToy);
  document.getElementById("mc-toy-check").addEventListener("click", checkToy);
  document.getElementById("mc-toy-solve").addEventListener("click", solveToy);
  newSyndrome();
  newToy();
})();
