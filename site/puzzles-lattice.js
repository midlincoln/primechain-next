// Practice for the lattice page: recover a toy LWE secret, reduce a bad 2D basis with Gauss's method,
// and decrypt a letter encrypted with Regev's scheme. Small numbers, so plain JavaScript numbers suffice.
(function () {
  "use strict";
  var Z = window.PZ;

  function ri(k) {  // a uniform random integer in [0, k), k < 2^32
    var a = new Uint32Array(1), lim = Math.floor(4294967296 / k) * k;
    do crypto.getRandomValues(a); while (a[0] >= lim);
    return a[0] % k;
  }
  function md(x, q) { var r = x % q; return r < 0 ? r + q : r; }
  function centre(x, q) { x = md(x, q); return x > q / 2 ? x - q : x; }
  function dotv(u, v) { var t = 0; for (var i = 0; i < u.length; i++) t += u[i] * v[i]; return t; }
  function val(id, dflt) { return document.getElementById(id).value || dflt; }
  function ints(raw) {  // whole numbers, possibly negative, typed by a person
    var m = String(raw).replace(/[\u2212\u2013]/g, "-").match(/-?\d+/g);
    return m ? m.map(function (t) { return parseInt(t, 10); }) : [];
  }
  function minus(x) { return String(x).replace("-", "\u2212"); }
  function list(v) { return "(" + v.map(minus).join(", ") + ")"; }
  function line(text, value) { var d = Z.el("p"); Z.fill(d, [text, Z.code(value)]); return d; }

  function invertible(M, q) {  // is the square matrix M invertible mod the prime q? (Gaussian elimination)
    var n = M.length, a = M.map(function (r) { return r.slice(); });
    for (var c = 0; c < n; c++) {
      var p = -1;
      for (var r = c; r < n; r++) if (md(a[r][c], q) !== 0) { p = r; break; }
      if (p < 0) return false;
      var t = a[c]; a[c] = a[p]; a[p] = t;
      var iv = Number(Z.inv(BigInt(a[c][c]), BigInt(q)));
      for (r = c + 1; r < n; r++) {
        var f = md(a[r][c] * iv, q);
        for (var j = c; j < n; j++) a[r][j] = md(a[r][j] - f * a[c][j], q);
      }
    }
    return true;
  }

  // 1. LWE: b = A·s + e mod 97, s in [−2, 2]^n, e in {−1, 0, 1} (or 0), 2n equations.
  var Q = 97, lwe = null;
  function residues(A, b, s) { return A.map(function (a, i) { return centre(b[i] - dotv(a, s), Q); }); }
  function newLwe() {
    var n = parseInt(val("la-lwe-n", "6"), 10), err = val("la-lwe-err", "1") === "1", A, s, e;
    do {
      A = []; for (var i = 0; i < 2 * n; i++) { var a = []; for (var j = 0; j < n; j++) a.push(ri(Q)); A.push(a); }
    } while (!invertible(A.slice(0, n), Q));
    s = []; for (j = 0; j < n; j++) s.push(ri(5) - 2);
    e = A.map(function () { return err ? ri(3) - 1 : 0; });
    var b = A.map(function (a, i) { return md(dotv(a, s) + e[i], Q); });
    lwe = { n: n, err: err, A: A, b: b, s: s };
    var rows = A.map(function (a, i) { return line("a" + (i + 1) + " = (" + a.join(", ") + "),  b" + (i + 1) + " = ", String(b[i])); });
    Z.fill(document.getElementById("la-lwe-puzzle"), rows);
    var pyA = "[" + A.map(function (a) { return "[" + a.join(", ") + "]"; }).join(",\n     ") + "]";
    Z.fill(document.getElementById("la-lwe-py"), [Z.cmd("python3 - <<'EOF'\nimport itertools\nq, err = " + Q + ", " + (err ? 1 : 0) + "\nA = " + pyA + "\nb = [" + b.join(", ") + "]\n" +
      "for s in itertools.product(range(-2, 3), repeat=len(A[0])):\n    if all((bi - sum(x * y for x, y in zip(a, s)) + err) % q <= 2 * err for a, bi in zip(A, b)):\n        print(list(s))\nEOF")]);
    Z.fill(document.getElementById("la-lwe-gp"), [Z.cmd("q = " + Q + "; n = " + n + ";\nA = [" + A.map(function (a) { return a.join(", "); }).join("; ") + "];\nb = [" + b.join(", ") + "]~;\n" +
      "s = centerlift(matsolve(Mod(A[1..n,], q), b[1..n]));\nprint(\"s = \", s~);\nprint(\"remainders b - A*s: \", centerlift(Mod(b - A*s, q))~);")]);
    Z.copyButtons();
    document.getElementById("la-lwe-s").value = "";
    document.getElementById("la-lwe-out").textContent = "";
  }
  function checkLwe() {
    var out = document.getElementById("la-lwe-out");
    if (!lwe) { out.textContent = "Make a puzzle first."; return; }
    var s = ints(document.getElementById("la-lwe-s").value);
    if (s.length !== lwe.n) { out.textContent = "Enter " + lwe.n + " whole numbers, separated by commas."; return; }
    var r = residues(lwe.A, lwe.b, s), lim = lwe.err ? 1 : 0;
    var good = r.every(function (x) { return Math.abs(x) <= lim; });
    if (good) Z.fill(out, [Z.el("strong", "Correct."), " The remainders b − A·s are " + list(r) + (lwe.err ? ": these are the errors." : ": all zero, as there are no errors.")]);
    else Z.fill(out, [Z.el("strong", "Not the secret."), " The remainders b − A·s are " + list(r) + "; " + (lwe.err ? "each should be −1, 0 or 1." : "each should be 0.")]);
  }
  function solveLwe() {
    var out = document.getElementById("la-lwe-out");
    if (!lwe) { out.textContent = "Make a puzzle first."; return; }
    var n = lwe.n, lim = lwe.err ? 1 : 0, s = [], tried = 0, found = null, t0 = Date.now();
    for (var i = 0; i < n; i++) s.push(-2);
    for (;;) {
      tried++;
      var ok = true;
      for (var r = 0; r < lwe.A.length && ok; r++) if (Math.abs(centre(lwe.b[r] - dotv(lwe.A[r], s), Q)) > lim) ok = false;
      if (ok) { found = s.slice(); break; }
      for (i = 0; i < n && s[i] === 2; i++) s[i] = -2;  // next candidate, like an odometer
      if (i === n) break;
      s[i]++;
    }
    if (!found) { out.textContent = "No secret found (this should not happen)."; return; }
    document.getElementById("la-lwe-s").value = found.join(", ");
    Z.fill(out, ["Tried " + tried + " of 5^" + n + " = " + Math.pow(5, n) + " candidates (" + (Date.now() - t0) + " ms): s = ", Z.code(list(found)), ". The secret of ML-KEM-768 has 768 small numbers: 5^768 candidates, and lattice attacks are still far out of reach."]);
  }

  // 2. Gauss–Lagrange reduction of a bad 2D basis.
  var lat = null;
  function gauss(b1, b2) {  // returns [shortest, second, number of steps]
    var steps = 0;
    if (dotv(b1, b1) > dotv(b2, b2)) { var t = b1; b1 = b2; b2 = t; }
    for (;;) {
      var m = Math.round(dotv(b1, b2) / dotv(b1, b1));
      b2 = [b2[0] - m * b1[0], b2[1] - m * b1[1]];
      steps++;
      if (dotv(b2, b2) >= dotv(b1, b1)) return [b1, b2, steps];
      t = b1; b1 = b2; b2 = t;
    }
  }
  function newLat() {
    var u, v, d;
    do {
      u = [ri(81) - 40, ri(81) - 40]; v = [ri(81) - 40, ri(81) - 40]; d = Math.abs(u[0] * v[1] - u[1] * v[0]);
    } while (d < 50 || d > 1500);
    var b1 = u.slice(), b2 = v.slice(), turn = 0;
    while (Math.max(Math.abs(b1[0]), Math.abs(b1[1]), Math.abs(b2[0]), Math.abs(b2[1])) < 20000) {
      var k = (ri(8) + 2) * (ri(2) ? 1 : -1);
      if (turn++ % 2) b1 = [b1[0] + k * b2[0], b1[1] + k * b2[1]];
      else b2 = [b2[0] + k * b1[0], b2[1] + k * b1[1]];
    }
    var g = gauss(b1, b2);
    lat = { b1: b1, b2: b2, min: dotv(g[0], g[0]), det: d };
    Z.fill(document.getElementById("la-2d-puzzle"), [line("b₁ = ", list(b1)), line("b₂ = ", list(b2)),
      Z.el("p", "Their lengths are about " + Math.round(Math.sqrt(dotv(b1, b1))) + " and " + Math.round(Math.sqrt(dotv(b2, b2))) + "; the area of a grid cell is " + d + ".")]);
    Z.fill(document.getElementById("la-2d-py"), [Z.cmd("python3 - <<'EOF'\nb1, b2 = (" + b1.join(", ") + "), (" + b2.join(", ") + ")\ndot = lambda u, v: u[0] * v[0] + u[1] * v[1]\nif dot(b1, b1) > dot(b2, b2):\n    b1, b2 = b2, b1\n" +
      "while True:\n    m = round(dot(b1, b2) / dot(b1, b1))\n    b2 = (b2[0] - m * b1[0], b2[1] - m * b1[1])\n    print(m, b2)\n    if dot(b2, b2) >= dot(b1, b1):\n        break\n    b1, b2 = b2, b1\nprint('shortest:', b1, 'length^2 =', dot(b1, b1))\nEOF")]);
    Z.fill(document.getElementById("la-2d-gp"), [Z.cmd("B = [" + b1[0] + ", " + b2[0] + "; " + b1[1] + ", " + b2[1] + "];\nprint(B * qflll(B));\nv = B * qfminim(B~ * B, , , 2)[3][, 1];\nprint(v~, \"  length^2 = \", norml2(v));")]);
    Z.copyButtons();
    document.getElementById("la-2d-v").value = "";
    document.getElementById("la-2d-out").textContent = "";
  }
  function checkLat() {
    var out = document.getElementById("la-2d-out");
    if (!lat) { out.textContent = "Make a lattice first."; return; }
    var w = ints(document.getElementById("la-2d-v").value);
    if (w.length !== 2) { out.textContent = "Enter a vector as two whole numbers, x, y."; return; }
    var x = BigInt(w[0]), y = BigInt(w[1]), a = lat.b1.map(BigInt), b = lat.b2.map(BigInt);
    var D = a[0] * b[1] - a[1] * b[0], n1 = x * b[1] - y * b[0], n2 = a[0] * y - a[1] * x;
    if (x === 0n && y === 0n) { out.textContent = "The zero vector does not count."; return; }
    if (n1 % D !== 0n || n2 % D !== 0n) { Z.fill(out, [Z.el("strong", "Not in the lattice."), " It is not a whole-number combination of b₁ and b₂."]); return; }
    var len = x * x + y * y, c = "(" + minus(String(n1 / D)) + ")·b₁ + (" + minus(String(n2 / D)) + ")·b₂";
    if (len === BigInt(lat.min)) Z.fill(out, [Z.el("strong", "Correct."), " It is " + c + ", of length² " + len + ": a shortest vector."]);
    else Z.fill(out, [Z.el("strong", "In the lattice, but not the shortest."), " It is " + c + ", of length² " + len + "; there is a shorter one."]);
  }
  function solveLat() {
    var out = document.getElementById("la-2d-out");
    if (!lat) { out.textContent = "Make a lattice first."; return; }
    var g = gauss(lat.b1, lat.b2);
    document.getElementById("la-2d-v").value = g[0].join(", ");
    Z.fill(out, ["Gauss’s method took " + g[2] + " steps: ", Z.code(list(g[0])), " (length² " + dotv(g[0], g[0]) + ") and ", Z.code(list(g[1])), " (length² " + dotv(g[1], g[1]) + "). Their cell has area " + Math.abs(g[0][0] * g[1][1] - g[0][1] * g[1][0]) + ", as before."]);
  }

  // 3. Regev's scheme: n = 8, q = 257, 16 rows; one letter, 8 ciphertexts.
  var RN = 8, RQ = 257, RM = 16, rg = null;
  function newRegev() {
    var s = [], A = [], b = [], i, j;
    for (j = 0; j < RN; j++) s.push(ri(RQ));
    for (i = 0; i < RM; i++) {
      var a = []; for (j = 0; j < RN; j++) a.push(ri(RQ));
      A.push(a); b.push(md(dotv(a, s) + ri(3) - 1, RQ));
    }
    var letter = String.fromCharCode(65 + ri(26)), bits = letter.charCodeAt(0).toString(2);
    while (bits.length < 8) bits = "0" + bits;
    var C = bits.split("").map(function (bit) {
      var rows;
      do { rows = []; for (i = 0; i < RM; i++) if (ri(2)) rows.push(i); } while (rows.length === 0);
      var u = [], v = bit === "1" ? (RQ - 1) / 2 : 0;
      for (j = 0; j < RN; j++) u.push(md(rows.reduce(function (t, r) { return t + A[r][j]; }, 0), RQ));
      v = md(rows.reduce(function (t, r) { return t + b[r]; }, v), RQ);
      return [u, v];
    });
    rg = { s: s, letter: letter, bits: bits };
    var nodes = [line("Secret key s = ", "(" + s.join(", ") + ")")];
    C.forEach(function (c, k) { nodes.push(line("Bit " + (k + 1) + ": ", "u = (" + c[0].join(", ") + "), v = " + c[1])); });
    Z.fill(document.getElementById("la-rg-puzzle"), nodes);
    Z.fill(document.getElementById("la-rg-pk"), A.map(function (a, k) { return line("a" + (k + 1) + " = (" + a.join(", ") + "),  b" + (k + 1) + " = ", String(b[k])); }));
    Z.fill(document.getElementById("la-rg-py"), [Z.cmd("python3 - <<'EOF'\nq = " + RQ + "\ns = [" + s.join(", ") + "]\nC = [" + C.map(function (c) { return "([" + c[0].join(", ") + "], " + c[1] + ")"; }).join(",\n     ") + "]\n" +
      "bits = ''\nfor u, v in C:\n    d = (v - sum(x * y for x, y in zip(u, s))) % q\n    bits += '1' if q // 4 < d < 3 * q // 4 else '0'\nprint(bits, chr(int(bits, 2)))\nEOF")]);
    Z.copyButtons();
    document.getElementById("la-rg-m").value = "";
    document.getElementById("la-rg-out").textContent = "";
  }
  function checkRegev() {
    var out = document.getElementById("la-rg-out");
    if (!rg) { out.textContent = "Make a puzzle first."; return; }
    var m = String(document.getElementById("la-rg-m").value).replace(/\s/g, "");
    if (!/^[01]{8}$/.test(m) && m.length !== 1) { out.textContent = "Enter 8 bits (such as 01000001) or one letter."; return; }
    var right = m.length === 1 ? m.toUpperCase() === rg.letter : m === rg.bits;
    if (right) Z.fill(out, [Z.el("strong", "Correct."), " The bits " + rg.bits + " are the letter " + rg.letter + " (character code " + rg.letter.charCodeAt(0) + ")."]);
    else Z.fill(out, [Z.el("strong", "Not the letter."), " Compute v − u·s mod 257 for each bit: near 0 is a 0, near 128 a 1."]);
  }

  document.getElementById("la-lwe-new").addEventListener("click", newLwe);
  document.getElementById("la-lwe-n").addEventListener("change", newLwe);
  document.getElementById("la-lwe-err").addEventListener("change", newLwe);
  document.getElementById("la-lwe-check").addEventListener("click", checkLwe);
  document.getElementById("la-lwe-solve").addEventListener("click", solveLwe);
  document.getElementById("la-2d-new").addEventListener("click", newLat);
  document.getElementById("la-2d-check").addEventListener("click", checkLat);
  document.getElementById("la-2d-solve").addEventListener("click", solveLat);
  document.getElementById("la-rg-new").addEventListener("click", newRegev);
  document.getElementById("la-rg-check").addEventListener("click", checkRegev);
  newLwe();
  newLat();
  newRegev();
})();
