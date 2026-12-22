// Practice for the Reed–Solomon page: recover a message from lost values (Lagrange), from wrong values
// (Berlekamp–Welch), and a secret from Shamir shares. Polynomials are arrays of BigInt, lowest degree first.
(function () {
  "use strict";
  var Z = window.PZ, el = Z.el, fill = Z.fill, code = Z.code;
  var P = 929n, K = 4, N_ER = 10, N_BW = 12, T_BW = 4;
  var P_SH = (1n << 127n) - 1n, K_SH = 3, N_SH = 5;

  function rnd(n) { return Number(Z.randomBelow(BigInt(n) + 1n)) - 1; }  // in [0, n - 1]
  function rndMod(p) { return Z.randomBelow(p + 1n) - 1n; }               // in [0, p - 1]
  function shuffled(n) {
    var a = []; for (var i = 0; i < n; i++) a.push(i);
    for (i = n - 1; i > 0; i--) { var j = rnd(i + 1), t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
  }
  function evalPoly(c, x, p) { var r = 0n; for (var i = c.length - 1; i >= 0; i--) r = Z.mod(r * x + c[i], p); return r; }
  function mulPoly(a, b, p) {
    var r = []; for (var i = 0; i < a.length + b.length - 1; i++) r.push(0n);
    a.forEach(function (u, i) { b.forEach(function (v, j) { r[i + j] = Z.mod(r[i + j] + u * v, p); }); });
    return r;
  }
  function interpolate(xs, ys, p) {  // the polynomial of degree < xs.length through the points
    var out = xs.map(function () { return 0n; });
    for (var i = 0; i < xs.length; i++) {
      var basis = [1n], den = 1n;
      for (var j = 0; j < xs.length; j++) if (j !== i) { basis = mulPoly(basis, [Z.mod(-xs[j], p), 1n], p); den = Z.mod(den * (xs[i] - xs[j]), p); }
      var c = Z.mod(ys[i] * Z.inv(den, p), p);
      out = out.map(function (o, d) { return Z.mod(o + c * basis[d], p); });
    }
    return out;
  }
  function solveMod(A, b, p) {  // one solution of A·v = b mod p (free unknowns set to 0), or null
    var rows = A.length, cols = A[0].length, M = A.map(function (r, i) { return r.concat([b[i]]); }), piv = [], r = 0;
    for (var c = 0; c < cols && r < rows; c++) {
      var s = r; while (s < rows && M[s][c] === 0n) s++;
      if (s === rows) continue;
      var t = M[r]; M[r] = M[s]; M[s] = t;
      var iv = Z.inv(M[r][c], p); M[r] = M[r].map(function (v) { return v * iv % p; });
      for (var i = 0; i < rows; i++) if (i !== r && M[i][c] !== 0n) {
        var f = M[i][c]; M[i] = M[i].map(function (v, j) { return Z.mod(v - f * M[r][j], p); });
      }
      piv.push(c); r++;
    }
    for (i = r; i < rows; i++) if (M[i][cols] !== 0n) return null;
    var v = []; for (c = 0; c < cols; c++) v.push(0n);
    piv.forEach(function (c, i) { v[c] = M[i][cols]; });
    return v;
  }
  function divPoly(a, b, p) {  // [quotient, remainder]
    a = a.slice(); while (b.length > 1 && b[b.length - 1] === 0n) b = b.slice(0, -1);
    var q = [], ib = Z.inv(b[b.length - 1], p);
    for (var i = a.length - b.length; i >= 0; i--) {
      var c = Z.mod(a[i + b.length - 1] * ib, p); q[i] = c;
      for (var j = 0; j < b.length; j++) a[i + j] = Z.mod(a[i + j] - c * b[j], p);
    }
    for (i = 0; i < q.length; i++) if (q[i] === undefined) q[i] = 0n;
    return [q, a.slice(0, b.length - 1)];
  }
  // Berlekamp–Welch: Q(x_i) = y_i·E(x_i) with E monic of degree t and deg Q < k + t; then f = Q/E.
  function berlekampWelch(xs, ys, k, t, p) {
    var A = [], b = [];
    xs.forEach(function (x, i) {
      var row = [], y = ys[i], xp = 1n;
      for (var j = 0; j < k + t; j++) { row.push(xp); xp = xp * x % p; }
      xp = 1n;
      for (j = 0; j < t; j++) { row.push(Z.mod(-y * xp, p)); xp = xp * x % p; }
      A.push(row); b.push(Z.mod(y * Z.powmod(x, BigInt(t), p), p));
    });
    var v = solveMod(A, b, p);
    if (!v) return null;
    var Q = v.slice(0, k + t), E = v.slice(k + t).concat([1n]), qr = divPoly(Q, E, p);
    if (qr[1].some(function (c) { return c !== 0n; })) return null;
    var f = qr[0].slice(0, k); while (f.length < k) f.push(0n);
    return { f: f, E: E };
  }
  function parseList(raw) {  // numbers separated by commas or spaces, or null
    var parts = String(raw).replace(/[()\[\]]/g, " ").split(/[\s,;]+/).filter(function (s) { return s !== ""; });
    if (!parts.length || !parts.every(function (s) { return /^[0-9]+$/.test(s); })) return null;
    return parts.map(function (s) { return BigInt(s); });
  }
  function same(a, b) { return a.length === b.length && a.every(function (v, i) { return v === b[i]; }); }
  function show(v) { return v.map(String).join(", "); }
  function randomMessage(k, p) { var m = []; for (var i = 0; i < k; i++) m.push(rndMod(p)); return m; }
  function para(nodes) { var e = el("p"); fill(e, nodes); return e; }
  function checkMessage(id, cur, extra) {
    var out = document.getElementById(id + "-out");
    if (!cur) { out.textContent = "Make a puzzle first."; return; }
    var m = parseList(document.getElementById(id + "-m").value);
    if (!m || m.length !== K) { out.textContent = "Enter four whole numbers, m₀, m₁, m₂, m₃, separated by commas."; return; }
    if (m.some(function (v) { return v >= P; })) { out.textContent = "Each number must be below 929."; return; }
    if (same(m, cur.msg)) Z.fill(out, [el("strong", "Correct."), " " + extra]);
    else {
      var agree = cur.xs.filter(function (x, i) { return cur.ys[i] !== null && evalPoly(m, x, P) === cur.ys[i]; }).length;
      Z.fill(out, [el("strong", "Not the message."), " That polynomial matches " + agree + " of the " + cur.ys.filter(function (y) { return y !== null; }).length + " values shown."]);
    }
  }

  // 1. Erasures: f(1..10), six lost.
  var er = null;
  function newErasure() {
    var msg = randomMessage(K, P), xs = [], ys = [], keep = shuffled(N_ER).slice(0, K).sort(function (a, b) { return a - b; });
    for (var i = 0; i < N_ER; i++) { xs.push(BigInt(i + 1)); ys.push(keep.indexOf(i) >= 0 ? evalPoly(msg, BigInt(i + 1), P) : null); }
    er = { msg: msg, xs: xs, ys: ys };
    var shown = xs.map(function (x, i) { return "f(" + x + ") = " + (ys[i] === null ? "lost" : ys[i]); });
    fill(document.getElementById("rs-er-puzzle"), [para(["Mod 929. ", code(shown.join(", "))])]);
    var kx = keep.map(function (i) { return String(i + 1); }), ky = keep.map(function (i) { return String(ys[i]); });
    fill(document.getElementById("rs-er-hint"), [Z.cmd("f = polinterpolate([" + kx.join(", ") + "], Mod([" + ky.join(", ") + "], 929));\nVecrev(lift(f), 4)")]);
    Z.copyButtons();
    document.getElementById("rs-er-m").value = "";
    document.getElementById("rs-er-out").textContent = "";
  }
  function solveErasure() {
    var out = document.getElementById("rs-er-out");
    if (!er) { out.textContent = "Make a puzzle first."; return; }
    var xs = [], ys = [];
    er.xs.forEach(function (x, i) { if (er.ys[i] !== null) { xs.push(x); ys.push(er.ys[i]); } });
    var f = interpolate(xs, ys, P);
    document.getElementById("rs-er-m").value = show(f);
    fill(out, [el("strong", "Message (" + show(f) + ")."), " Lagrange’s formula through the four values left; the lost ones are f(x) at the other points."]);
  }

  // 2. Errors: f(1..12), four changed.
  var bw = null;
  function newErrors() {
    var msg = randomMessage(K, P), xs = [], ys = [], bad = shuffled(N_BW).slice(0, T_BW);
    for (var i = 0; i < N_BW; i++) {
      var x = BigInt(i + 1), y = evalPoly(msg, x, P);
      if (bad.indexOf(i) >= 0) y = Z.mod(y + Z.randomBelow(P), P);  // add 1..928: always a change
      xs.push(x); ys.push(y);
    }
    bw = { msg: msg, xs: xs, ys: ys, bad: bad.map(function (i) { return i + 1; }).sort(function (a, b) { return a - b; }) };
    fill(document.getElementById("rs-bw-puzzle"), [para(["Mod 929. Received: ", code(xs.map(function (x, i) { return "f(" + x + ") = " + ys[i]; }).join(", "))])]);
    fill(document.getElementById("rs-bw-hint"), [Z.cmd("p = 929; n = 12; k = 4; t = 4;\nX = [" + xs.join(", ") + "];\nY = [" + ys.join(", ") + "];\n" +
      "M = matrix(n, k + 2*t + 1, i, j, if(j <= k + t, X[i]^(j-1), -Y[i] * X[i]^(j-k-t-1))) * Mod(1, p);\n" +
      "v = matker(M)[,1]; Q = Pol(Vecrev(v[1..k+t])); E = Pol(Vecrev(v[k+t+1..k+2*t+1]));\n" +
      "[f, r] = divrem(Q, E); [Vecrev(lift(f), k), lift(r)]")]);
    Z.copyButtons();
    document.getElementById("rs-bw-m").value = "";
    document.getElementById("rs-bw-out").textContent = "";
  }
  function solveErrors() {
    var out = document.getElementById("rs-bw-out");
    if (!bw) { out.textContent = "Make a puzzle first."; return; }
    var r = berlekampWelch(bw.xs, bw.ys, K, T_BW, P);
    if (!r) { out.textContent = "Berlekamp–Welch found no solution (this should not happen)."; return; }
    var roots = bw.xs.filter(function (x) { return evalPoly(r.E, x, P) === 0n; });
    document.getElementById("rs-bw-m").value = show(r.f);
    fill(out, [el("strong", "Message (" + show(r.f) + ")."), " Berlekamp–Welch solved 12 linear equations in 12 unknowns; the error locator E(x) is zero at x = " +
      roots.join(", ") + ", so those values were wrong."]);
  }

  // 3. Shamir: k = 3 of 5 shares mod 2^127 - 1; three are shown.
  var sh = null;
  function newShamir() {
    var f = [rndMod(P_SH)]; for (var i = 1; i < K_SH; i++) f.push(rndMod(P_SH));
    var pick = shuffled(N_SH).slice(0, K_SH).sort(function (a, b) { return a - b; }), xs = [], ys = [];
    pick.forEach(function (i) { var x = BigInt(i + 1); xs.push(x); ys.push(evalPoly(f, x, P_SH)); });
    sh = { s: f[0], xs: xs, ys: ys };
    fill(document.getElementById("rs-sh-puzzle"), xs.map(function (x, i) { return para(["Share (" + x + ", ", Z.el("code", String(ys[i])), ")"]); }));
    fill(document.getElementById("rs-sh-hint"), [Z.cmd("p = 2^127 - 1;\nf = polinterpolate([" + xs.join(", ") + "], Mod([" + ys.join(", ") + "], p));\nlift(subst(f, x, 0))")]);
    Z.copyButtons();
    document.getElementById("rs-sh-s").value = "";
    document.getElementById("rs-sh-out").textContent = "";
  }
  function checkShamir() {
    var out = document.getElementById("rs-sh-out");
    if (!sh) { out.textContent = "Make a puzzle first."; return; }
    var s = Z.parseWhole(document.getElementById("rs-sh-s").value);
    if (s === null) { out.textContent = "Enter the secret as a whole number."; return; }
    if (s === sh.s) fill(out, [el("strong", "Correct."), " That is f(0). With only two of the shares, every number mod p would have been an equally good guess."]);
    else fill(out, [el("strong", "Not the secret."), " Lagrange’s formula at x = 0 gives a different number."]);
  }
  function solveShamir() {
    var out = document.getElementById("rs-sh-out");
    if (!sh) { out.textContent = "Make a puzzle first."; return; }
    var s = 0n;  // Lagrange at 0: s = Σ y_i · ∏ x_j / (x_j − x_i)
    sh.xs.forEach(function (xi, i) {
      var num = 1n, den = 1n;
      sh.xs.forEach(function (xj, j) { if (j !== i) { num = num * xj % P_SH; den = Z.mod(den * (xj - xi), P_SH); } });
      s = Z.mod(s + sh.ys[i] * num % P_SH * Z.inv(den, P_SH), P_SH);
    });
    document.getElementById("rs-sh-s").value = s.toString();
    fill(out, [el("strong", "f(0) = " + s), ". Lagrange’s formula at x = 0, with each L_i(0) = ∏ x_j / (x_j − x_i) mod p."]);
  }

  document.getElementById("rs-er-new").addEventListener("click", newErasure);
  document.getElementById("rs-er-check").addEventListener("click", function () { checkMessage("rs-er", er, "The polynomial through the four values left is the only one of degree below 4."); });
  document.getElementById("rs-er-solve").addEventListener("click", solveErasure);
  document.getElementById("rs-bw-new").addEventListener("click", newErrors);
  document.getElementById("rs-bw-check").addEventListener("click", function () { checkMessage("rs-bw", bw, "The wrong values were at x = " + (bw ? bw.bad.join(", ") : "") + "."); });
  document.getElementById("rs-bw-solve").addEventListener("click", solveErrors);
  document.getElementById("rs-sh-new").addEventListener("click", newShamir);
  document.getElementById("rs-sh-check").addEventListener("click", checkShamir);
  document.getElementById("rs-sh-solve").addEventListener("click", solveShamir);
  newErasure();
  newErrors();
  newShamir();
})();
