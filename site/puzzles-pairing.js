// Practice for the pairings page: the MOV attack (move a curve discrete log into F_p² with a pairing and
// solve it there), and the rogue-key attack on aggregated BLS signatures. Curves y² = x³ + x over F_p,
// p ≡ 3 mod 4 (supersingular, p + 1 points), with the pairing ê(P, Q) = t(P, φ(Q)), φ(x, y) = (−x, i·y).
// PAIRING_CURVE: the fixed curve of the BLS puzzle (made and checked with PARI/GP). Nothing is sent anywhere.
(function () {
  "use strict";
  var Z = window.PZ;
  var MAX_SOLVE_BITS = 32;

  // F_p² = F_p(i), i² = −1; elements are [a, b] = a + b·i.
  function f2mul(x, y, p) { return [Z.mod(x[0] * y[0] - x[1] * y[1], p), Z.mod(x[0] * y[1] + x[1] * y[0], p)]; }
  function f2pow(x, e, p) { var r = [1n, 0n]; while (e > 0n) { if (e & 1n) r = f2mul(r, x, p); x = f2mul(x, x, p); e >>= 1n; } return r; }
  function f2eq(x, y) { return x[0] === y[0] && x[1] === y[1]; }
  function f2show(x) { return x[0] + " + " + x[1] + "·i"; }

  // Points on y² = x³ + x: [x, y] or null (the point at infinity O).
  function onCurve(P, p) { return P === null || Z.mod(P[1] * P[1] - P[0] * P[0] * P[0] - P[0], p) === 0n; }
  function slope(P, Q, p) {  // null for a vertical line
    if (P[0] === Q[0]) {
      if (Z.mod(P[1] + Q[1], p) === 0n) return null;
      return Z.mod((3n * P[0] * P[0] + 1n) * Z.inv(2n * P[1], p), p);
    }
    return Z.mod((Q[1] - P[1]) * Z.inv(Q[0] - P[0], p), p);
  }
  function add(P, Q, p) {
    if (P === null) return Q;
    if (Q === null) return P;
    var s = slope(P, Q, p);
    if (s === null) return null;
    var x = Z.mod(s * s - P[0] - Q[0], p);
    return [x, Z.mod(s * (P[0] - x) - P[1], p)];
  }
  function mul(k, P, p) { var R = null; while (k > 0n) { if (k & 1n) R = add(R, P, p); P = add(P, P, p); k >>= 1n; } return R; }
  function neg(P, p) { return P === null ? null : [P[0], Z.mod(-P[1], p)]; }
  function same(P, Q) { return P === null || Q === null ? P === Q : P[0] === Q[0] && P[1] === Q[1]; }
  function show(P) { return P === null ? "O" : "(" + P[0] + ", " + P[1] + ")"; }

  // Miller's algorithm for the reduced Tate pairing. The line through T and U is evaluated at
  // φ(Q) = (−x_Q, i·y_Q); vertical lines lie in F_p and vanish in the final power (p² − 1)/r.
  function line(T, U, Q, p) {
    var s = slope(T, U, p);
    if (s === null) return [1n, 0n];
    return [Z.mod(-T[1] - s * (-Q[0] - T[0]), p), Z.mod(Q[1], p)];
  }
  function pairing(P, Q, r, p) {  // P, Q of order r (not O)
    var f = [1n, 0n], T = P, bits = r.toString(2);
    for (var j = 1; j < bits.length; j++) {
      f = f2mul(f2mul(f, f, p), line(T, T, Q, p), p); T = add(T, T, p);
      if (bits[j] === "1") { f = f2mul(f, line(T, P, Q, p), p); T = add(T, P, p); }
    }
    return f2pow(f, (p * p - 1n) / r, p);
  }

  function randomPoint(p, h) {  // a random point of the subgroup of order (p + 1)/h, not O
    for (;;) {
      var x = Z.randomBelow(p), t = Z.mod(x * x * x + x, p), y = Z.powmod(t, (p + 1n) / 4n, p);
      if (y * y % p !== t) continue;
      var P = mul(h, [x, y], p);
      if (P !== null) return P;
    }
  }
  function parsePoint(raw) {  // "x, y" or "[x, y]": two whole numbers, or null
    var m = String(raw).match(/\d+/g);
    if (!m || m.length !== 2 || /[^\d\s,\[\]()]/.test(raw)) return null;
    return [BigInt(m[0]), BigInt(m[1])];
  }
  function line2(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }

  // 1. MOV: Q = kP on a small supersingular curve; ê(P, Q) = ê(P, P)^k in F_p², solved there.
  var mov = null;
  function newMov() {
    var bits = parseInt(document.getElementById("pa-size").value, 10), r, c, p;
    for (;;) {
      r = Z.randomPrime(bits);
      for (c = 1n; c < 1000n; c++) { p = 4n * c * r - 1n; if (Z.isPrime(p)) break; }
      if (c < 1000n) break;
    }
    var P = randomPoint(p, 4n * c), k = Z.randomBelow(r), Q = mul(k, P, p);
    mov = { bits: bits, p: p, r: r, c: c, P: P, Q: Q };
    var box = document.getElementById("pa-puzzle"), d = Z.el("p");
    Z.fill(d, ["Curve y² = x³ + x mod p, p = 4·" + c + "·r − 1 = ", Z.code(String(p)), ". It has p + 1 points; P has prime order r = ", Z.code(String(r)), " (" + bits + " bits)."]);
    Z.fill(box, [d, line2("P", show(P)), line2("Q", show(Q)), Z.el("p", "Find k with kP = Q.")]);
    Z.fill(document.getElementById("pa-hint"), [Z.el("p", "Build F_p² with w² = −1, apply the distortion map to the second point, pair, and take the logarithm in F_p²:"),
      Z.cmd("p = " + p + "; r = " + r + ";\nw = ffgen(Mod(1, p)*(y^2 + 1), 'w);\nE = ellinit([1, 0], w);\nP = [" + P[0] + ", " + P[1] + "]*w^0; Q = [" + Q[0] + ", " + Q[1] + "]*w^0;\n" +
            "phi(T) = [-T[1], T[2]*w];\ng = elltatepairing(E, P, phi(P), r)^((p^2 - 1)/r);\nh = elltatepairing(E, P, phi(Q), r)^((p^2 - 1)/r);\nk = fflog(h, g, r)")]);
    Z.copyButtons();
    document.getElementById("pa-k").value = "";
    document.getElementById("pa-out").textContent = "";
  }
  function checkMov() {
    var out = document.getElementById("pa-out");
    if (!mov) { out.textContent = "Make a puzzle first."; return; }
    var k = Z.parseWhole(document.getElementById("pa-k").value);
    if (k === null) { out.textContent = "Enter k as a whole number."; return; }
    var R = mul(k % mov.r, mov.P, mov.p);
    if (same(R, mov.Q)) Z.fill(out, [Z.el("strong", "Correct."), " kP = Q."]);
    else Z.fill(out, [Z.el("strong", "Not a solution."), " kP = ", Z.code(show(R)), "."]);
  }
  // Baby-step giant-step in the group of r-th roots of unity in F_p²: h = g^k, k = i·m + j.
  function solveMov() {
    var out = document.getElementById("pa-out");
    if (!mov) { out.textContent = "Make a puzzle first."; return; }
    if (mov.bits > MAX_SOLVE_BITS) { out.textContent = "At " + mov.bits + " bits the browser would take too long; use PARI/GP (the hint)."; return; }
    out.textContent = "Working…";
    var cur = mov;
    setTimeout(function () {
      var t0 = Date.now(), p = cur.p, r = cur.r;
      var g = pairing(cur.P, cur.P, r, p), h = pairing(cur.P, cur.Q, r, p);
      var m = 1n; while (m * m < r) m++;
      var table = new Map(), x = [1n, 0n];
      for (var j = 0n; j < m; j++) { var key = x[0] + "," + x[1]; if (!table.has(key)) table.set(key, j); x = f2mul(x, g, p); }
      var gm = f2pow(g, m, p), step = [gm[0], Z.mod(-gm[1], p)];  // g^(−m): the conjugate, since g has norm 1
      var S = h, found = null, i = 0n;
      for (; i <= m; i++) {
        var hit = table.get(S[0] + "," + S[1]);
        if (hit !== undefined) { found = Z.mod(i * m + hit, r); break; }
        S = f2mul(S, step, p);
      }
      if (cur !== mov) return;
      if (found === null) { out.textContent = "Not found (this should not happen)."; return; }
      document.getElementById("pa-k").value = found.toString();
      Z.fill(out, [Z.el("strong", "k = " + found), ". ê(P, P) = ", Z.code(f2show(g)), " and ê(P, Q) = ", Z.code(f2show(h)),
        "; baby-step giant-step in F_p² stored " + m + " powers and took " + (i + 1n) + " giant steps, in " + ((Date.now() - t0) / 1000).toFixed(2) + " s."]);
    }, 30);
  }

  // 2. Rogue key: the aggregate key pk_A + pk_M, with pk_M = y·G − pk_A chosen after seeing pk_A.
  var C = PAIRING_CURVE, cp = BigInt(C.p), cr = BigInt(C.r), ch = (cp + 1n) / cr, CG = [BigInt(C.gx), BigInt(C.gy)];
  var MSG = "Alice and Mallory agree: pay Mallory 100 P";
  function hashToCurve(m, ctr) {  // the first i for which x = SHA-256(m|i) mod p is on the curve; times the cofactor
    ctr = ctr || 0;
    return Z.sha256Hex(m + "|" + ctr).then(function (hx) {
      var x = BigInt("0x" + hx) % cp, t = Z.mod(x * x * x + x, cp), y = Z.powmod(t, (cp + 1n) / 4n, cp);
      var H = y * y % cp === t ? mul(ch, [x, y], cp) : null;
      return H !== null ? H : hashToCurve(m, ctr + 1);
    });
  }
  var rogue = null;
  function newRogue() {
    var A = mul(Z.randomBelow(cr), CG, cp);
    hashToCurve(MSG).then(function (H) {
      rogue = { A: A, H: H };
      Z.fill(document.getElementById("pb-puzzle"), [line2("Alice’s public key pk_A", show(A)), line2("Message m", "“" + MSG + "”"), line2("H(m)", show(H))]);
      Z.fill(document.getElementById("pb-hint"), [Z.el("p", "Pick any y, announce pk_M = y·G − pk_A, and sign with y alone:"),
        Z.cmd("p = " + cp + ";\nE = ellinit([1, 0], p);\nG = [" + CG[0] + ", " + CG[1] + "];\nA = [" + A[0] + ", " + A[1] + "];\nH = [" + H[0] + ", " + H[1] + "];\n" +
              "y = 12345;\nprint(lift(ellsub(E, ellmul(E, G, y), A)));  \\\\ pk_M\nprint(lift(ellmul(E, H, y)));  \\\\ the signature")]);
      Z.copyButtons();
      document.getElementById("pb-M").value = "";
      document.getElementById("pb-S").value = "";
      document.getElementById("pb-out").textContent = "";
    });
  }
  function checkRogue() {
    var out = document.getElementById("pb-out");
    if (!rogue) { out.textContent = "Make a puzzle first."; return; }
    var M = parsePoint(document.getElementById("pb-M").value), S = parsePoint(document.getElementById("pb-S").value);
    if (M === null || S === null) { out.textContent = "Enter each point as two whole numbers, x, y."; return; }
    if (M[0] >= cp || M[1] >= cp || S[0] >= cp || S[1] >= cp || !onCurve(M, cp) || !onCurve(S, cp)) { out.textContent = "Both points must lie on the curve (coordinates below p)."; return; }
    if (mul(cr, M, cp) !== null || mul(cr, S, cp) !== null) { out.textContent = "Both points must be in the group of order r generated by G."; return; }
    var agg = add(rogue.A, M, cp);
    if (agg === null) { out.textContent = "The aggregate key pk_A + pk_M is O; verifiers refuse that key."; return; }
    if (f2eq(pairing(S, CG, cr, cp), pairing(rogue.H, agg, cr, cp)))
      Z.fill(out, [Z.el("strong", "Valid."), " ê(σ, G) = ê(H(m), pk_A + pk_M): a verifier would accept this as signed by both Alice and Mallory, and Alice never signed. A proof of possession of the secret key for each public key stops this."]);
    else Z.fill(out, [Z.el("strong", "Not valid."), " ê(σ, G) is not ê(H(m), pk_A + pk_M)."]);
  }

  document.getElementById("pa-new").addEventListener("click", newMov);
  document.getElementById("pa-size").addEventListener("change", newMov);
  document.getElementById("pa-check").addEventListener("click", checkMov);
  document.getElementById("pa-solve").addEventListener("click", solveMov);
  document.getElementById("pb-new").addEventListener("click", newRogue);
  document.getElementById("pb-check").addEventListener("click", checkRogue);
  newMov();
  newRogue();
})();
