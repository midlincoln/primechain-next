// Practice for the RSA page: break a small key by factoring it, and find the prime two big keys share.
(function () {
  "use strict";
  var Z = window.PZ;
  var E = 65537n, MAX_SOLVE_BITS = 64;
  function line(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }

  // Pollard's rho, Brent's version: a factor of an odd composite n, in about n^(1/4) steps.
  function rho(n) {
    for (var c = 1n; ; c++) {
      var y = 2n, x = 2n, ys = 2n, g = 1n, r = 1, acc = 1n, m = 128, i;
      do {
        x = y;
        for (i = 0; i < r; i++) y = (y * y + c) % n;
        var k = 0;
        do {
          ys = y;
          for (i = 0; i < Math.min(m, r - k); i++) { y = (y * y + c) % n; acc = acc * Z.mod(x - y, n) % n; }
          g = Z.gcd(acc, n);
          k += m;
        } while (k < r && g === 1n);
        r *= 2;
      } while (g === 1n);
      if (g === n) {
        do { ys = (ys * ys + c) % n; g = Z.gcd(Z.mod(x - ys, n), n); } while (g === 1n);
      }
      if (g !== n) return g;
    }
  }

  // 1. A small key: n = pq, e = 65537, c = m^e mod n. Factor n, compute d, read m.
  var key = null;
  function newKey() {
    var bits = parseInt(document.getElementById("rk-size").value, 10), p, q, phi;
    do {
      p = Z.randomPrime(bits / 2); q = Z.randomPrime(bits / 2); phi = (p - 1n) * (q - 1n);
    } while (p === q || Z.gcd(E, phi) !== 1n);
    var n = p * q, m = Z.randomBelow(n);
    key = { n: n, p: p, q: q, m: m, c: Z.powmod(m, E, n), bits: bits };
    var box = document.getElementById("rk-puzzle");
    Z.fill(box, [line("n", n), line("e", E), line("c", key.c),
      Z.el("p", "Find the message m with m^e ≡ c (mod n). In PARI/GP (gp -q):"),
      Z.cmd("n = " + n + "; e = " + E + "; c = " + key.c + ";\nf = factor(n)[,1]; p = f[1]; q = f[2];\nd = lift(Mod(e, (p - 1) * (q - 1))^-1);\nm = lift(Mod(c, n)^d)")]);
    Z.copyButtons();
    document.getElementById("rk-m").value = "";
    document.getElementById("rk-out").textContent = "";
  }
  function checkKey() {
    var out = document.getElementById("rk-out");
    if (!key) { out.textContent = "Make a key first."; return; }
    var m = Z.parseWhole(document.getElementById("rk-m").value);
    if (m === null) { out.textContent = "Enter m as a whole number."; return; }
    if (m === key.m) Z.fill(out, [Z.el("strong", "Correct."), " That is the message: you have broken the key."]);
    else Z.fill(out, [Z.el("strong", "Not the message."), " m^e mod n is ", Z.code(String(Z.powmod(m % key.n, E, key.n))), ", not c."]);
  }
  function solveKey() {
    var out = document.getElementById("rk-out");
    if (!key) { out.textContent = "Make a key first."; return; }
    if (key.bits > MAX_SOLVE_BITS) { out.textContent = "The browser factors up to " + MAX_SOLVE_BITS + " bits; PARI/GP does this size quickly (the commands are above)."; return; }
    out.textContent = "Factoring…";
    setTimeout(function () {
      var t0 = Date.now(), p = rho(key.n), q = key.n / p;
      var d = Z.inv(E, (p - 1n) * (q - 1n)), m = Z.powmod(key.c, d, key.n);
      Z.fill(out, ["Pollard’s rho found n = ", Z.code(String(p)), " × ", Z.code(String(q)), " in " + (Date.now() - t0) + " ms. Then d = ", Z.code(String(d)), " and m = c^d mod n = ", Z.code(String(m)), "."]);
    }, 20);
  }

  // 2. Two 1024-bit keys that share a prime: one gcd finds it.
  var pair = null;
  function newPair() {
    var out = document.getElementById("rg-out");
    out.textContent = "Making two 1024-bit keys…";
    setTimeout(function () {
      var P = Z.randomPrime(512), q1, q2;
      do { q1 = Z.randomPrime(512); q2 = Z.randomPrime(512); } while (q1 === q2 || q1 === P || q2 === P);
      pair = { n1: P * q1, n2: P * q2 };
      Z.fill(document.getElementById("rg-puzzle"), [line("n₁", pair.n1), line("n₂", pair.n2)]);
      Z.fill(document.getElementById("rg-hint"), [Z.cmd("n1 = " + pair.n1 + ";\nn2 = " + pair.n2 + ";\np = gcd(n1, n2)")]);
      Z.copyButtons();
      document.getElementById("rg-p").value = "";
      out.textContent = "";
    }, 20);
  }
  function checkPair() {
    var out = document.getElementById("rg-out");
    if (!pair) { out.textContent = "Make the keys first."; return; }
    var f = Z.parseWhole(document.getElementById("rg-p").value);
    if (f === null) { out.textContent = "Enter the prime as a whole number."; return; }
    if (f > 1n && f < pair.n1 && pair.n1 % f === 0n && pair.n2 % f === 0n)
      Z.fill(out, [Z.el("strong", "Correct."), " Both keys are broken: n₁/p and n₂/p are the other primes. No factoring method could touch 1024-bit keys, but gcd takes microseconds."]);
    else Z.fill(out, [Z.el("strong", "Not a shared factor."), ""]);
  }

  document.getElementById("rk-new").addEventListener("click", newKey);
  document.getElementById("rk-check").addEventListener("click", checkKey);
  document.getElementById("rk-solve").addEventListener("click", solveKey);
  document.getElementById("rg-new").addEventListener("click", newPair);
  document.getElementById("rg-check").addEventListener("click", checkPair);
  newKey();
  newPair();
})();
