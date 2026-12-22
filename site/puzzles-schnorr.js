// Practice for the Schnorr page: recover a key from two signatures that share a nonce, and forge a
// signature when the hash leaves out R. Group: SCHNORR_GROUP (p = 2q + 1, g = 4 of prime order q).
(function () {
  "use strict";
  var Z = window.PZ;
  var p = BigInt(SCHNORR_GROUP.p), q = BigInt(SCHNORR_GROUP.q), g = BigInt(SCHNORR_GROUP.g);

  function hashNum(text) {  // SHA-256 of the text, as a number mod q
    return Z.sha256Hex(text).then(function (h) { return BigInt("0x" + h) % q; });
  }
  function line(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }

  // 1. Nonce reuse: s1 = k + e1·x, s2 = k + e2·x, so x = (s1 − s2)/(e1 − e2) mod q.
  var reuse = null;
  function newReuse() {
    var x = Z.randomBelow(q), k = Z.randomBelow(q), h = Z.powmod(g, x, p), R = Z.powmod(g, k, p);
    var m1 = "Pay Bob 5 P", m2 = "Pay Carol 7 P";
    Promise.all([hashNum(R + "|" + m1), hashNum(R + "|" + m2)]).then(function (e) {
      var s1 = Z.mod(k + e[0] * x, q), s2 = Z.mod(k + e[1] * x, q);
      reuse = { h: h };
      var box = document.getElementById("sr-puzzle");
      Z.fill(box, [line("Public key h", h),
        line("Signature 1 on “" + m1 + "”: R", R), line("e₁ = H(R, m₁)", e[0]), line("s₁", s1),
        line("Signature 2 on “" + m2 + "”: R", R), line("e₂ = H(R, m₂)", e[1]), line("s₂", s2)]);
      var hint = document.getElementById("sr-hint");
      Z.fill(hint, [Z.cmd("q = " + q + ";\ne1 = " + e[0] + "; s1 = " + s1 + ";\ne2 = " + e[1] + "; s2 = " + s2 + ";\nx = lift(Mod(s1 - s2, q) / (e1 - e2))")]);
      Z.copyButtons();
      document.getElementById("sr-x").value = "";
      document.getElementById("sr-out").textContent = "";
    });
  }
  function checkReuse() {
    var out = document.getElementById("sr-out");
    if (!reuse) { out.textContent = "Make a puzzle first."; return; }
    var x = Z.parseWhole(document.getElementById("sr-x").value);
    if (x === null) { out.textContent = "Enter x as a whole number."; return; }
    if (Z.powmod(g, x, p) === reuse.h) Z.fill(out, [Z.el("strong", "Correct."), " g^x = h: that is the secret key. One repeated nonce was enough."]);
    else Z.fill(out, [Z.el("strong", "Not the key."), " g^x is not h."]);
  }

  // 2. Forgery when e = H(m) leaves out R: pick any s, then R = g^s · h^(−e).
  var forge = null;
  function newForge() {
    var h = Z.powmod(g, Z.randomBelow(q), p), m = "I owe Mallory 100 P";
    hashNum(m).then(function (e) {
      forge = { h: h, e: e };
      var box = document.getElementById("sf-puzzle");
      Z.fill(box, [line("Alice’s public key h", h), line("Message m", m), line("e = H(m)", e)]);
      var hint = document.getElementById("sf-hint");
      Z.fill(hint, [Z.cmd("p = " + p + "; g = " + g + ";\nh = " + h + ";\ne = " + e + ";\ns = 12345;\nR = lift(Mod(g, p)^s * Mod(h, p)^(-e))")]);
      Z.copyButtons();
      document.getElementById("sf-R").value = "";
      document.getElementById("sf-s").value = "";
      document.getElementById("sf-out").textContent = "";
    });
  }
  function checkForge() {
    var out = document.getElementById("sf-out");
    if (!forge) { out.textContent = "Make a puzzle first."; return; }
    var R = Z.parseWhole(document.getElementById("sf-R").value), s = Z.parseWhole(document.getElementById("sf-s").value);
    if (R === null || s === null) { out.textContent = "Enter R and s as whole numbers."; return; }
    if (R <= 0n || R >= p) { out.textContent = "R must be between 1 and p − 1."; return; }
    if (Z.powmod(g, s, p) === R * Z.powmod(forge.h, forge.e, p) % p) Z.fill(out, [Z.el("strong", "Valid signature."), " g^s = R·h^e, and you never knew Alice’s key. With R inside the hash this fails: changing R changes e."]);
    else Z.fill(out, [Z.el("strong", "Not valid."), " g^s is not R·h^e."]);
  }

  document.getElementById("sr-new").addEventListener("click", newReuse);
  document.getElementById("sr-check").addEventListener("click", checkReuse);
  document.getElementById("sf-new").addEventListener("click", newForge);
  document.getElementById("sf-check").addEventListener("click", checkForge);
  newReuse();
  newForge();
})();
