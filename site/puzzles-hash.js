// Practice for the hash page: proof of work (a partial preimage), a collision on the first t bits,
// and a commitment to a die roll. SHA-256 comes from the browser (crypto.subtle).
(function () {
  "use strict";
  var Z = window.PZ;
  var MAX_POW_BITS = 20, MAX_COLL_BITS = 32;
  var CH = "pc-" + Z.randBits(32).toString(16);  // this visit's prefix, so old answers do not count
  Array.prototype.forEach.call(document.querySelectorAll(".hs-ch"), function (e) { e.textContent = CH; });

  function bitsOf(id) { return parseInt(document.getElementById(id).value, 10); }
  function sameFirstBits(a, b, t) {  // hex digests agree in their first t bits (t a multiple of 4)
    return a.slice(0, t / 4) === b.slice(0, t / 4);
  }
  var POW_PY = function (t) {
    return "python3 - <<'EOF'\nimport hashlib, itertools\nc, t = '" + CH + "', " + t + "\nfor i in itertools.count():\n    m = c + str(i)\n    if int(hashlib.sha256(m.encode()).hexdigest(), 16) >> (256 - t) == 0:\n        print(m); break\nEOF";
  };
  var COLL_PY = function (t) {
    return "python3 - <<'EOF'\nimport hashlib, itertools\nc, t, seen = '" + CH + "', " + t + ", {}\nfor i in itertools.count():\n    m = c + str(i)\n    h = hashlib.sha256(m.encode()).hexdigest()[:t // 4]\n    if h in seen:\n        print(seen[h]); print(m); break\n    seen[h] = m\nEOF";
  };
  function showCommands() {
    Z.fill(document.getElementById("hp-cmd"), [Z.cmd(POW_PY(bitsOf("hp-size")))]);
    Z.fill(document.getElementById("hc-cmd"), [Z.cmd(COLL_PY(bitsOf("hc-size")))]);
    Z.copyButtons();
  }

  // 1. Proof of work: a message starting with CH whose SHA-256 starts with t zero bits.
  function checkPow() {
    var out = document.getElementById("hp-out"), m = document.getElementById("hp-m").value, t = bitsOf("hp-size");
    if (m.indexOf(CH) !== 0) { out.textContent = "The message must start with " + CH + "."; return; }
    Z.sha256Hex(m).then(function (h) {
      var z = Z.leadingZeroBits(h);
      Z.fill(out, [z >= t ? Z.el("strong", "Correct.") : Z.el("strong", "Not enough."), " SHA-256 = ", Z.code(h), ": " + z + " leading zero bits, " + t + " needed."]);
    });
  }
  function solvePow() {
    var out = document.getElementById("hp-out"), t = bitsOf("hp-size"), i = 0, t0 = Date.now();
    if (t > MAX_POW_BITS) { out.textContent = "The browser tries up to " + MAX_POW_BITS + " bits; the Python above does more (each 4 bits is 16 times the work)."; return; }
    function batch() {
      var ms = [];
      for (var j = 0; j < 4096; j++) ms.push(CH + (i++));
      Promise.all(ms.map(Z.sha256Hex)).then(function (hs) {
        for (var j = 0; j < hs.length; j++) {
          if (Z.leadingZeroBits(hs[j]) >= t) {
            document.getElementById("hp-m").value = ms[j];
            Z.fill(out, ["Found after " + (i - hs.length + j + 1) + " tries (" + (Date.now() - t0) + " ms): ", Z.code(ms[j]), " → ", Z.code(hs[j]), "."]);
            return;
          }
        }
        out.textContent = "Tried " + i + "…";
        setTimeout(batch, 0);
      });
    }
    batch();
  }

  // 2. A collision on the first t bits: two different messages starting with CH.
  function checkColl() {
    var out = document.getElementById("hc-out"), a = document.getElementById("hc-a").value, b = document.getElementById("hc-b").value, t = bitsOf("hc-size");
    if (a.indexOf(CH) !== 0 || b.indexOf(CH) !== 0) { out.textContent = "Both messages must start with " + CH + "."; return; }
    if (a === b) { out.textContent = "The two messages must be different."; return; }
    Promise.all([Z.sha256Hex(a), Z.sha256Hex(b)]).then(function (h) {
      Z.fill(out, [sameFirstBits(h[0], h[1], t) ? Z.el("strong", "Collision.") : Z.el("strong", "No collision."), " ", Z.code(h[0]), " and ", Z.code(h[1]), " (first " + t + " bits are " + t / 4 + " hex digits)."]);
    });
  }
  function solveColl() {
    var out = document.getElementById("hc-out"), t = bitsOf("hc-size"), i = 0, seen = new Map(), t0 = Date.now();
    if (t > MAX_COLL_BITS) { out.textContent = "The browser tries up to " + MAX_COLL_BITS + " bits; the Python above does more (each 8 bits is 16 times the work)."; return; }
    function batch() {
      var ms = [];
      for (var j = 0; j < 4096; j++) ms.push(CH + (i++));
      Promise.all(ms.map(Z.sha256Hex)).then(function (hs) {
        for (var j = 0; j < hs.length; j++) {
          var k = hs[j].slice(0, t / 4);
          if (seen.has(k)) {
            document.getElementById("hc-a").value = seen.get(k);
            document.getElementById("hc-b").value = ms[j];
            Z.fill(out, ["Found after " + (i - hs.length + j + 1) + " hashes (" + (Date.now() - t0) + " ms): ", Z.code(seen.get(k)), " and ", Z.code(ms[j]), " both start ", Z.code(k), "."]);
            return;
          }
          seen.set(k, ms[j]);
        }
        out.textContent = "Hashed " + i + "…";
        setTimeout(batch, 0);
      });
    }
    batch();
  }

  // 3. A commitment: the page rolls a die and shows only SHA-256(salt:roll); you guess; it opens.
  var roll = null;
  function newRoll() {
    var salt = Z.randBits(64).toString(16), r = Number(Z.randomBelow(7n));
    Z.sha256Hex(salt + ":" + r).then(function (h) {
      roll = { salt: salt, r: r, h: h };
      Z.fill(document.getElementById("hd-commit"), ["Commitment: ", Z.code(h)]);
      document.getElementById("hd-out").textContent = "";
    });
  }
  function reveal() {
    var out = document.getElementById("hd-out"), guess = parseInt(document.getElementById("hd-guess").value, 10);
    if (!roll) return;
    var text = roll.salt + ":" + roll.r;
    Z.fill(out, [Z.el("strong", guess === roll.r ? "You guessed it." : "Not this time."), " The page rolled " + roll.r + ". Opening: ", Z.code(text), ". Check that it matches the commitment:", Z.cmd("printf '%s' '" + text + "' | sha256sum")]);
    Z.copyButtons();
    roll = null;
  }

  document.getElementById("hp-size").addEventListener("change", showCommands);
  document.getElementById("hc-size").addEventListener("change", showCommands);
  document.getElementById("hp-check").addEventListener("click", checkPow);
  document.getElementById("hp-solve").addEventListener("click", solvePow);
  document.getElementById("hc-check").addEventListener("click", checkColl);
  document.getElementById("hc-solve").addEventListener("click", solveColl);
  document.getElementById("hd-new").addEventListener("click", newRoll);
  document.getElementById("hd-reveal").addEventListener("click", reveal);
  showCommands();
  newRoll();
})();
