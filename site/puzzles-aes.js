// Practice for the AES page: an ECB codebook, a CTR keystream used twice, and a key with only t unknown bits.
// AES comes from the browser (crypto.subtle: AES-CBC with a zero IV on one block is ECB; AES-CTR); a small
// AES-128 in plain JavaScript below does the key search, and is checked against the browser's at load.
(function () {
  "use strict";
  var Z = window.PZ;
  var MAX_SOLVE_BITS = 20;

  // --- AES-128 encryption of one block, from first principles (FIPS 197) ---
  var SBOX = new Uint8Array(256), T0 = new Uint32Array(256), T1 = new Uint32Array(256), T2 = new Uint32Array(256), T3 = new Uint32Array(256);
  function xtime(a) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff; }
  (function () {
    var exp = new Uint8Array(256), log = new Uint8Array(256), x = 1, i;
    for (i = 0; i < 255; i++) { exp[i] = x; log[x] = i; x ^= xtime(x); }  // 3 generates the nonzero bytes
    for (i = 0; i < 256; i++) {
      var b = i === 0 ? 0 : exp[(255 - log[i]) % 255], s = b;  // the inverse in GF(2^8), then the affine map
      for (var r = 1; r <= 4; r++) s ^= ((b << r) | (b >> (8 - r))) & 0xff;
      SBOX[i] = s ^ 0x63;
    }
    for (i = 0; i < 256; i++) {
      var v = SBOX[i], w = ((xtime(v) << 24) | (v << 16) | (v << 8) | (xtime(v) ^ v)) >>> 0;
      T0[i] = w; T1[i] = ((w >>> 8) | (w << 24)) >>> 0; T2[i] = ((w >>> 16) | (w << 16)) >>> 0; T3[i] = ((w >>> 24) | (w << 8)) >>> 0;
    }
  })();
  var RK = new Uint32Array(44);
  function expandKey(k) {  // k: 16 bytes
    for (var i = 0; i < 4; i++) RK[i] = ((k[4 * i] << 24) | (k[4 * i + 1] << 16) | (k[4 * i + 2] << 8) | k[4 * i + 3]) >>> 0;
    var rcon = 1;
    for (i = 4; i < 44; i++) {
      var t = RK[i - 1];
      if (i % 4 === 0) {
        t = ((SBOX[(t >>> 16) & 255] << 24) | (SBOX[(t >>> 8) & 255] << 16) | (SBOX[t & 255] << 8) | SBOX[t >>> 24]) ^ (rcon << 24);
        rcon = xtime(rcon);
      }
      RK[i] = (RK[i - 4] ^ t) >>> 0;
    }
  }
  function encryptWords(p) {  // p: four 32-bit words; uses RK; returns four words
    var s0 = p[0] ^ RK[0], s1 = p[1] ^ RK[1], s2 = p[2] ^ RK[2], s3 = p[3] ^ RK[3], t0, t1, t2, t3, r;
    for (r = 1; r < 10; r++) {
      t0 = T0[s0 >>> 24] ^ T1[(s1 >>> 16) & 255] ^ T2[(s2 >>> 8) & 255] ^ T3[s3 & 255] ^ RK[4 * r];
      t1 = T0[s1 >>> 24] ^ T1[(s2 >>> 16) & 255] ^ T2[(s3 >>> 8) & 255] ^ T3[s0 & 255] ^ RK[4 * r + 1];
      t2 = T0[s2 >>> 24] ^ T1[(s3 >>> 16) & 255] ^ T2[(s0 >>> 8) & 255] ^ T3[s1 & 255] ^ RK[4 * r + 2];
      t3 = T0[s3 >>> 24] ^ T1[(s0 >>> 16) & 255] ^ T2[(s1 >>> 8) & 255] ^ T3[s2 & 255] ^ RK[4 * r + 3];
      s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    function last(a, b, c, d, k) { return ((SBOX[a >>> 24] << 24) | (SBOX[(b >>> 16) & 255] << 16) | (SBOX[(c >>> 8) & 255] << 8) | SBOX[d & 255]) ^ k; }
    return [last(s0, s1, s2, s3, RK[40]) >>> 0, last(s1, s2, s3, s0, RK[41]) >>> 0, last(s2, s3, s0, s1, RK[42]) >>> 0, last(s3, s0, s1, s2, RK[43]) >>> 0];
  }
  function words(b) { var w = []; for (var i = 0; i < 4; i++) w.push(((b[4 * i] << 24) | (b[4 * i + 1] << 16) | (b[4 * i + 2] << 8) | b[4 * i + 3]) >>> 0); return w; }
  function wordsHex(w) { return w.map(function (x) { return ("0000000" + x.toString(16)).slice(-8); }).join(""); }
  function aesBlockHex(keyBytes, blockBytes) { expandKey(keyBytes); return wordsHex(encryptWords(words(blockBytes))); }

  // --- bytes and the browser's AES ---
  function hex(u) { return Array.prototype.map.call(u, function (b) { return (b < 16 ? "0" : "") + b.toString(16); }).join(""); }
  function unhex(h) { var u = new Uint8Array(h.length / 2); for (var i = 0; i < u.length; i++) u[i] = parseInt(h.substr(2 * i, 2), 16); return u; }
  function ascii(t) { var u = new Uint8Array(t.length); for (var i = 0; i < t.length; i++) u[i] = t.charCodeAt(i); return u; }
  function randomBytes(n) { var u = new Uint8Array(n); crypto.getRandomValues(u); return u; }
  function importKey(raw, alg) { return crypto.subtle.importKey("raw", raw, { name: alg }, false, ["encrypt"]); }
  function ecbBlock(key, block) {  // one block of ECB = AES-CBC with a zero IV, first 16 bytes of the output
    return crypto.subtle.encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, block).then(function (c) { return hex(new Uint8Array(c).slice(0, 16)); });
  }
  function ctr(key, nonce, data) {
    return crypto.subtle.encrypt({ name: "AES-CTR", counter: nonce, length: 64 }, key, data).then(function (c) { return hex(new Uint8Array(c)); });
  }
  function line(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }
  function pick(list) { return list[Number(Z.randomBelow(BigInt(list.length + 1))) - 1]; }

  // 1. ECB: equal blocks give equal ciphertexts, so yesterday's message is a codebook for today's.
  var WORDS = ["ATTACK AT DAWN. ", "RETREAT AT DUSK.", "HOLD THE BRIDGE.", "WAIT FOR ORDERS.", "SEND MORE FOOD. "];
  var ecb = null;
  function blockRows(blocks) { var t = Z.el("pre"); t.className = "small"; t.appendChild(Z.code(blocks.join("\n"))); return t; }
  function newEcb() {
    var order = [0, 1, 2, 3, 4], i, j, t, today = [];
    for (i = 4; i > 0; i--) { j = Number(Z.randomBelow(BigInt(i + 2))) - 1; t = order[i]; order[i] = order[j]; order[j] = t; }
    for (i = 0; i < 6; i++) today.push(Number(Z.randomBelow(6n)) - 1);
    importKey(randomBytes(16), "AES-CBC").then(function (key) {
      return Promise.all(order.concat(today).map(function (w) { return ecbBlock(key, ascii(WORDS[w])); }));
    }).then(function (c) {
      ecb = { today: today, order: order };
      var known = order.map(function (w, k) { return (k + 1) + ". “" + WORDS[w] + "”  " + c[k]; });
      Z.fill(document.getElementById("ab-epuzzle"), [Z.el("p", "Yesterday’s message, which became public, block by block:"), blockRows(known),
        Z.el("p", "Today’s message, same key:"), blockRows(c.slice(5))]);
      document.getElementById("ab-eans").value = "";
      document.getElementById("ab-eout").textContent = "";
    });
  }
  function checkEcb() {
    var out = document.getElementById("ab-eout");
    if (!ecb) { out.textContent = "Make a puzzle first."; return; }
    var got = document.getElementById("ab-eans").value.trim().split(/[\s,]+/).filter(function (s) { return s; });
    if (got.length !== 6 || got.some(function (s) { return !/^[1-5]$/.test(s); })) { out.textContent = "Enter six numbers from 1 to 5, for example 1 3 3 2 5 4."; return; }
    var right = got.every(function (s, k) { return ecb.order[Number(s) - 1] === ecb.today[k]; });
    if (right) Z.fill(out, [Z.el("strong", "Correct."), " Today’s message: " + ecb.today.map(function (w) { return WORDS[w].trim(); }).join(" ") + " You read it without the key."]);
    else Z.fill(out, [Z.el("strong", "Not quite."), " Match each block of today’s ciphertext with a block of yesterday’s."]);
  }

  // 2. CTR with a repeated nonce: C1 ⊕ C2 = P1 ⊕ P2, so one known message gives the other.
  var PLACES = ["the north gate", "the old mill", "platform 4", "the harbour office", "the library steps"];
  var THINGS = ["the blue folder", "two spare keys", "the signed contract", "the backup drive", "a map of the site"];
  var KNOWN = "Weather for today: clear skies over the harbour, light wind from the west, 14 degrees.";
  var reuse = null;
  function newCtr() {
    var hh = 10 + Number(Z.randomBelow(13n)), mm = Number(Z.randomBelow(61n)) - 1;
    var secret = "Meet at " + pick(PLACES) + " at " + hh + ":" + (mm < 10 ? "0" : "") + mm + " and bring " + pick(THINGS) + ".";
    var nonce = randomBytes(16);
    nonce.fill(0, 8);
    importKey(randomBytes(16), "AES-CTR").then(function (key) {
      return Promise.all([ctr(key, nonce, ascii(KNOWN)), ctr(key, nonce, ascii(secret))]);
    }).then(function (c) {
      reuse = { secret: secret };
      Z.fill(document.getElementById("ab-rpuzzle"), [line("Nonce (both messages)", hex(nonce)), line("C₁", c[0]), line("C₂", c[1]),
        Z.el("p", "Message 1, a weather report published later: “" + KNOWN + "”")]);
      Z.fill(document.getElementById("ab-rhint"), [Z.cmd("python3 - <<'EOF'\nc1 = bytes.fromhex('" + c[0] + "')\nc2 = bytes.fromhex('" + c[1] + "')\np1 = b'" + KNOWN + "'\nprint(bytes(a ^ b ^ p for a, b, p in zip(c1, c2, p1)).decode())\nEOF")]);
      Z.copyButtons();
      document.getElementById("ab-rans").value = "";
      document.getElementById("ab-rout").textContent = "";
    });
  }
  function checkCtr() {
    var out = document.getElementById("ab-rout");
    if (!reuse) { out.textContent = "Make a puzzle first."; return; }
    var got = document.getElementById("ab-rans").value.trim();
    if (got === reuse.secret) Z.fill(out, [Z.el("strong", "Correct."), " The keystream cancelled out. AES itself was never attacked: the nonce was used twice."]);
    else Z.fill(out, [Z.el("strong", "Not the message."), " XOR the two ciphertexts and the known message, byte by byte."]);
  }

  // 3. A key with only t unknown bits: try them all.
  var brute = null;
  var BLOCK = "Sixteen byte msg";
  function sizeT() { return parseInt(document.getElementById("ab-ksize").value, 10); }
  function newBrute() {
    var t = sizeT(), key = randomBytes(16);
    importKey(key, "AES-CBC").then(function (k) { return ecbBlock(k, ascii(BLOCK)); }).then(function (c) {
      var kh = hex(key), known = kh.slice(0, 32 - t / 4);
      brute = { t: t, known: known, c: c, key: kh };
      Z.fill(document.getElementById("ab-kpuzzle"), [line("Plaintext (16 letters)", BLOCK), line("Ciphertext", c),
        line("Key", known + "?".repeat(t / 4)), Z.el("p", "The last " + t + " bits (" + t / 4 + " hex digits) of the key are unknown.")]);
      var loop = t <= 12 ? ["for i in $(seq 0 " + ((1 << t) - 1) + "); do\n  k=" + known + "$(printf '%0" + t / 4 + "x' $i)\n  c=$(printf '%s' '" + BLOCK + "' | openssl enc -aes-128-ecb -K $k -nopad | od -An -tx1 -v | tr -d ' \\n')\n  [ \"$c\" = " + c + " ] && echo $k && break\ndone"] : [];
      var hint = [Z.el("p", "Check a key with openssl:"), Z.cmd("printf '%s' '" + BLOCK + "' | openssl enc -aes-128-ecb -K " + known + "0".repeat(t / 4) + " -nopad | od -An -tx1 -v | tr -d ' \\n'")];
      if (loop.length) hint.push(Z.el("p", "Or try all " + (1 << t) + " keys (one openssl run each: seconds for 8 bits, a minute or more for 12):"), Z.cmd(loop[0]));
      else hint.push(Z.el("p", "With " + t + " bits a loop of openssl runs is too slow; the browser’s search below, or a program, is the way."));
      Z.fill(document.getElementById("ab-khint"), hint);
      Z.copyButtons();
      document.getElementById("ab-kkey").value = "";
      document.getElementById("ab-kout").textContent = "";
    });
  }
  function checkBrute() {
    var out = document.getElementById("ab-kout");
    if (!brute) { out.textContent = "Make a puzzle first."; return; }
    var k = document.getElementById("ab-kkey").value.trim().toLowerCase().replace(/\s/g, "");
    if (!/^[0-9a-f]{32}$/.test(k)) { out.textContent = "Enter the key as 32 hex digits."; return; }
    if (aesBlockHex(unhex(k), ascii(BLOCK)) === brute.c) Z.fill(out, [Z.el("strong", "Correct."), " This key turns the plaintext into the ciphertext."]);
    else Z.fill(out, [Z.el("strong", "Not the key."), " It encrypts the plaintext to ", Z.code(aesBlockHex(unhex(k), ascii(BLOCK))), "."]);
  }
  function solveBrute() {
    var out = document.getElementById("ab-kout");
    if (!brute) { out.textContent = "Make a puzzle first."; return; }
    var b = brute, t = b.t, n = 1 << t, i = 0, t0 = Date.now();
    if (t > MAX_SOLVE_BITS) { out.textContent = "The browser searches up to " + MAX_SOLVE_BITS + " bits here; each 4 more bits is 16 times the work. A full 128-bit key would take longer than the age of the universe."; return; }
    var base = unhex(b.known + "0".repeat(t / 4)), key = base.slice(), p = words(ascii(BLOCK)), c = words(unhex(b.c)), nb = Math.ceil(t / 8);
    function chunk() {
      var stop = Math.min(n, i + 16384);
      for (; i < stop; i++) {
        for (var j = 0, v = i; j < nb; j++, v >>>= 8) key[15 - j] = base[15 - j] | (v & 255);
        expandKey(key);
        var e = encryptWords(p);
        if (e[0] === c[0] && e[1] === c[1] && e[2] === c[2] && e[3] === c[3]) {
          var kh = hex(key);
          document.getElementById("ab-kkey").value = kh;
          Z.fill(out, ["Found after " + (i + 1) + " of " + n + " keys (" + (Date.now() - t0) + " ms): ", Z.code(kh), "."]);
          return;
        }
      }
      if (i >= n) { out.textContent = "No key found."; return; }
      out.textContent = "Tried " + i + " of " + n + "…";
      setTimeout(chunk, 0);
    }
    chunk();
  }

  // The JavaScript AES must agree with the browser's before the search is trusted.
  var selfTest = randomBytes(16), selfBlock = randomBytes(16);
  importKey(selfTest, "AES-CBC").then(function (k) { return ecbBlock(k, selfBlock); }).then(function (c) {
    if (aesBlockHex(selfTest, selfBlock) !== c) document.getElementById("ab-kout").textContent = "Warning: this page’s AES disagrees with the browser’s.";
  });

  document.getElementById("ab-enew").addEventListener("click", newEcb);
  document.getElementById("ab-echeck").addEventListener("click", checkEcb);
  document.getElementById("ab-rnew").addEventListener("click", newCtr);
  document.getElementById("ab-rcheck").addEventListener("click", checkCtr);
  document.getElementById("ab-ksize").addEventListener("change", newBrute);
  document.getElementById("ab-knew").addEventListener("click", newBrute);
  document.getElementById("ab-kcheck").addEventListener("click", checkBrute);
  document.getElementById("ab-ksolve").addEventListener("click", solveBrute);
  newEcb();
  newCtr();
  newBrute();
})();
