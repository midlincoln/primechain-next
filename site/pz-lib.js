// Shared helpers for the practice puzzles: small DOM helpers, BigInt arithmetic, random primes, SHA-256.
// Everything runs in the browser; nothing is sent anywhere.
(function () {
  "use strict";

  function el(tag, text) { var e = document.createElement(tag); if (text !== undefined) e.textContent = text; return e; }
  function fill(e, nodes) { e.textContent = ""; nodes.forEach(function (n) { e.appendChild(typeof n === "string" ? document.createTextNode(n) : n); }); }
  function code(t) { return el("code", t); }
  function cmd(text) {  // a copyable command block
    var pre = el("pre"); pre.className = "cmd"; pre.appendChild(code(text)); return pre;
  }
  function copyButtons() { if (window.pcCopyButtons) window.pcCopyButtons(); }

  function mod(x, m) { var r = x % m; return r < 0n ? r + m : r; }
  function gcd(a, b) { if (a < 0n) a = -a; if (b < 0n) b = -b; while (b !== 0n) { var t = a % b; a = b; b = t; } return a; }
  function inv(x, m) {  // extended Euclid; 0n when x has no inverse mod m
    var a = mod(x, m), b = m, u = 1n, v = 0n;
    while (b !== 0n) { var q = a / b, t = a - q * b; a = b; b = t; t = u - q * v; u = v; v = t; }
    return a === 1n ? mod(u, m) : 0n;
  }
  function powmod(b, e, m) {
    var r = 1n; b = mod(b, m);
    while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; }
    return r;
  }
  function bitLength(x) { return x === 0n ? 0 : x.toString(2).length; }

  function randBits(bits) {  // a random number of exactly `bits` bits
    var bytes = new Uint8Array(Math.ceil(bits / 8) + 1), x = 0n;
    crypto.getRandomValues(bytes);
    bytes.forEach(function (b) { x = (x << 8n) | BigInt(b); });
    var top = 1n << BigInt(bits - 1);
    return (x % top) | top;
  }
  function randomBelow(n) {  // in [1, n - 1], n >= 2 (the bias is below 2^-64)
    var bytes = new Uint8Array(Math.ceil(bitLength(n) / 8) + 8), x;
    do {
      crypto.getRandomValues(bytes);
      x = 0n;
      bytes.forEach(function (b) { x = (x << 8n) | BigInt(b); });
      x = x % n;
    } while (x === 0n);
    return x;
  }

  var SMALL = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n];
  function isPrime(n) {  // Miller-Rabin with the first 20 primes as bases (exact below 3.3e24)
    if (n < 2n) return false;
    for (var i = 0; i < SMALL.length; i++) { if (n === SMALL[i]) return true; if (n % SMALL[i] === 0n) return false; }
    var d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    for (i = 0; i < SMALL.length; i++) {
      var x = powmod(SMALL[i], d, n);
      if (x === 1n || x === n - 1n) continue;
      var ok = false;
      for (var r = 1; r < s; r++) { x = x * x % n; if (x === n - 1n) { ok = true; break; } }
      if (!ok) return false;
    }
    return true;
  }
  function randomPrime(bits) {  // top two bits set, so a product of two has exactly 2·bits bits
    for (;;) {
      var x = randBits(bits) | (1n << BigInt(bits - 2)) | 1n;
      if (isPrime(x)) return x;
    }
  }

  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return (b < 16 ? "0" : "") + b.toString(16); }).join(""); }
  function sha256Hex(text) {  // a promise of the hex SHA-256 of the UTF-8 text
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(hex);
  }
  function leadingZeroBits(h) {  // of a hex digest
    var n = 0;
    for (var i = 0; i < h.length; i++) {
      var v = parseInt(h[i], 16);
      if (v === 0) { n += 4; continue; }
      return n + (v < 2 ? 3 : v < 4 ? 2 : v < 8 ? 1 : 0);
    }
    return n;
  }
  function parseWhole(raw) {  // a whole number typed by a person, or null
    raw = String(raw).replace(/[\s,_]/g, "");
    return /^[0-9]+$/.test(raw) ? BigInt(raw) : null;
  }

  window.PZ = {
    el: el, fill: fill, code: code, cmd: cmd, copyButtons: copyButtons,
    mod: mod, gcd: gcd, inv: inv, powmod: powmod, bitLength: bitLength,
    randBits: randBits, randomBelow: randomBelow, isPrime: isPrime, randomPrime: randomPrime,
    sha256Hex: sha256Hex, leadingZeroBits: leadingZeroBits, parseWhole: parseWhole
  };
})();
