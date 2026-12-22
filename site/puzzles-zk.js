// Practice for the zero-knowledge page: be the verifier of Schnorr's protocol with one-bit challenges,
// be the prover and the simulator, and check a round of 3-colouring with SHA-256 commitments.
// Group: ZK_GROUP (p = 2q + 1, g = 4 of prime order q). Graph: ZK_GRAPH (edges, a valid colouring).
(function () {
  "use strict";
  var Z = window.PZ;
  var p = BigInt(ZK_GROUP.p), q = BigInt(ZK_GROUP.q), g = BigInt(ZK_GROUP.g);
  var EDGES = ZK_GRAPH.edges, COL = ZK_GRAPH.col, NAMES = ["red", "green", "blue"];

  function ri(k) {  // a uniform random integer in [0, k), k < 2^32
    var a = new Uint32Array(1), lim = Math.floor(4294967296 / k) * k;
    do crypto.getRandomValues(a); while (a[0] >= lim);
    return a[0] % k;
  }
  function val(id, dflt) { return document.getElementById(id).value || dflt; }
  function line(label, value) { var d = Z.el("p"); Z.fill(d, [label + " = ", Z.code(String(value))]); return d; }
  function passes(s, R, h, c) { return Z.powmod(g, s, p) === R * Z.powmod(h, c, p) % p; }
  function checkCmd(h, R, c, s) {
    return "p = " + p + "; g = " + g + ";\nh = " + h + ";\nR = " + R + ";\nc = " + c + "; s = " + s + ";\nMod(g, p)^s == Mod(R, p) * Mod(h, p)^c";
  }

  // 1. Be the verifier: one-bit challenges against an honest prover or a cheater.
  var V = null;
  function newProver() {
    var mode = val("zk-v-mode", "honest"), cheat = mode === "cheat" || (mode === "secret" && ri(2) === 1);
    var x = Z.randomBelow(q);
    V = { h: Z.powmod(g, x, p), x: cheat ? null : x, cheat: cheat, mode: mode, passed: 0, failed: 0, round: null };
    Z.fill(document.getElementById("zk-v-key"), [line("Prover’s public key h", V.h)]);
    document.getElementById("zk-v-out").textContent = "";
    document.getElementById("zk-v-hint").textContent = "";
    commitRound();
    score();
  }
  function commitRound() {  // the prover's first move
    var k = Z.randomBelow(q), R = Z.powmod(g, k, p), guess = null;
    if (V.cheat) { guess = ri(2); if (guess === 1) R = R * Z.inv(V.h, p) % p; }  // ready for c = guess only
    V.round = { k: k, R: R, guess: guess };
    Z.fill(document.getElementById("zk-v-R"), [line("Round " + (V.passed + V.failed + 1) + ": the prover sends R", R)]);
  }
  function respond(c) {  // the prover's answer to the challenge c (0 or 1)
    var r = V.round;
    if (!V.cheat) return Z.mod(r.k + BigInt(c) * V.x, q);
    return c === r.guess ? r.k : Z.randomBelow(q);  // without x, a wrong guess leaves nothing better than a random s
  }
  function challenge(c) {
    if (!V) newProver();
    var r = V.round, s = respond(c), good = passes(s, r.R, V.h, BigInt(c)), n = V.passed + V.failed + 1;
    if (good) V.passed++; else V.failed++;
    Z.fill(document.getElementById("zk-v-out"), [Z.el("p", "Round " + n + ": you sent c = " + c + "; the prover answered"), line("s", s),
      Z.el("p", good ? "g^s = R·h^c: passed." : "g^s ≠ R·h^c: failed. The prover could not answer this challenge.")]);
    Z.fill(document.getElementById("zk-v-hint"), [Z.cmd(checkCmd(V.h, r.R, c, s))]);
    Z.copyButtons();
    commitRound();
    score();
  }
  function score() {
    var n = V.passed + V.failed, t = n + " round" + (n === 1 ? "" : "s") + ": " + V.passed + " passed, " + V.failed + " failed. ";
    if (V.failed > 0) t += "An honest prover never fails, so this prover does not know x.";
    else if (n > 0) t += "A prover without x would pass all " + n + " with chance 1 in 2^" + n + (n <= 30 ? " = " + Math.pow(2, n) : "") + ".";
    document.getElementById("zk-v-score").textContent = t;
  }
  function auto() {
    if (!V) newProver();
    for (var i = 0; i < 20; i++) challenge(ri(2));
  }
  function reveal() {
    if (!V) return;
    document.getElementById("zk-v-out").textContent = "This prover " + (V.cheat ? "was a cheater: it never knew x." : "was honest: it knows x.") + (V.mode === "secret" ? "" : " (You chose it.)");
  }

  // 2a. Be the prover: s = k + c·x mod q.
  var P = null;
  function newProve() {
    var x = Z.randomBelow(q), k = Z.randomBelow(q), c = Z.randomBelow(q);
    P = { h: Z.powmod(g, x, p), R: Z.powmod(g, k, p), c: c };
    Z.fill(document.getElementById("zk-p-puzzle"), [line("Your secret x", x), line("Your public key h", P.h), line("Your random k", k), line("You sent R", P.R), line("The challenge c", c)]);
    Z.fill(document.getElementById("zk-p-hint"), [Z.cmd("q = " + q + ";\nx = " + x + ";\nk = " + k + ";\nc = " + c + ";\nlift(Mod(k + c * x, q))")]);
    Z.copyButtons();
    document.getElementById("zk-p-s").value = "";
    document.getElementById("zk-p-out").textContent = "";
  }
  function checkProve() {
    var out = document.getElementById("zk-p-out"), s = Z.parseWhole(document.getElementById("zk-p-s").value);
    if (!P) { out.textContent = "Make a round first."; return; }
    if (s === null) { out.textContent = "Enter s as a whole number."; return; }
    if (passes(s, P.R, P.h, P.c)) Z.fill(out, [Z.el("strong", "Accepted."), " g^s = R·h^c. Seen alone, s is a random number: k hides x."]);
    else Z.fill(out, [Z.el("strong", "Rejected."), " g^s is not R·h^c. Compute s = k + c·x mod q."]);
  }

  // 2b. Be the simulator: c is known first, so pick s and set R = g^s · h^(−c).
  var M = null;
  function newSim() {
    M = { h: Z.powmod(g, Z.randomBelow(q), p), c: Z.randomBelow(q) };
    Z.fill(document.getElementById("zk-m-puzzle"), [line("Public key h (x unknown)", M.h), line("The challenge c, told in advance", M.c)]);
    Z.fill(document.getElementById("zk-m-hint"), [Z.cmd("p = " + p + "; g = " + g + ";\nh = " + M.h + ";\nc = " + M.c + ";\ns = 12345;\nR = lift(Mod(g, p)^s * Mod(h, p)^(-c))")]);
    Z.copyButtons();
    document.getElementById("zk-m-R").value = "";
    document.getElementById("zk-m-s").value = "";
    document.getElementById("zk-m-out").textContent = "";
  }
  function checkSim() {
    var out = document.getElementById("zk-m-out");
    if (!M) { out.textContent = "Make a key first."; return; }
    var R = Z.parseWhole(document.getElementById("zk-m-R").value), s = Z.parseWhole(document.getElementById("zk-m-s").value);
    if (R === null || s === null) { out.textContent = "Enter R and s as whole numbers."; return; }
    if (R <= 0n || R >= p) { out.textContent = "R must be between 1 and p − 1."; return; }
    if (passes(s, R, M.h, M.c)) Z.fill(out, [Z.el("strong", "It passes."), " A valid conversation, made without x. That is why a transcript proves nothing to a third party, and why the verifier must choose c only after it has seen R."]);
    else Z.fill(out, [Z.el("strong", "It does not pass."), " g^s is not R·h^c."]);
  }

  // 3. 3-colouring: shuffle the colours, commit to every vertex with SHA-256("salt:colour"), open one edge.
  var G = null;
  function salt() { var b = new Uint8Array(16); crypto.getRandomValues(b); return Array.prototype.map.call(b, function (x) { return (x < 16 ? "0" : "") + x.toString(16); }).join(""); }
  function colouring(cheat) { var c = COL.slice(); if (cheat) c[0] = c[1]; return c; }
  function badEdges(c) { return EDGES.filter(function (e) { return c[e[0]] === c[e[1]]; }).length; }
  function makeRound(cheat) {  // a promise of {openings, commits}
    var perm = [0, 1, 2];
    for (var i = 2; i > 0; i--) { var j = ri(i + 1), t = perm[i]; perm[i] = perm[j]; perm[j] = t; }
    var openings = colouring(cheat).map(function (c) { return salt() + ":" + NAMES[perm[c]]; });
    return Promise.all(openings.map(Z.sha256Hex)).then(function (hs) { return { openings: openings, commits: hs }; });
  }
  function newRound() {
    var cheat = val("zk-g-mode", "honest") === "cheat";
    return makeRound(cheat).then(function (r) {
      G = { cheat: cheat, openings: r.openings, commits: r.commits, opened: false };
      Z.fill(document.getElementById("zk-g-commit"), r.commits.map(function (h, v) { return line("Vertex " + v, h); }));
      document.getElementById("zk-g-out").textContent = "";
      document.getElementById("zk-g-cmd").textContent = "";
    });
  }
  function openEdge() {
    var out = document.getElementById("zk-g-out");
    if (!G) { out.textContent = "Make a round first."; return; }
    if (G.opened) { out.textContent = "This round is already opened. Opening a second edge of the same round would start to reveal the colouring; start a new round."; return; }
    var e = EDGES[parseInt(val("zk-g-edge", "0"), 10)], a = G.openings[e[0]], b = G.openings[e[1]];
    G.opened = true;
    Promise.all([Z.sha256Hex(a), Z.sha256Hex(b)]).then(function (h) {
      var okA = h[0] === G.commits[e[0]], okB = h[1] === G.commits[e[1]], ca = a.split(":")[1], cb = b.split(":")[1];
      var verdict = !(okA && okB) ? "A hash does not match its commitment: reject." :
        ca !== cb ? "The hashes match and the colours differ: this round passes. The other 8 vertices stay hidden, and the next round shuffles the colours again." :
          "Caught: both ends are " + ca + ". This prover has no proper colouring.";
      Z.fill(out, [line("Vertex " + e[0] + " opens as", a), line("Vertex " + e[1] + " opens as", b), Z.el("p", verdict)]);
      Z.fill(document.getElementById("zk-g-cmd"), [Z.cmd("printf '%s' '" + a + "' | sha256sum\nprintf '%s' '" + b + "' | sha256sum")]);
      Z.copyButtons();
    });
  }
  function manyRounds() {
    var out = document.getElementById("zk-g-many-out"), cheat = val("zk-g-mode", "honest") === "cheat", jobs = [];
    for (var i = 0; i < 100; i++) jobs.push(makeRound(cheat));
    out.textContent = "Running…";
    return Promise.all(jobs).then(function (rounds) {
      var caught = 0;
      return Promise.all(rounds.map(function (r) {
        var e = EDGES[ri(EDGES.length)];
        return Promise.all([Z.sha256Hex(r.openings[e[0]]), Z.sha256Hex(r.openings[e[1]])]).then(function (h) {
          var fine = h[0] === r.commits[e[0]] && h[1] === r.commits[e[1]] && r.openings[e[0]].split(":")[1] !== r.openings[e[1]].split(":")[1];
          if (!fine) caught++;
        });
      })).then(function () {
        var bad = badEdges(colouring(cheat));
        var t = "Caught in " + caught + " of 100 rounds. ";
        if (!cheat) t += "An honest prover is never caught.";
        else t += "This cheater has " + bad + " bad edge" + (bad === 1 ? "" : "s") + " of " + EDGES.length + ", so each round catches it with chance " + bad + "/" + EDGES.length + ", and it survives 100 rounds with chance (1 − " + bad + "/" + EDGES.length + ")^100 ≈ " + Math.pow(1 - bad / EDGES.length, 100).toExponential(1) + ".";
        out.textContent = t;
      });
    });
  }

  document.getElementById("zk-v-new").addEventListener("click", newProver);
  document.getElementById("zk-v-mode").addEventListener("change", newProver);
  document.getElementById("zk-v-c0").addEventListener("click", function () { challenge(0); });
  document.getElementById("zk-v-c1").addEventListener("click", function () { challenge(1); });
  document.getElementById("zk-v-auto").addEventListener("click", auto);
  document.getElementById("zk-v-reveal").addEventListener("click", reveal);
  document.getElementById("zk-p-new").addEventListener("click", newProve);
  document.getElementById("zk-p-check").addEventListener("click", checkProve);
  document.getElementById("zk-m-new").addEventListener("click", newSim);
  document.getElementById("zk-m-check").addEventListener("click", checkSim);
  document.getElementById("zk-g-new").addEventListener("click", newRound);
  document.getElementById("zk-g-mode").addEventListener("change", newRound);
  document.getElementById("zk-g-open").addEventListener("click", openEdge);
  document.getElementById("zk-g-many").addEventListener("click", manyRounds);
  newProver();
  newProve();
  newSim();
  newRound();
})();
