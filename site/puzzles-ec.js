// Practice puzzles on small elliptic curves of prime order: find k with kG = P. Made and solved in the
// browser (baby-step giant-step); nothing is sent anywhere. Curves: EC_PRACTICE (made with PARI/GP).
(function () {
  "use strict";
  var MAX_SOLVE_BITS = 36;
  var cur = null;  // {c: curve, p, a, n, G, P, k}

  function el(tag, text) { var e = document.createElement(tag); if (text !== undefined) e.textContent = text; return e; }
  function fill(e, nodes) { e.textContent = ""; nodes.forEach(function (n) { e.appendChild(typeof n === "string" ? document.createTextNode(n) : n); }); }
  function code(t) { return el("code", t); }

  function mod(x, m) { var r = x % m; return r < 0n ? r + m : r; }
  function inv(x, m) {  // extended Euclid
    var a = mod(x, m), b = m, u = 1n, v = 0n;
    while (b !== 0n) { var q = a / b, t = a - q * b; a = b; b = t; t = u - q * v; u = v; v = t; }
    return mod(u, m);
  }
  // Points are [x, y] or null (the point at infinity O).
  function add(P, Q, p, a) {
    if (P === null) return Q;
    if (Q === null) return P;
    var s;
    if (P[0] === Q[0]) {
      if (mod(P[1] + Q[1], p) === 0n) return null;
      s = mod((3n * P[0] * P[0] + a) * inv(2n * P[1], p), p);
    } else {
      s = mod((Q[1] - P[1]) * inv(Q[0] - P[0], p), p);
    }
    var x = mod(s * s - P[0] - Q[0], p);
    return [x, mod(s * (P[0] - x) - P[1], p)];
  }
  function mul(k, P, p, a) {
    var R = null, A = P;
    while (k > 0n) { if (k & 1n) R = add(R, A, p, a); A = add(A, A, p, a); k >>= 1n; }
    return R;
  }
  function neg(P, p) { return P === null ? null : [P[0], mod(-P[1], p)]; }
  function key(P) { return P === null ? "O" : P[0] + "," + P[1]; }
  function show(P) { return P === null ? "O" : "(" + P[0] + ", " + P[1] + ")"; }

  function randomBelow(n) {  // uniform in [1, n - 1]
    var bytes = new Uint8Array(16), x;
    do {
      crypto.getRandomValues(bytes);
      x = 0n;
      bytes.forEach(function (b) { x = (x << 8n) | BigInt(b); });
      x = x % n;
    } while (x === 0n);
    return x;
  }

  function newPuzzle() {
    var c = EC_PRACTICE[parseInt(document.getElementById("ec-size").value, 10)];
    var p = BigInt(c.p), a = BigInt(c.a), n = BigInt(c.n), G = [BigInt(c.gx), BigInt(c.gy)];
    var k = randomBelow(n);
    cur = { c: c, p: p, a: a, n: n, G: G, k: k, P: mul(k, G, p, a) };
    var box = document.getElementById("ec-puzzle");
    var pre = el("pre"); pre.className = "cmd";
    pre.appendChild(code("E = ellinit([" + c.a + ", " + c.b + "], " + c.p + ");\nG = [" + c.gx + ", " + c.gy + "];\nP = [" + cur.P[0] + ", " + cur.P[1] + "];\nk = elllog(E, P, G)"));
    var p1 = el("p"), p2 = el("p");
    fill(p1, ["Curve y² = x³ + " + c.a + "·x + " + c.b + " mod p, p = ", code(c.p), " (" + c.bits + " bits); G has prime order n = ", code(c.n), "."]);
    fill(p2, ["G = ", code(show(G)), ", P = ", code(show(cur.P)), ". Find k with kG = P. In PARI/GP (gp -q):"]);
    fill(box, [p1, p2, pre]);
    if (window.pcCopyButtons) window.pcCopyButtons();
    document.getElementById("ec-k").value = "";
    document.getElementById("ec-out").textContent = "";
  }

  function check() {
    var out = document.getElementById("ec-out");
    if (!cur) { out.textContent = "Make a puzzle first."; return; }
    var raw = document.getElementById("ec-k").value.replace(/[\s,_]/g, "");
    if (!/^[0-9]+$/.test(raw)) { out.textContent = "Enter k as a whole number."; return; }
    var Q = mul(BigInt(raw) % cur.n, cur.G, cur.p, cur.a);
    if (key(Q) === key(cur.P)) fill(out, [el("strong", "Correct."), " kG = P."]);
    else fill(out, [el("strong", "Not a solution."), " kG = ", code(show(Q)), "."]);
  }

  // Baby-step giant-step: k = i·m + j; store jG for j < m, then step P − i·mG until it matches.
  function solve() {
    var out = document.getElementById("ec-out");
    if (!cur) { out.textContent = "Make a puzzle first."; return; }
    if (cur.c.bits > MAX_SOLVE_BITS) {
      out.textContent = "At " + cur.c.bits + " bits the browser would need too much memory; use PARI/GP (the commands above).";
      return;
    }
    out.textContent = "Working…";
    setTimeout(function () {
      var t0 = performance.now(), p = cur.p, a = cur.a, n = cur.n;
      var m = 1n; while (m * m < n) m++;
      var table = new Map(), R = null;
      for (var j = 0n; j < m; j++) { if (!table.has(key(R))) table.set(key(R), j); R = add(R, cur.G, p, a); }
      var step = neg(mul(m, cur.G, p, a), p), S = cur.P, found = null, i = 0n;
      for (; i < m; i++) {
        var hit = table.get(key(S));
        if (hit !== undefined) { found = mod(i * m + hit, n); break; }
        S = add(S, step, p, a);
      }
      var ms = Math.round(performance.now() - t0);
      if (found === null) { out.textContent = "Not found (this should not happen)."; return; }
      document.getElementById("ec-k").value = found.toString();
      fill(out, [el("strong", "k = " + found), ". Baby-step giant-step stored " + m + " points and took " + (i + 1n) +
                 " giant steps, in " + (ms / 1000).toFixed(2) + " s. Four more bits double the work."]);
    }, 30);
  }

  document.getElementById("ec-new").addEventListener("click", newPuzzle);
  document.getElementById("ec-size").addEventListener("change", newPuzzle);
  document.getElementById("ec-check").addEventListener("click", check);
  document.getElementById("ec-solve").addEventListener("click", solve);
  document.getElementById("ec-k").addEventListener("keydown", function (e) { if (e.key === "Enter") check(); });
  newPuzzle();

  // ---- the on-chain curve puzzles, from /puzzles.json (kind "ec-discrete-log"); names from EC_TEXTS
  var chain = [];
  function rung(z) { var t = EC_TEXTS[z.explanation]; return t ? t.n : 99; }
  function title(z) { var t = EC_TEXTS[z.explanation]; return t ? "Curve puzzle " + t.n : "Curve puzzle " + z.id.slice(0, 12); }
  function prize(s) { return s.replace(/\.?0+$/, "") + " P"; }
  function showChain(d) {
    chain = d.puzzles.filter(function (z) { return z.check === "ec-discrete-log"; }).sort(function (a, b) { return rung(a) - rung(b); });
    var live = document.getElementById("ec-live"), box = document.getElementById("ec-onchain");
    if (!chain.length) { live.textContent = "No curve puzzles are open yet (" + d.network + ", block " + d.height + ")."; return; }
    var open = chain.filter(function (z) { return z.status === "open"; }).length;
    live.textContent = "Live from " + d.network + ": block " + d.height + (d.updated ? ", checked " + d.updated.replace("T", " ").replace("Z", " UTC") : "") +
                       ". " + chain.length + " curve puzzle(s), " + open + " open.";
    box.textContent = "";
    var table = el("table"), head = el("tr");
    ["Puzzle", "Order n", "Prize", "Status", "Winner"].forEach(function (h) { head.appendChild(el("th", h)); });
    table.appendChild(head);
    chain.forEach(function (z) {
      var tr = el("tr"), a = el("a", title(z)); a.href = "#ec-" + rung(z);
      [a, el("span", z.bits + " bits"), el("span", prize(z.prize)), el("span", z.status), z.winner ? code(z.winner.slice(0, 14) + "…") : el("span", "none yet")]
        .forEach(function (n) { var td = el("td"); td.appendChild(n); tr.appendChild(td); });
      table.appendChild(tr);
    });
    var wrap = el("div"); wrap.style.overflowX = "auto"; wrap.appendChild(table); box.appendChild(wrap);
    chain.forEach(function (z) {
      var h = el("h3", title(z) + ": " + z.bits + " bits, " + prize(z.prize)); h.id = "ec-" + rung(z);
      box.appendChild(h);
      var st = el("p");
      fill(st, [el("strong", z.status), z.status === "solved" ? ": won at block " + z.settled + " by " : " since block " + z.opened + (z.open_commits ? ", " + z.open_commits + " commit(s) waiting" : "") + ".",
                z.winner ? code(z.winner) : "", z.answer ? ", k = " : "", z.answer ? code(z.answer) : ""]);
      box.appendChild(st);
      var pre = el("pre"); pre.className = "cmd";
      pre.appendChild(code("E = ellinit([" + z.a + ", " + z.b + "], " + z.p + ");\nG = [" + z.gx + ", " + z.gy + "];\nP = [" + z.px + ", " + z.py + "];\nk = elllog(E, P, G)"));
      var lead = el("p"); fill(lead, ["Puzzle ID ", code(z.id), ". The values, as PARI/GP commands:"]);
      box.appendChild(lead); box.appendChild(pre);
      var t = EC_TEXTS[z.explanation];
      if (t) {
        var det = el("details"), sum = el("summary", "The puzzle text (its SHA3-256 is on chain)"), tx = el("pre", t.text);
        det.appendChild(sum); det.appendChild(tx); box.appendChild(det);
      }
    });
    var sel = document.getElementById("eck-pz"), keep = sel.value;
    sel.textContent = "";
    chain.forEach(function (z) { var o = el("option", title(z) + " (" + z.bits + " bits, " + z.status + ")"); o.value = z.id; sel.appendChild(o); });
    if (keep) sel.value = keep;
    if (window.pcCopyButtons) window.pcCopyButtons();
  }
  function checkChain() {
    var out = document.getElementById("eck-out");
    var z = chain.filter(function (q) { return q.id === document.getElementById("eck-pz").value; })[0];
    if (!z) { out.textContent = "No curve puzzle loaded yet."; return; }
    var raw = document.getElementById("eck-k").value.replace(/[\s,_]/g, "");
    if (!/^[0-9]+$/.test(raw)) { out.textContent = "Enter k as a whole number, digits only."; return; }
    var k = BigInt(raw), n = BigInt(z.n), p = BigInt(z.p), a = BigInt(z.a);
    if (k >= n) { out.textContent = "k must be below n, the order of G."; return; }
    var Q = mul(k, [BigInt(z.gx), BigInt(z.gy)], p, a);
    if (key(Q) !== z.px + "," + z.py) { fill(out, [el("strong", "Not a solution."), " kG = ", code(show(Q)), ", not P."]); return; }
    if (z.status !== "open") { fill(out, [el("strong", "Correct."), " kG = P. This puzzle is already " + z.status + "."]); return; }
    var pre = el("pre"); pre.className = "cmd";
    pre.appendChild(code("Z=" + z.id + "\nX=" + k.toString() + "\nprimechain-next-wallet puzzle-solve --puzzle $Z --answer $X"));
    var how = el("p"), lk = el("a", "Get started on Linux"); lk.href = "wallet-linux.html#settings";
    fill(how, ["Paste these three lines into your terminal (the settings from ", lk, " are needed). The wallet asks ", code("send? [y/N]"), ": type y. The earliest commit wins."]);
    fill(out, [el("strong", "Correct."), " kG = P, and the puzzle is open. To claim the prize:", pre, how]);
    if (window.pcCopyButtons) window.pcCopyButtons();
  }
  function loadChain() {
    fetch("/puzzles.json", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.puzzles) showChain(d); }).catch(function () {});
  }
  document.getElementById("eck-go").addEventListener("click", checkChain);
  document.getElementById("eck-k").addEventListener("keydown", function (e) { if (e.key === "Enter") checkChain(); });
  loadChain();
  setInterval(loadChain, 60000);
})();
