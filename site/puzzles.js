// The puzzles page: live status from /puzzles.json (written from the chain about once a minute), an answer
// checker and an address lookup. Everything runs in the browser; nothing is sent anywhere. Without
// /puzzles.json the page keeps the values built into it (PZ_BUILT).
(function () {
  "use strict";
  var current = PZ_BUILT;

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }
  function code(text) { return el("code", text); }
  function link(href, text) { var a = el("a", text); a.href = href; return a; }
  function fill(e, nodes) {
    e.textContent = "";
    nodes.forEach(function (n) { e.appendChild(typeof n === "string" ? document.createTextNode(n) : n); });
  }
  function set(pid, field, nodes) {
    document.querySelectorAll('[data-pz="' + pid + '"][data-f="' + field + '"]').forEach(function (e) { fill(e, nodes); });
  }
  function prize(s) { return s.replace(/\.?0+$/, "") + " P"; }
  function name(z) { return PZ_NUM[z.id] ? "Puzzle " + PZ_NUM[z.id] : "New puzzle " + z.id.slice(0, 12); }
  function byNumber(a, b) { return (PZ_NUM[a.id] || 1e9) - (PZ_NUM[b.id] || 1e9) || a.opened - b.opened; }

  function show(d) {
    current = d;
    var all = document.getElementById("pz-all");
    if (all) {  // every puzzle on chain, both kinds
      var ao = 0, adl = 0, aec = 0, aw = 0, as = 0;
      d.puzzles.forEach(function (z) {
        if (z.status === "solved") as++;
        if (z.status !== "open") return;
        ao++; aw += parseFloat(z.vault);
        if (z.check === "discrete-log") adl++; else if (z.check === "ec-discrete-log") aec++;
      });
      fill(all, [el("strong", ao + " puzzles open on chain"), " (" + adl + " discrete log, " + aec + " elliptic curve), " +
                 aw.toFixed(0) + " P in open prizes; " + as + " solved of " + d.puzzles.length + "."]);
    }
    var open = 0, waiting = 0, total = 0, kinds = 0;
    d.puzzles.forEach(function (z) {
      if (z.check !== "discrete-log") return;  // curve puzzles are counted on the elliptic curves page
      kinds++;
      if (z.status === "open") { open++; waiting += z.open_commits; total += parseFloat(z.vault); }
      var st = z.status === "solved"
        ? [el("strong", "solved"), ": opened at block " + z.opened + ", won at block " + z.settled]
        : [el("strong", z.status), " since block " + z.opened +
           (z.open_commits ? ", " + z.open_commits + " commit(s) waiting" : "") +
           (z.first_valid ? ", first valid reveal at block " + z.first_valid : "")];
      set(z.id, "status", st);
      set(z.id, "short", [z.status + (z.open_commits && z.status === "open" ? " (" + z.open_commits + " commit)" : "")]);
      set(z.id, "winner", z.winner ? [code(z.winner)] : ["none yet"]);
      set(z.id, "who", z.winner ? [code(z.winner.slice(0, 14) + "…")] : ["none yet"]);
      set(z.id, "answer", z.answer ? ["x = ", code(z.answer)] : ["not revealed yet"]);
    });
    var side = document.getElementById("pz-side");
    if (side) side.textContent = open + " open";
    var live = document.getElementById("pz-live");
    if (live && d.updated) {
      var t = "Live from " + d.network + ": block " + d.height;
      if (d.chain && d.chain.blocks_last_hour !== undefined) t += " (" + d.chain.blocks_last_hour + " blocks in the last hour)";
      t += ", checked " + d.updated.replace("T", " ").replace("Z", " UTC") + ". Discrete log puzzles: " + open + " open, " +
           (kinds - open) + " closed; " + total.toFixed(0) + " P waiting in their open prizes";
      if (waiting) t += "; " + waiting + " commit(s) waiting for a reveal";
      live.textContent = t + ".";
    }
    var news = d.puzzles.filter(function (z) { return !PZ_NUM[z.id] && z.check === "discrete-log"; });
    var list = document.getElementById("pz-new");
    if (news.length && !list) {
      list = el("ul"); list.id = "pz-new";
      live.parentNode.insertBefore(list, live.nextSibling);
    }
    if (list) {
      list.textContent = "";
      news.sort(byNumber).forEach(function (z) {
        var li = el("li");
        fill(li, [el("strong", name(z)), ": " + z.status + ", " + z.bits + " bits, prize " + prize(z.prize) + ". p = ",
                  code(z.p), ", g = ", code(z.g), ", h = ", code(z.h)]);
        list.appendChild(li);
      });
    }
    fillChecker();
  }

  function load() {
    fetch("/puzzles.json", { cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.puzzles) show(d); })
      .catch(function () {});
  }

  // ---- the answer checker: g^x mod p == h, with BigInt
  function powMod(b, e, m) {
    var r = 1n;
    b %= m;
    while (e > 0n) {
      if (e & 1n) r = r * b % m;
      b = b * b % m;
      e >>= 1n;
    }
    return r;
  }
  function fillChecker() {
    var sel = document.getElementById("ck-pz");
    if (!sel) return;
    var keep = sel.value, have = {};
    Array.prototype.forEach.call(sel.options, function (o) { have[o.value] = true; });
    current.puzzles.slice().sort(byNumber).forEach(function (z) {
      if (z.check !== "discrete-log") return;  // curve puzzles: on the elliptic curves page
      if (!have[z.id]) { var o = el("option", name(z) + " (" + z.bits + " bits)"); o.value = z.id; sel.appendChild(o); }
    });
    if (keep) sel.value = keep;
  }
  function check() {
    var out = document.getElementById("ck-out");
    var pid = document.getElementById("ck-pz").value;
    var raw = document.getElementById("ck-x").value.replace(/[\s,_]/g, "");
    var z = current.puzzles.filter(function (q) { return q.id === pid; })[0];
    if (!z) { out.textContent = "That puzzle is not in the data."; return; }
    if (!/^[0-9]+$/.test(raw)) { out.textContent = "Enter x as a whole number, digits only."; return; }
    var p = BigInt(z.p), x = BigInt(raw);
    if (x >= p - 1n) { out.textContent = "x must be below p − 1; the chain accepts only 0 ≤ x < p − 1."; return; }
    var y = powMod(BigInt(z.g), x, p);
    if (y === BigInt(z.h)) {
      if (z.status !== "open") {
        fill(out, [el("strong", "Correct."), " g^x mod p is h. This puzzle is already " + z.status + "."]);
        return;
      }
      var pre = el("pre", undefined, "cmd");
      pre.appendChild(code("Z=" + z.id + "\nX=" + x.toString() + "\nprimechain-next-wallet puzzle-solve --puzzle $Z --answer $X"));
      var how = el("p");
      fill(how, ["Paste these three lines into your terminal (the settings from ", link("wallet-linux.html#settings", "Get started on Linux"),
                 " are needed). The wallet asks ", code("send? [y/N]"), ": type y. Be quick: the earliest commit wins."]);
      fill(out, [el("strong", "Correct."), " g^x mod p is h, and the puzzle is open. To claim the prize:", pre, how]);
      if (window.pcCopyButtons) window.pcCopyButtons();
    } else {
      fill(out, [el("strong", "Not a solution."), " g^x mod p is ", code(y.toString()), ", not h."]);
    }
  }

  // ---- address lookup: the puzzles an address has won
  function lookup() {
    var out = document.getElementById("ad-out");
    var a = document.getElementById("ad-a").value.trim().toLowerCase();
    if (!/^(pcpq1|pchy2)_[0-9a-f]{40}$/.test(a)) {
      out.textContent = "An address looks like pcpq1_ or pchy2_ followed by 40 hex digits.";
      return;
    }
    var earlier = (typeof PZ_EARLIER === "undefined") ? [] : PZ_EARLIER.puzzles;
    var won = current.puzzles.concat(earlier.filter(function (z) { return !current.puzzles.some(function (q) { return q.id === z.id; }); }))
      .filter(function (z) { return z.winner === a; }).sort(byNumber);
    if (!won.length) {
      out.textContent = "This address has not won a puzzle on " + current.network + " (data at block " + current.height + ")" +
        (earlier.length ? " or " + PZ_EARLIER.network : "") + ".";
      return;
    }
    var sum = 0, ul = el("ul");
    won.forEach(function (z) {
      sum += parseFloat(z.prize);
      var li = el("li");
      fill(li, [link(PZ_NUM[z.id] ? "#puzzle-" + PZ_NUM[z.id] : "#ladder", name(z)), " (" + z.bits + " bits): prize " + prize(z.prize) + ", won at block " + z.settled + ", x = ", code(z.answer)]);
      ul.appendChild(li);
    });
    fill(out, [el("p", won.length + " puzzle(s) won, " + sum.toFixed(6).replace(/\.?0+$/, "") + " P in prizes:"), ul]);
  }

  document.getElementById("ck-go").addEventListener("click", check);
  document.getElementById("ck-x").addEventListener("keydown", function (e) { if (e.key === "Enter") check(); });
  document.getElementById("ad-go").addEventListener("click", lookup);
  document.getElementById("ad-a").addEventListener("keydown", function (e) { if (e.key === "Enter") lookup(); });
  show(current);
  load();
  setInterval(load, 60000);
})();
