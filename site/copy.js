// A "Copy" button on every command block (pre.cmd), also on blocks added later (the puzzles page checker).
(function () {
  "use strict";
  function add(pre) {
    if (pre.querySelector("button.copy")) return;
    var b = document.createElement("button");
    b.type = "button"; b.className = "copy"; b.textContent = "Copy";
    b.addEventListener("click", function () {
      var text = pre.querySelector("code").textContent;
      function done(ok) { b.textContent = ok ? "Copied" : "Select and copy"; setTimeout(function () { b.textContent = "Copy"; }, 1500); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
      else done(false);
    });
    pre.appendChild(b);
  }
  window.pcCopyButtons = function () { document.querySelectorAll("pre.cmd").forEach(add); };
  window.pcCopyButtons();
})();
