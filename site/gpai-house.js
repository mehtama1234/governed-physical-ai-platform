/* House-style theme switch for the cockpit, benchmark portal and inspector.
   With no saved choice the page follows the system setting (house-kit/tokens.css).
   The Theme button pins the opposite of what is showing now, and remembers it. */
(function () {
  var KEY = "gpai-theme-v4";
  var root = document.documentElement;
  function systemDark() {
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }
  function showingDark() {
    var t = root.getAttribute("data-theme");
    return t === "dark" || (t !== "light" && systemDark());
  }
  var saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) {}
  if (saved === "light" || saved === "dark") root.setAttribute("data-theme", saved);
  else root.removeAttribute("data-theme");
  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest("#themeToggle") : null;
    if (!btn) return;
    ev.stopImmediatePropagation();
    ev.preventDefault();
    var next = showingDark() ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem(KEY, next); } catch (e) {}
  }, true);
})();
