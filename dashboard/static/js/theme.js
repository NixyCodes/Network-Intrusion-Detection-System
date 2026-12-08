// Runs in <head> so the right theme is set before first paint.
(function () {
  var t = null;
  try { t = sessionStorage.getItem("ids-theme"); } catch (e) {}
  if (t !== "light" && t !== "dark") {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", t);
})();
