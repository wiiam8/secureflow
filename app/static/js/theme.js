/* Loaded in <head>, before first paint: applies the saved/system theme with no flash. */
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  var t = null;
  try { t = localStorage.getItem("sf-theme"); } catch (e) { /* storage blocked: fall back to system */ }
  if (t !== "light" && t !== "dark") {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  root.setAttribute("data-bs-theme", t);
  window.SFTheme = {
    get: function () { return root.getAttribute("data-bs-theme"); },
    set: function (v) {
      root.setAttribute("data-bs-theme", v);
      try { localStorage.setItem("sf-theme", v); } catch (e) { /* ignore */ }
      window.dispatchEvent(new Event("sf-theme"));
    }
  };
})();
