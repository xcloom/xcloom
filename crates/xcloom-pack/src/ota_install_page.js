(function(){
  var cfg = JSON.parse(document.getElementById("cfg").textContent);
  var panel = document.getElementById("panel");
  var link = document.getElementById("install");
  // iPadOS Safari sends a Mac User-Agent by default, so the server picks the desktop layout.
  // A Mac has no multi-touch screen; an iPad does. Switch back to the install button there.
  if (cfg.client === "other_device" && link && /Macintosh/.test(navigator.userAgent) &&
      navigator.maxTouchPoints > 1) {
    panel.hidden = true;
    link.hidden = false;
    var steps = document.getElementById("steps");
    if (steps) steps.hidden = false;
  }
  var btn = document.getElementById("copy-link");
  var field = document.getElementById("link-field");
  var status = document.getElementById("copy-status");
  function fallback(){
    field.hidden = false;
    field.focus();
    field.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    status.textContent = ok ? cfg.copied : cfg.copyFailed;
  }
  btn.addEventListener("click", function(){
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(cfg.url).then(function(){ status.textContent = cfg.copied; }, fallback);
    } else {
      fallback();
    }
  });
  if (link) {
    link.addEventListener("click", function(){
      if (!link.hasAttribute("href")) return;
      document.getElementById("install-status").textContent = cfg.started;
    });
  }
  if (cfg.expiresAtMs) {
    var date = document.getElementById("expires-date");
    if (date && window.Intl) {
      try {
        date.textContent = new Date(cfg.expiresAtMs).toLocaleDateString(cfg.lang, { month: "short", day: "numeric" });
      } catch (e) {}
    }
    var flip = function(){
      if (Date.now() < cfg.expiresAtMs) return false;
      var el = document.getElementById("expires");
      if (el) el.textContent = cfg.expired;
      if (link) {
        link.setAttribute("aria-disabled", "true");
        link.removeAttribute("href");
      }
      return true;
    };
    if (!flip()) { var t = setInterval(function(){ if (flip()) clearInterval(t); }, 30000); }
  }
})();
