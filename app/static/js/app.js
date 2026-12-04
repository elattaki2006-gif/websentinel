// WebSentinel - JS de l'interface
// Pas de script inline dans les templates a cause de la CSP (script-src 'self')

(function () {
  "use strict";

  var STATUS_LABELS = {
    pending: "En attente",
    running: "En cours",
    done: "Terminé",
    skipped: "Ignoré",
    error: "Erreur"
  };

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  // les largeurs des barres sont dans data-width (style="" est bloque par la CSP)
  function setWidths() {
    $$("[data-width]").forEach(function (el) {
      el.style.width = el.getAttribute("data-width") + "%";
    });
  }

  function initForms() {
    var form = $("[data-scan-form]");
    if (form) {
      form.addEventListener("submit", function () {
        var btn = $("[data-submit]", form);
        btn.disabled = true;
        btn.textContent = "Lancement...";
      });
    }
    $$("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (e) {
        if (!confirm(f.getAttribute("data-confirm"))) e.preventDefault();
      });
    });
  }

  // ---- page de progression : on interroge l'API toutes les 700 ms
  function renderProgress(box, data) {
    var bar = $("[data-bar]", box);
    if (bar) bar.style.width = data.percent + "%";
    var wrap = $("[data-bar-wrap]", box);
    if (wrap) wrap.setAttribute("aria-valuenow", data.percent);
    var pct = $("[data-percent]", box);
    if (pct) pct.textContent = data.percent + " %";

    (data.steps || []).forEach(function (step) {
      var row = $('[data-step="' + step.id + '"]', box);
      if (!row) return;
      var label = $("[data-status-label]", row);
      label.className = "status status-" + step.status;
      label.textContent = STATUS_LABELS[step.status] || step.status;
      var count = $("[data-count]", row);
      if (step.status === "done" && step.count !== null && step.count !== undefined) {
        count.textContent = step.count === 0 ? "aucune alerte" : step.count + " alerte" + (step.count > 1 ? "s" : "");
      } else if (step.status === "skipped") {
        count.textContent = "ignoré";
      }
    });

    var log = $("[data-log]", box);
    if (log && data.log && data.log.length) {
      log.textContent = data.log.map(function (l) { return "[" + l.time + "] " + l.message; }).join("\n");
      log.scrollTop = log.scrollHeight;
    }
  }

  // utilise aussi par demo.js (demo statique)
  window.WebSentinel = { renderProgress: renderProgress };

  function initProgress() {
    var box = $("[data-progress]");
    if (!box || box.getAttribute("data-status") !== "running") return;

    var url = box.getAttribute("data-status-url");
    var errors = 0;

    function fail(msg) {
      $("[data-error-message]", box).textContent = msg;
      $("[data-error]", box).hidden = false;
    }

    function poll() {
      fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" })
        .then(function (r) {
          if (!r.ok) throw new Error(r.status);
          return r.json();
        })
        .then(function (data) {
          errors = 0;
          renderProgress(box, data);
          if (data.status === "done") {
            setTimeout(function () { location.href = data.report_url; }, 400);
          } else if (data.status === "error") {
            fail(data.error || "Erreur inconnue.");
          } else {
            setTimeout(poll, 700);
          }
        })
        .catch(function () {
          errors++;
          if (errors > 5) fail("Connexion au serveur perdue, rechargez la page.");
          else setTimeout(poll, 1500);
        });
    }

    poll();
  }

  // ---- page rapport
  function initTabs() {
    var tabs = $$("[data-tab]");
    if (!tabs.length) return;
    var panels = $$("[data-panel]");

    function show(name) {
      tabs.forEach(function (t) {
        var on = t.getAttribute("data-tab") === name;
        t.classList.toggle("active", on);
        t.setAttribute("aria-selected", on ? "true" : "false");
      });
      panels.forEach(function (p) {
        p.hidden = p.getAttribute("data-panel") !== name;
      });
    }

    tabs.forEach(function (t) {
      t.addEventListener("click", function () { show(t.getAttribute("data-tab")); });
    });
    show("alertes");
  }

  function initFilter() {
    var select = $("[data-filter]");
    if (!select) return;
    select.addEventListener("change", function () {
      var value = select.value;
      var visible = 0;
      $$(".finding").forEach(function (f) {
        var ok = value === "all" || f.getAttribute("data-severity") === value;
        f.hidden = !ok;
        if (ok) visible++;
      });
      $("[data-empty]").hidden = visible > 0;
    });
  }

  function initToggleAll() {
    var btn = $("[data-toggle-all]");
    if (!btn) return;
    btn.addEventListener("click", function () {
      var items = $$(".finding").filter(function (f) { return !f.hidden; });
      var open = items.some(function (f) { return !f.open; });
      items.forEach(function (f) { f.open = open; });
      btn.textContent = open ? "Tout replier" : "Tout déplier";
    });
  }

  function initCopy() {
    $$("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function (e) {
        e.preventDefault();
        var pre = btn.parentElement.nextElementSibling;
        if (!pre || !navigator.clipboard) return;
        navigator.clipboard.writeText(pre.textContent).then(function () {
          btn.textContent = "copié";
          setTimeout(function () { btn.textContent = "copier"; }, 1500);
        });
      });
    });
  }

  function initPrint() {
    var opened = [];
    window.addEventListener("beforeprint", function () {
      opened = $$("details").filter(function (d) { return !d.open; });
      opened.forEach(function (d) { d.open = true; });
    });
    window.addEventListener("afterprint", function () {
      opened.forEach(function (d) { d.open = false; });
    });
    $$("[data-print]").forEach(function (b) {
      b.addEventListener("click", function () { window.print(); });
    });
  }

  // ---- historique : filtre sur l'URL
  function initSearch() {
    var input = $("[data-search]");
    var table = $("[data-search-table]");
    if (!input || !table) return;
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      $$("tbody tr", table).forEach(function (tr) {
        var url = $(".url", tr).textContent.toLowerCase();
        tr.hidden = q !== "" && url.indexOf(q) === -1;
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    setWidths();
    initForms();
    initProgress();
    initTabs();
    initFilter();
    initToggleAll();
    initCopy();
    initPrint();
    initSearch();
  });
})();
