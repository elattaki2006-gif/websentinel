// Demo statique (GitHub Pages) : pas de serveur Python, donc le bouton
// "Lancer le scan" rejoue un vrai scan enregistre par scripts/build_demo.py

(function () {
  "use strict";

  var DONE = ["done", "skipped", "error"];

  function pad(n) { return (n < 10 ? "0" : "") + n; }

  function clock(offsetSeconds, start) {
    var d = new Date(start + offsetSeconds * 1000);
    return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function initForm() {
    var form = document.querySelector("[data-scan-form]");
    if (!form) return;
    // phase de capture : passe avant le handler de app.js
    document.addEventListener("submit", function (e) {
      if (e.target !== form) return;
      e.preventDefault();
      var consent = form.querySelector("input[name=consent]");
      if (!consent.checked) {
        e.stopPropagation();
        var msg = form.querySelector(".demo-error");
        if (!msg) {
          msg = document.createElement("div");
          msg.className = "alert alert-error demo-error";
          msg.setAttribute("role", "alert");
          msg.textContent = "Vous devez confirmer que vous avez l'autorisation de scanner ce site.";
          form.querySelector(".input-row").insertAdjacentElement("afterend", msg);
        }
        return;
      }
      location.href = form.getAttribute("action");
    }, true);
  }

  function replay(box) {
    fetch(box.getAttribute("data-status-url"))
      .then(function (r) { return r.json(); })
      .then(function (data) {
        var start = Date.now();
        var steps = data.steps.map(function (s) {
          return { id: s.id, label: s.label, status: "pending", count: null };
        });
        var log = [];
        var last = 0;

        data.events.forEach(function (ev) {
          last = Math.max(last, ev.t);
          setTimeout(function () {
            if (ev.type === "step") {
              steps.forEach(function (s) {
                if (s.id === ev.step) {
                  s.status = ev.status;
                  if (ev.count !== undefined) s.count = ev.count;
                }
              });
            } else {
              log.push({ time: clock(ev.t, start), message: ev.message });
            }
            var done = steps.filter(function (s) { return DONE.indexOf(s.status) !== -1; }).length;
            window.WebSentinel.renderProgress(box, {
              percent: Math.round(100 * done / steps.length),
              steps: steps,
              log: log
            });
          }, ev.t * 1000);
        });

        setTimeout(function () { location.href = data.report; }, (last + 0.8) * 1000);
      });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initForm();
    var box = document.querySelector('[data-progress][data-status="replay"]');
    if (box) replay(box);
  });
})();
