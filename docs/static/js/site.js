// WebSentinel - page de presentation
// Tout le texte venant de l'utilisateur est insere avec textContent (jamais innerHTML).

(function () {
  "use strict";

  var SEV = {
    critical: { label: "Critique", pen: 25, order: 0, color: "#ef4444" },
    high: { label: "Élevée", pen: 15, order: 1, color: "#f97316" },
    medium: { label: "Moyenne", pen: 8, order: 2, color: "#f5b301" },
    low: { label: "Faible", pen: 3, order: 3, color: "#60a5fa" },
    info: { label: "Info", pen: 0, order: 4, color: "#94a3b8" }
  };
  var GRADES = [[95, "A+"], [85, "A"], [70, "B"], [55, "C"], [40, "D"], [25, "E"], [0, "F"]];
  var ORDER = ["A+", "A", "B", "C", "D", "E", "F"];
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }

  function sevTag(sev) { return el("span", "sev sev-" + sev, SEV[sev].label); }
  function gradeClass(g) { return "g-" + g.toLowerCase().replace("+", "plus"); }

  // meme bareme que app/scanner/scoring.py
  function score(findings) {
    var penalty = 0;
    findings.forEach(function (f) { penalty += SEV[f.sev].pen; });
    var value = Math.max(0, 100 - penalty);
    var grade = "F";
    for (var i = 0; i < GRADES.length; i++) { if (value >= GRADES[i][0]) { grade = GRADES[i][1]; break; } }
    var caps = [["critical", "D"], ["high", "B"], ["medium", "A"]];
    for (var j = 0; j < caps.length; j++) {
      var has = findings.some(function (f) { return f.sev === caps[j][0]; });
      if (has) {
        if (ORDER.indexOf(grade) < ORDER.indexOf(caps[j][1])) grade = caps[j][1];
        break;
      }
    }
    return { value: value, grade: grade };
  }

  /* ---------------- menu et en-tete ---------------- */

  function initHeader() {
    var btn = $("[data-menu-btn]"), menu = $("[data-menu]"), header = $("[data-header]");
    if (btn && menu) {
      btn.addEventListener("click", function () {
        var open = menu.classList.toggle("open");
        btn.setAttribute("aria-expanded", open ? "true" : "false");
      });
      menu.addEventListener("click", function (e) {
        if (e.target.tagName === "A") { menu.classList.remove("open"); btn.setAttribute("aria-expanded", "false"); }
      });
    }
    function onScroll() { header.classList.toggle("scrolled", window.scrollY > 8); }
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------------- console : replay du vrai scan ---------------- */

  function initConsole() {
    var box = $("[data-console]");
    var data = window.WS_DATA;
    if (!box || !data) return;

    var runBtn = $("[data-console-run]", box);
    var scanView = $("[data-console-scan]", box);
    var resultView = $("[data-console-result]", box);
    var list = $("[data-console-steps]", box);
    var bar = $("[data-console-bar]", box);
    var timers = [];
    var rows = {};

    data.replay.steps.forEach(function (s) {
      var li = el("li", "pending");
      li.appendChild(el("span", "ico"));
      li.appendChild(el("span", "name", s.label));
      li.appendChild(el("span", "res", "en attente"));
      rows[s.id] = li;
      list.appendChild(li);
    });

    function setStep(id, status, count) {
      var li = rows[id];
      if (!li) return;
      li.className = status + (count ? " has-alerts" : "");
      var res = $(".res", li);
      if (status === "running") res.textContent = "analyse...";
      else if (status === "skipped") res.textContent = "ignoré";
      else if (status === "error") res.textContent = "erreur";
      else if (status === "done") res.textContent = count === undefined || count === null ? "ok" : (count === 0 ? "ok" : count + (count > 1 ? " alertes" : " alerte"));
    }

    function progress() {
      var ids = Object.keys(rows);
      var done = ids.filter(function (id) { return /done|skipped|error/.test(rows[id].className); }).length;
      bar.style.width = Math.round(100 * done / ids.length) + "%";
    }

    function showResult() {
      var r = data.report;
      scanView.hidden = true;
      resultView.hidden = false;
      $("[data-grade]", box).textContent = r.score.grade;
      $("[data-score]", box).textContent = r.score.value;
      $("[data-summary]", box).textContent = r.counts.problems + " alertes, dont " + r.counts.critical + " critiques, en " + r.duration.toFixed(1).replace(".", ",") + " s";

      var sevbar = $("[data-sevbar]", box);
      sevbar.textContent = "";
      ["critical", "high", "medium", "low", "info"].forEach(function (s) {
        if (!r.counts[s]) return;
        var seg = el("span");
        seg.style.width = (100 * r.counts[s] / r.counts.problems) + "%";
        seg.style.background = SEV[s].color;
        sevbar.appendChild(seg);
      });

      var ul = $("[data-alerts]", box);
      ul.textContent = "";
      r.findings.slice(0, 12).forEach(function (f) {
        var li = el("li");
        var b = el("button");
        b.type = "button";
        b.setAttribute("aria-expanded", "false");
        b.appendChild(sevTag(f.severity));
        b.appendChild(el("span", "", f.title));
        var fix = el("div", "fix");
        fix.hidden = true;
        var p1 = el("p", "", f.impact || f.description);
        var p2 = el("p");
        p2.appendChild(el("b", "", "Solution : "));
        p2.appendChild(document.createTextNode(f.recommendation));
        fix.appendChild(p1);
        fix.appendChild(p2);
        b.addEventListener("click", function () {
          var open = fix.hidden;
          fix.hidden = !open;
          li.classList.toggle("open", open);
          b.setAttribute("aria-expanded", open ? "true" : "false");
        });
        li.appendChild(b);
        li.appendChild(fix);
        ul.appendChild(li);
      });

      var ring = $("[data-ring-val]", box);
      var target = 213.6 * (1 - r.score.value / 100);
      if (r.score.value === 0) target = 213.6 - 6; // un petit arc reste visible
      requestAnimationFrame(function () { ring.style.strokeDashoffset = target; });
      runBtn.disabled = false;
      runBtn.textContent = "Relancer le scan";
    }

    function run() {
      timers.forEach(clearTimeout);
      timers = [];
      resultView.hidden = true;
      scanView.hidden = false;
      $("[data-ring-val]", box).style.strokeDashoffset = 213.6;
      Object.keys(rows).forEach(function (id) { rows[id].className = "pending"; $(".res", rows[id]).textContent = "en attente"; });
      bar.style.width = "0%";
      runBtn.disabled = true;
      runBtn.textContent = "Scan en cours...";

      if (reduceMotion) { showResult(); return; }

      var last = 0;
      data.replay.events.forEach(function (ev) {
        if (ev.type !== "step") return;
        var t = ev.t * 1000 * 0.9 + 250;
        last = Math.max(last, t);
        timers.push(setTimeout(function () { setStep(ev.step, ev.status, ev.count); progress(); }, t));
      });
      timers.push(setTimeout(showResult, last + 700));
    }

    runBtn.addEventListener("click", run);

    // lancement automatique la premiere fois que la console est visible
    if ("IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        if (entries[0].isIntersecting) { io.disconnect(); setTimeout(run, 500); }
      }, { threshold: 0.4 });
      io.observe(box);
    } else {
      run();
    }
  }

  /* ---------------- analyseur d'en-tetes ---------------- */

  var FIX = {
    hsts: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    csp: "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'\" always;",
    xfo: 'add_header X-Frame-Options "DENY" always;',
    nosniff: 'add_header X-Content-Type-Options "nosniff" always;',
    referrer: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    permissions: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
    coop: 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
    server: "# Nginx\nserver_tokens off;\n\n# Apache\nServerTokens Prod\nServerSignature Off",
    tech: "# PHP (php.ini)\nexpose_php = Off\n\n# Express\napp.disable('x-powered-by');",
    cookie: "Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax\n\n# PHP (php.ini)\nsession.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = \"Lax\""
  };

  var EXAMPLES = {
    bad: [
      "HTTP/1.1 200 OK",
      "Date: Wed, 10 Dec 2026 15:20:11 GMT",
      "Server: Apache/2.4.29 (Ubuntu)",
      "X-Powered-By: PHP/7.2.24",
      "Content-Type: text/html; charset=UTF-8",
      "Set-Cookie: PHPSESSID=8f2c1e9a7b4d; path=/",
      "Set-Cookie: langue=fr; path=/",
      "Access-Control-Allow-Origin: *",
      "Access-Control-Allow-Credentials: true",
      "X-XSS-Protection: 1; mode=block"
    ].join("\n"),
    good: [
      "HTTP/2 200",
      "server: nginx",
      "content-type: text/html; charset=utf-8",
      "strict-transport-security: max-age=31536000; includeSubDomains",
      "content-security-policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
      "x-content-type-options: nosniff",
      "referrer-policy: strict-origin-when-cross-origin",
      "permissions-policy: camera=(), microphone=(), geolocation=()",
      "cross-origin-opener-policy: same-origin",
      "set-cookie: session=Zx81kQ; Path=/; Secure; HttpOnly; SameSite=Lax"
    ].join("\n")
  };

  function parseHeaders(text) {
    var h = {}, cookies = [], n = 0;
    text.split(/\r?\n/).forEach(function (raw) {
      var line = raw.trim();
      if (!line || /^HTTP\/[\d.]+\s+\d+/i.test(line)) return;
      var i = line.indexOf(":");
      if (i <= 0) return;
      var name = line.slice(0, i).trim().toLowerCase();
      var value = line.slice(i + 1).trim();
      if (!/^[a-z0-9-]+$/.test(name)) return;
      n++;
      if (name === "set-cookie") cookies.push(value);
      else h[name] = h[name] ? h[name] + ", " + value : value;
    });
    return { h: h, cookies: cookies, count: n };
  }

  function parseCsp(value) {
    var d = {};
    (value || "").split(";").forEach(function (part) {
      var t = part.trim().split(/\s+/);
      if (t[0]) d[t[0].toLowerCase()] = t.slice(1).map(function (x) { return x.toLowerCase(); });
    });
    return d;
  }

  function parseCookie(value) {
    var parts = value.split(";").map(function (p) { return p.trim(); });
    if (parts[0].indexOf("=") < 1) return null;
    var c = { name: parts[0].split("=")[0].trim(), secure: false, httponly: false, samesite: null };
    parts.slice(1).forEach(function (a) {
      var k = a.split("=")[0].trim().toLowerCase(), v = (a.split("=")[1] || "").trim().toLowerCase();
      if (k === "secure") c.secure = true;
      else if (k === "httponly") c.httponly = true;
      else if (k === "samesite") c.samesite = v || null;
    });
    c.session = /sess|sid\b|^sid|token|auth|jwt|login|remember|phpsessid|jsessionid|asp\.net|connect\.sid|laravel|_session/i.test(c.name);
    return c;
  }

  function check(p, https) {
    var h = p.h, bad = [], ok = [];
    function add(sev, title, desc, fix) { bad.push({ sev: sev, title: title, desc: desc, fix: fix || "" }); }

    if (https) {
      var hsts = h["strict-transport-security"];
      if (!hsts) add("medium", "En-tête HSTS absent", "Le navigateur peut encore faire une première connexion en HTTP, exploitable pour intercepter le trafic (SSL stripping).", FIX.hsts);
      else {
        var m = /max-age\s*=\s*"?(\d+)/i.exec(hsts), age = m ? parseInt(m[1], 10) : 0;
        if (age < 15552000) add("low", "Durée HSTS trop courte", "max-age vaut " + age + " secondes, moins de 180 jours : la protection expire trop vite.", FIX.hsts);
        else ok.push("HSTS");
      }
    }

    var csp = h["content-security-policy"], dirs = parseCsp(csp);
    if (!csp) {
      if (h["content-security-policy-report-only"]) add("low", "CSP en mode rapport uniquement", "La politique est observée mais jamais appliquée : un script injecté s'exécute quand même.", FIX.csp);
      else add("medium", "Aucune Content Security Policy", "En cas de faille XSS, le navigateur exécutera n'importe quel script injecté. La CSP est la principale défense en profondeur.", FIX.csp);
    } else {
      var src = dirs["script-src"] || dirs["default-src"], weak = [];
      if (!src) weak.push("aucune directive script-src ni default-src");
      else {
        var nonce = src.some(function (t) { return /^'(nonce|sha256|sha384|sha512)-/.test(t); });
        if (src.indexOf("'unsafe-inline'") !== -1 && !nonce && src.indexOf("'strict-dynamic'") === -1) weak.push("'unsafe-inline' autorise les scripts injectés");
        if (src.indexOf("'unsafe-eval'") !== -1) weak.push("'unsafe-eval' autorise eval()");
        if (src.some(function (t) { return t === "*" || t === "http:" || t === "https:" || t === "data:"; })) weak.push("sources trop larges (*, https:, data:)");
      }
      if (weak.length) add("low", "Content Security Policy trop permissive", "La CSP existe mais " + weak.join(", ") + ".", FIX.csp);
      else ok.push("CSP");
    }

    var xfo = (h["x-frame-options"] || "").trim().toUpperCase();
    if (dirs["frame-ancestors"] || xfo === "DENY" || xfo === "SAMEORIGIN") ok.push("anti-clickjacking");
    else add("medium", "Site intégrable dans une page tierce", "Un site malveillant peut afficher le vôtre dans une iframe invisible et faire cliquer l'utilisateur à son insu (clickjacking).", FIX.xfo);

    if ((h["x-content-type-options"] || "").trim().toLowerCase() === "nosniff") ok.push("nosniff");
    else add("low", "X-Content-Type-Options absent", "Le navigateur peut deviner le type d'un fichier : un fichier téléversé peut être interprété comme un script.", FIX.nosniff);

    var ref = (h["referrer-policy"] || "").trim().toLowerCase();
    if (ref && ref !== "unsafe-url" && ref !== "no-referrer-when-downgrade") ok.push("Referrer-Policy");
    else add("low", "Politique de référent absente ou trop ouverte", "L'adresse complète des pages (avec ses paramètres) peut être envoyée aux sites externes.", FIX.referrer);

    if (h["permissions-policy"]) ok.push("Permissions-Policy");
    else add("info", "Permissions-Policy absente", "Rien n'empêche un script tiers de demander la caméra, le micro ou la position.", FIX.permissions);

    if (h["cross-origin-opener-policy"]) ok.push("COOP");
    else add("info", "Cross-Origin-Opener-Policy absente", "Les fenêtres ouvertes par d'autres sites peuvent garder une référence vers la vôtre.", FIX.coop);

    if (/^\s*1/.test(h["x-xss-protection"] || "")) add("info", "X-XSS-Protection obsolète", "Ce filtre a été retiré des navigateurs. Mieux vaut le supprimer et compter sur la CSP.", "");

    var server = h["server"];
    if (server && /\d+\.\d+/.test(server)) add("low", "Version du serveur exposée", "L'en-tête Server annonce « " + server + " » : un attaquant peut chercher directement les failles connues de cette version.", FIX.server);
    else ok.push("version du serveur masquée");

    var tech = ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"].filter(function (k) { return h[k]; });
    if (tech.length) add("low", "Technologie annoncée dans les en-têtes", tech.map(function (k) { return k + ": " + h[k]; }).join(", ") + ". Cela facilite la reconnaissance.", FIX.tech);

    var cookies = p.cookies.map(parseCookie).filter(Boolean);
    if (cookies.length) {
      var names = function (list) { return list.map(function (c) { return c.name; }).join(", "); };
      var noSecure = cookies.filter(function (c) { return !c.secure; });
      if (https && noSecure.length) {
        var sess = noSecure.some(function (c) { return c.session; });
        add(sess ? "high" : "medium", "Cookies sans attribut Secure", names(noSecure) + " : peuvent partir en clair sur une connexion HTTP. " + (sess ? "Un cookie de session intercepté suffit à prendre le compte." : ""), FIX.cookie);
      }
      var noHttp = cookies.filter(function (c) { return c.session && !c.httponly; });
      if (noHttp.length) add("medium", "Cookie de session lisible par JavaScript", names(noHttp) + " n'a pas HttpOnly : une faille XSS suffit à voler la session.", FIX.cookie);
      var noneInsecure = cookies.filter(function (c) { return c.samesite === "none" && !c.secure; });
      if (noneInsecure.length) add("medium", "SameSite=None sans Secure", names(noneInsecure) + " : rejeté par les navigateurs récents.", FIX.cookie);
      var noSame = cookies.filter(function (c) { return !c.samesite; });
      if (noSame.length) add("low", "Cookies sans attribut SameSite", names(noSame) + " : la protection contre le CSRF dépend du navigateur.", FIX.cookie);
      if (!noSecure.length && !noHttp.length && !noSame.length) ok.push("cookies protégés");
    }

    var acao = (h["access-control-allow-origin"] || "").trim();
    var acac = (h["access-control-allow-credentials"] || "").trim().toLowerCase() === "true";
    if (acao === "null") add(acac ? "high" : "medium", "CORS accepte l'origine « null »", "Exploitable depuis une iframe sandbox pour lire les réponses du site.", "");
    else if (acao === "*" && acac) add("low", "CORS incohérent (* avec cookies)", "Le joker * est combiné à Allow-Credentials : les navigateurs le refusent, signe d'une configuration bricolée. À vérifier avec le scan complet, qui teste si l'origine est reflétée.", "");

    bad.sort(function (a, b) { return SEV[a.sev].order - SEV[b.sev].order; });
    return { bad: bad, ok: ok };
  }

  function initAnalyzer() {
    var box = $("[data-analyzer]");
    if (!box) return;
    var area = $("[data-headers]", box), https = $("[data-https]", box);
    var empty = $("[data-empty]", box), report = $("[data-report]", box);
    var chips = $$("[data-example]", box);
    var timer = null;

    function render() {
      var p = parseHeaders(area.value);
      if (!p.count) { empty.hidden = false; report.hidden = true; return; }
      empty.hidden = true;
      report.hidden = false;
      var res = check(p, https.checked);
      var s = score(res.bad);

      var g = $("[data-an-grade]", box);
      g.className = "grade-box " + gradeClass(s.grade);
      g.textContent = s.grade;
      $("[data-an-score]", box).textContent = s.value;
      var n = res.bad.filter(function (f) { return f.sev !== "info"; }).length;
      $("[data-an-sub]", box).textContent = p.count + " en-têtes lus, " + (n ? n + (n > 1 ? " problèmes" : " problème") : "aucun problème") +
        (res.bad.length > n ? " et " + (res.bad.length - n) + " conseil" + (res.bad.length - n > 1 ? "s" : "") : "");

      var list = $("[data-an-list]", box);
      list.textContent = "";
      res.bad.forEach(function (f) {
        var li = el("li"), d = el("details"), sum = el("summary");
        sum.appendChild(sevTag(f.sev));
        sum.appendChild(el("span", "", f.title));
        d.appendChild(sum);
        var body = el("div", "an-detail");
        body.appendChild(el("p", "", f.desc));
        if (f.fix) body.appendChild(el("pre", "", f.fix));
        d.appendChild(body);
        li.appendChild(d);
        list.appendChild(li);
      });
      $("[data-an-passed]", box).textContent = res.ok.length ? "Conforme : " + res.ok.join(", ") + "." : "";
    }

    function later() { clearTimeout(timer); timer = setTimeout(render, 200); }

    chips.forEach(function (c) {
      c.addEventListener("click", function () {
        var k = c.getAttribute("data-example");
        area.value = k === "clear" ? "" : EXAMPLES[k];
        chips.forEach(function (x) { x.classList.toggle("active", x === c && k !== "clear"); });
        if (k !== "clear") https.checked = true;
        render();
        if (k === "clear") area.focus();
      });
    });
    area.addEventListener("input", function () {
      chips.forEach(function (x) { x.classList.remove("active"); });
      later();
    });
    https.addEventListener("change", render);

    area.value = EXAMPLES.bad;
    chips[0].classList.add("active");
    render();
  }

  /* ---------------- onglets ---------------- */

  function tabs(tabSel, attr, show) {
    var list = $$(tabSel);
    list.forEach(function (t, i) {
      t.addEventListener("click", function () {
        list.forEach(function (x) { x.setAttribute("aria-selected", x === t ? "true" : "false"); });
        show(t.getAttribute(attr));
      });
      t.addEventListener("keydown", function (e) {
        var d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
        if (!d) return;
        e.preventDefault();
        var next = list[(i + d + list.length) % list.length];
        next.focus();
        next.click();
      });
    });
  }

  function initTabs() {
    tabs(".ex-tab", "data-ex", function (id) {
      $$("[data-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== id; });
    });
    tabs(".screen-tab", "data-screen", function (id) {
      $$("[data-screen-img]").forEach(function (img) { img.hidden = img.getAttribute("data-screen-img") !== id; });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initHeader();
    initConsole();
    initAnalyzer();
    initTabs();
  });
})();
