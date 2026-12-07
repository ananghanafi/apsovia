/* APSOVIA SOC – front-end controller for the Django templates.
   Mirrors the interaction model of the reference artifact; all state lives
   in PostgreSQL and every action goes through /api/act/. */
(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var body = document.body, TAB = body.dataset.tab;
  var csrf = ($("[name=csrfmiddlewaretoken]") || {}).value || "";
  var since = Date.now();

  function url(tab) {
    if (tab === "dashboard") return "/";
    if (/^std\d$/.test(tab)) return "/std/" + tab.slice(3) + "/";
    return "/" + tab + "/";
  }
  function hh(d) { return d.toTimeString().slice(0, 8); }

  /* ---------------- flash / toast ---------------- */
  /* Elements such as the bell (#np/#bb) or the Standards flyout (.fly) only exist for some roles. */
  function isOpen(sel) { var e = $(sel); return !!e && !e.hidden; }
  function flash(t) {
    var e = $("#fl2"); if (!e || !t) return;
    e.textContent = t; e.hidden = false; clearTimeout(flash.h);
    flash.h = setTimeout(function () { e.hidden = true; }, 3000);
  }
  function toast(a) {
    var t = $("#ts");
    t.innerHTML = '<span class="dot ' + a.sev + '"></span><div><b></b><span></span><span>Click to view notification details</span></div>';
    t.querySelector("b").textContent = a.sev + ": " + a.title;
    t.querySelectorAll("span")[1].textContent = a.asset + " · " + a.ip;
    t.dataset.id = a.id; t.hidden = false; clearTimeout(toast.h);
    toast.h = setTimeout(function () { t.hidden = true; }, 6000);
  }

  /* ---------------- requests ---------------- */
  function post(path, data) {
    return fetch(path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrf, "X-Requested-With": "fetch" },
      body: JSON.stringify(data) }).then(function (r) {
        if (r.status === 401) { location.href = "/login/?ended=1&next=" + encodeURIComponent(location.pathname); return new Promise(function () {}); }
        return r.json();
      });
  }
  function busy() {
    var a = document.activeElement;
    return (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) && a.type !== "checkbox") || isOpen("#np") || isOpen(".fly") || !!$(".fbar .pop:not([hidden])");
  }
  var refreshing = false;
  function refreshMain(force) {
    if (refreshing || (!force && busy())) return Promise.resolve();
    refreshing = true;
    return fetch(location.pathname + location.search, { credentials: "same-origin", headers: force ? {} : { "X-Background": "1" } }).then(function (r) {
      if (r.redirected && /\/login\//.test(r.url)) { location.href = r.url; return new Promise(function () {}); }
      return r.text();
    }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, "text/html"), nv = doc.getElementById("v");
      if (nv) { var y = window.scrollY; $("#v").innerHTML = nv.innerHTML; window.scrollTo(0, y); initPage(); }
      var nb = doc.getElementById("bn"); if (nb) { $("#bn").textContent = nb.textContent; $("#bn").style.display = nb.style.display; }
      body.dataset.refresh = doc.body.dataset.refresh || body.dataset.refresh;
    }).finally(function () { refreshing = false; });
  }

  /* ---------------- actions ---------------- */
  function collect(el) {
    var d = { k: el.dataset.act || el.dataset.chg };
    ["a", "i", "v", "m", "lv"].forEach(function (k) { if (el.dataset[k] !== undefined) d[k] = el.dataset[k]; });
    (el.dataset.in || "").split(",").filter(Boolean).forEach(function (spec) {
      var p = spec.split(":"), e = document.getElementById(p[0]);
      if (e) d[p[1] || p[0]] = e.value;
    });
    return d;
  }
  /* Resolves true when the server accepted the action, false otherwise. */
  function run(d) {
    return post("/api/act/", d).then(function (r) {
      if (r.flash) flash(r.flash);
      if (r.redirect) { location.href = r.redirect; return true; }
      if (r.ok === false) return false;
      if (!r.norefresh) return refreshMain(true).then(function () { return true; });
      return true;
    }).catch(function () { flash("Request failed"); return false; });
  }
  function setSw(el, on) { el.classList.toggle("on", on); el.setAttribute("aria-pressed", on ? "true" : "false"); }

  document.addEventListener("click", function (e) {
    var t = e.target;
    var n = t.closest("[data-n]");
    if (n) { notifClick(n, e); return; }
    if (!t.closest(".np") && !t.closest("#bb") && isOpen("#np")) closeNotif();
    var fb = t.closest("[data-fly]");
    if (fb) { toggleFly(fb); return; }
    if (!t.closest(".fly") && isOpen(".fly")) closeFly();
    var ac = t.closest("[data-act]");
    if (ac && !ac.disabled && ac.tagName !== "SELECT") {
      e.preventDefault();
      if (ac.dataset.confirm && !window.confirm(ac.dataset.confirm)) return;
      if (ac.classList.contains("sw")) {  // switches flip at once; undone if the server refuses
        var was = ac.classList.contains("on");
        setSw(ac, !was);
        run(collect(ac)).then(function (ok) { if (!ok) setSw(ac, was); });
        return;
      }
      run(collect(ac)); return;
    }
    if (t.closest("[data-print]")) { window.print(); return; }
    var cp = t.closest("[data-copy]");
    if (cp) { try { navigator.clipboard.writeText(cp.dataset.copy).then(function () { flash("Copied"); }); } catch (x) {} return; }
    var gr = t.closest("[data-gen-report]");
    if (gr) { var s = $("#repsel"); location.href = "?rep=" + encodeURIComponent(s.value) + "&on=1"; return; }
    var nav = t.closest("[data-t]");
    if (nav) { location.href = url(nav.dataset.t); return; }
    var hr = t.closest("[data-href]");
    if (hr && !t.closest("button,a,input,select,textarea") ) { location.href = hr.dataset.href; return; }
    if (hr && t.closest("button") === hr) { location.href = hr.dataset.href; }
  });
  document.addEventListener("change", function (e) {
    var t = e.target;
    if (t.dataset.chg) { var d = collect(t); d.v = t.value; run(d); return; }
    if (t.dataset.nav === "per") { var pq = new URLSearchParams(location.search); pq.set("per", t.value); pq.delete("page"); pq.delete("partial"); location.href = "?" + pq.toString(); return; }
    if (t.dataset.nav === "ifs") { location.href = "?ifs=" + encodeURIComponent(t.value); return; }
    if (t.dataset.nav === "rep") { location.href = "?rep=" + encodeURIComponent(t.value) + (/[?&]on=1/.test(location.search) ? "&on=1" : ""); return; }
    if (t.dataset.k) { post("/api/act/", { k: "chk", a: t.dataset.k, v: t.checked }); }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { closeNotif(); closeFly(); }
    if (e.key === "Enter" && e.target.dataset && e.target.dataset.enter) {
      var b = e.target.closest(".fb").querySelector('[data-act="' + e.target.dataset.enter + '"]');
      if (b) { e.preventDefault(); b.click(); }
    }
  });

  /* ---------------- filters (search / select → partial) ---------------- */
  function bindFilters() {
    $$("[data-filter-target]").forEach(function (box) {
      if (box._b) return; box._b = 1;
      var tgt = $(box.dataset.filterTarget), tm;
      function go() {
        var q = new URLSearchParams(location.search);
        $$("input[name],select[name]", box).forEach(function (i) { if (i.value) q.set(i.name, i.value); else q.delete(i.name); });
        q.delete("page"); q.delete("sel");
        var qs = q.toString();
        history.replaceState(null, "", location.pathname + (qs ? "?" + qs : ""));
        q.set("partial", "1");
        fetch(location.pathname + "?" + q.toString(), { credentials: "same-origin" }).then(function (r) { return r.text(); }).then(function (h) { tgt.innerHTML = h; pageTables(); });
      }
      box.addEventListener("input", function () { clearTimeout(tm); tm = setTimeout(go, 250); });
    });
  }

  /* ---------------- notifications ---------------- */
  var nsel = null;
  function loadNotif() {
    return fetch("/partials/notifications/" + (nsel ? "?sel=" + encodeURIComponent(nsel) : ""), { credentials: "same-origin", headers: { "X-Background": "1" } })
      .then(function (r) { return r.text(); }).then(function (h) {
        var np = $("#np"); if (!np) return;
        var o = np.querySelector(".nl"), sc = o ? o.scrollTop : 0;
        np.innerHTML = h; o = np.querySelector(".nl"); if (o) o.scrollTop = sc;
        var m = h.match(/<span>(\d+) unread<\/span>/); if (m) setBadge(+m[1]);
      });
  }
  function openNotif() { if (!$("#np")) return; closeFly(); $("#np").hidden = false; $("#bb").setAttribute("aria-expanded", "true"); loadNotif(); }
  function closeNotif() { if (!$("#np")) return; $("#np").hidden = true; $("#bb").setAttribute("aria-expanded", "false"); }
  function setBadge(u) { var b = $("#bn"); if (!b) return; b.textContent = u > 99 ? "99+" : u; b.style.display = u ? "" : "none"; }
  if ($("#bb")) $("#bb").addEventListener("click", function () { if ($("#np").hidden) openNotif(); else closeNotif(); });
  $("#ts").addEventListener("click", function () { nsel = this.dataset.id; this.hidden = true; openNotif(); });
  function notifClick(n, e) {
    var k = n.dataset.n;
    if (k === "keep") { var g = e.target.closest('[data-n="go"]'); if (!g) return; n = g; k = "go"; }
    if (k === "go") { location.href = "/alerts/?sel=" + encodeURIComponent(n.dataset.id) + "#det"; return; }
    if (k === "all") { post("/api/act/", { k: "nall" }).then(loadNotif); return; }
    nsel = nsel === k ? null : k;
    if (nsel) { post("/api/act/", { k: "nread", a: nsel }).then(function (r) { if (r && r.unread !== undefined) setBadge(r.unread); loadNotif(); }); return; }
    loadNotif();
  }

  /* ---------------- standards flyout ---------------- */
  /* ---------------- collapsible sidebar ---------------- */
  var html = document.documentElement, sbtg = $("#sbtg");
  function syncSidebar() {
    var c = html.classList.contains("sb-c");
    if (!sbtg) return;
    sbtg.setAttribute("aria-expanded", c ? "false" : "true");
    sbtg.setAttribute("aria-label", c ? "Expand sidebar" : "Collapse sidebar");
  }
  function toggleSidebar() {
    closeFly();
    var c = html.classList.toggle("sb-c");
    try { localStorage.setItem("apsovia-sidebar", c ? "collapsed" : "expanded"); } catch (x) {}
    syncSidebar();
  }
  if (sbtg) { sbtg.addEventListener("click", toggleSidebar); syncSidebar(); }

  /* ---------------- sidebar tooltips ----------------
     A single floating label on <body>: the menu scrolls, so a label inside it would be clipped.
     Collapsed sidebar: every icon. Expanded: only icon-only items (logo, collapse button). */
  var tipEl = null, tipFor = null;
  function hideTip() { if (tipEl) { tipEl.remove(); tipEl = null; } tipFor = null; }
  function showTip(el) {
    if (window.matchMedia && window.matchMedia("(max-width:800px)").matches) return;
    if (!html.classList.contains("sb-c") && !el.hasAttribute("data-tip-always")) return;
    var text = el === sbtg ? (html.classList.contains("sb-c") ? "Expand sidebar  [" : "Collapse sidebar  [") : el.dataset.tip;
    if (!text) return;
    hideTip();
    tipFor = el;
    tipEl = document.createElement("div");
    tipEl.className = "sbtip"; tipEl.setAttribute("role", "tooltip"); tipEl.textContent = text;
    var r = el.getBoundingClientRect();
    tipEl.style.left = (r.right + 12) + "px";
    tipEl.style.top = (r.top + r.height / 2) + "px";
    document.body.appendChild(tipEl);
  }
  function tipTarget(t) { var el = t && t.closest ? t.closest("#sb [data-tip]") : null; return el; }
  document.addEventListener("mouseover", function (e) { var el = tipTarget(e.target); if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip(); });
  document.addEventListener("focusin", function (e) { var el = tipTarget(e.target); if (el) showTip(el); });
  document.addEventListener("focusout", hideTip);
  document.addEventListener("click", function (e) { if (tipTarget(e.target)) hideTip(); }, true);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") hideTip(); });
  var nv = $("#nav"); if (nv) nv.addEventListener("scroll", hideTip, { passive: true });
  window.addEventListener("resize", hideTip);
  document.addEventListener("keydown", function (e) {
    if (e.key !== "[" || e.ctrlKey || e.metaKey || e.altKey) return;
    var a = document.activeElement;
    if (a && (/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) || a.isContentEditable)) return;
    e.preventDefault(); toggleSidebar();
  });

  function toggleFly(btn) {
    var f = $(".fly");
    if (!f.hidden) { closeFly(); return; }
    closeNotif();
    var y = Math.round(btn.getBoundingClientRect().top);
    f.style.top = Math.max(8, Math.min(y - 4, innerHeight - 300)) + "px";
    f.hidden = false; btn.classList.add("on");
  }
  function closeFly() { if (!$(".fly")) return; $(".fly").hidden = true; var b = $("[data-fly]"); if (b) b.classList.remove("on"); }

  /* ---------------- theme / clock ---------------- */
  $("#theme").addEventListener("click", function () {
    var r = document.documentElement, d = r.dataset.theme === "dark" || (!r.dataset.theme && matchMedia("(prefers-color-scheme:dark)").matches);
    r.dataset.theme = d ? "light" : "dark";
    try { localStorage.setItem("apsovia-theme", r.dataset.theme); } catch (x) {}
  });
  (function () {
    var d = new Date(), W = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"], M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    $("#dt").textContent = W[d.getDay()] + ", " + ("0" + d.getDate()).slice(-2) + " " + M[d.getMonth()] + " " + d.getFullYear();
  })();
  function tkTxt(ms) { var s = Math.floor(Math.abs(ms) / 1000), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); s %= 60; return (h ? h + ":" : "") + ("0" + m).slice(-2) + ":" + ("0" + s).slice(-2); }
  function ago(t) { var s = Math.max(0, Math.floor((Date.now() - t) / 1000)); return s < 60 ? s + " s ago" : s < 3600 ? Math.floor(s / 60) + " min ago" : Math.floor(s / 3600) + " hours ago"; }
  function second() {
    var d = new Date(), n = Date.now();
    $("#clk").textContent = hh(d); $("#cd").textContent = d.toDateString().slice(4);
    $$(".tk").forEach(function (e) {
      var due = +e.dataset.due;
      if (e.dataset.k === "el") { e.textContent = tkTxt(n - due); return; }
      var r = due - n, t = +e.dataset.tot;
      e.textContent = (r < 0 ? "Missed " : "") + tkTxt(r);
      e.className = "tk " + (r < 0 ? "st-gap" : r < t * .25 ? "st-par" : "st-ok");
    });
    $$(".ag").forEach(function (e) { e.textContent = ago(+e.dataset.t); });
  }
  second(); setInterval(second, 1000);

  /* ---------------- status poll (the engine itself runs on the server: manage.py run_engine) ---------------- */
  function setEngine(on) {
    var e = $("#eng"); if (!e) return;
    e.classList.toggle("on", !!on);
    $("#engt").textContent = on ? "Engine running" : "Engine offline";
  }
  var ticking = false;
  function tick() {
    if (ticking || document.hidden) return; ticking = true;
    var f = new URLSearchParams({ since: String(since) });
    fetch("/api/tick/", { method: "POST", credentials: "same-origin", headers: { "X-CSRFToken": csrf, "X-Background": "1" }, body: f })
      .then(function (r) {
        if (r.status === 401) { location.href = "/login/?ended=1&next=" + encodeURIComponent(location.pathname); return new Promise(function () {}); }
        return r.json();
      }).then(function (r) {
        since = r.now || Date.now();
        setEngine(r.engine);
        (r.flashes || []).forEach(flash);
        if (r.toast) toast(r.toast);
        setBadge(r.unread);
        if (isOpen("#np")) loadNotif();
      }).catch(function () {}).finally(function () { ticking = false; });
  }
  setInterval(tick, 1500);
  var last = Date.now();
  setInterval(function () {
    var every = +body.dataset.refresh;
    if (!every || document.hidden) return;
    if (Date.now() - last >= every * 1000) { last = Date.now(); refreshMain(false); }
  }, 500);

  /* ---------------- page-specific ---------------- */
  function b64(buf) { var a = new Uint8Array(buf), s = ""; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
  var enc = null;
  function bindDlp() {
    var b = $("#encbtn"); if (!b || b._b) return; b._b = 1;
    b.addEventListener("click", function () {
      if (!window.crypto || !crypto.subtle) { flash("Web Crypto is not available in this browser"); return; }
      var text = $("#dlpt").value;
      crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]).then(function (k) {
        var iv = crypto.getRandomValues(new Uint8Array(12));
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, k, new TextEncoder().encode(text)).then(function (c) {
          enc = { c: c, iv: iv, k: k, text: text }; drawEnc(null); // key never leaves the page
        });
      }).catch(function () { flash("Encryption failed"); });
    });
  }
  function drawEnc(plain) {
    var o = $("#encout"); if (!o || !enc) return;
    o.innerHTML = '<div class="ioc"><b>Encrypted text (base64)</b><pre class="tree" style="white-space:pre-wrap;word-break:break-all"></pre>' +
      (plain === null ? '<button class="btn" id="decbtn">Decrypt with session key</button>' : '<p class="note">Decrypted result matches the original text: ' + (plain === enc.text ? "yes" : "no") + '</p>') +
      '<p class="note">The key exists only in the memory of this page. Without the key, the data is unreadable.</p></div>';
    o.querySelector("pre").textContent = b64(enc.c);
    var d = $("#decbtn");
    if (d) d.addEventListener("click", function () { crypto.subtle.decrypt({ name: "AES-GCM", iv: enc.iv }, enc.k, enc.c).then(function (p) { drawEnc(new TextDecoder().decode(p)); }); });
  }
  function lockDenied() {
    var deny = (body.dataset.deny || "").split(",");
    document.querySelectorAll("[data-act],[data-chg],[data-k]").forEach(function (el) {
      var k = el.dataset.k !== undefined ? "chk" : (el.dataset.act || el.dataset.chg);
      if (deny.indexOf(k) >= 0) { el.disabled = true; el.setAttribute("aria-disabled", "true"); el.title = "Your role does not allow this action"; el.classList.add("rbac-off"); }
    });
  }
  /* ---------------- clickable chart bars ---------------- */
  var barSel = null;
  function esc(t) { var d = document.createElement("div"); d.textContent = t; return d.innerHTML; }
  function closeBar() {
    barSel = null;
    $$(".bpop").forEach(function (p) { p.parentNode.removeChild(p); });
    $$(".bh.on").forEach(function (b) { b.classList.remove("on"); });
  }
  function openBar(el) {
    var d = JSON.parse(el.dataset.bar), card = el.closest(".bchart");
    $$(".bpop", card).forEach(function (p) { p.parentNode.removeChild(p); });
    $$(".bh.on", card).forEach(function (b) { b.classList.remove("on"); });
    el.classList.add("on");
    barSel = { card: card.id, i: d.i };
    var h = '<div class="bp-h"><b>' + esc(d.title) + '</b><button type="button" class="bp-x" aria-label="Close">×</button></div><table>';
    d.items.forEach(function (it) {
      var pct = d.total ? Math.round(it[2] / d.total * 100) : 0;
      h += '<tr><td><i style="background:var(' + it[1] + ')"></i>' + esc(it[0]) + '</td><td>' + it[2] + '</td><td class="note">' + pct + '%</td></tr>';
    });
    h += '<tr class="bp-t"><td>Total</td><td>' + d.total + '</td><td></td></tr>';
    if (d.trend !== undefined) h += '<tr><td><i style="background:var(--ok)"></i>Trend (24 h avg)</td><td>' + d.trend + '</td><td></td></tr>';
    h += '</table>' + (d.href ? '<a class="bp-l" href="' + esc(d.href) + '">View these events ›</a>' : '');
    var p = document.createElement("div");
    p.className = "bpop"; p.setAttribute("role", "dialog"); p.setAttribute("aria-label", d.title); p.innerHTML = h;
    card.appendChild(p);
    var cr = card.getBoundingClientRect(), br = el.getBoundingClientRect();
    var x = br.left - cr.left + br.width / 2 - p.offsetWidth / 2;
    p.style.left = Math.max(8, Math.min(cr.width - p.offsetWidth - 8, x)) + "px";
    p.style.top = Math.max(8, br.top - cr.top + 8) + "px";
  }
  function reopenBar() {
    if (!barSel) return;
    var el = document.querySelector("#" + barSel.card + ' .bh[data-i="' + barSel.i + '"]');
    if (el) openBar(el); else barSel = null;
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest(".bh");
    if (b) { openBar(b); return; }
    if (e.target.closest(".bp-x") || !e.target.closest(".bpop")) { if (barSel) closeBar(); }
  }, true);
  document.addEventListener("keydown", function (e) {
    var b = e.target.closest && e.target.closest(".bh");
    if (b && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openBar(b); }
    if (e.key === "Escape" && barSel) closeBar();
  });

  function markOpenAlert() {
    var d = $("#det[data-unread]"); if (!d) return;
    var code = d.dataset.unread; d.removeAttribute("data-unread");
    post("/api/act/", { k: "nread", a: code }).then(function (r) { if (r && r.unread !== undefined) setBadge(r.unread); });
  }
  /* ---------------- table pager: rows 5/10/25/50 + page numbers (all tables except the dashboard) ---------------- */
  var PER = [5, 10, 25, 50];
  /* the Rows selector sits beside the card's other filters (the filter bar above the table), when there is one */
  function placeRows(bar, wrap, idx) {
    var lbl = bar.querySelector(".pgr"); if (!lbl) return;
    var card = wrap.closest(".card") || wrap.parentNode, fb = null;
    $$(".fb", card).forEach(function (f) {
      if (!f.closest(".pgx") && (f.compareDocumentPosition(wrap) & Node.DOCUMENT_POSITION_FOLLOWING)) fb = f;
    });
    if (!fb) return;
    $$('.pgr[data-for="' + idx + '"]', fb).forEach(function (o) { o.parentNode.removeChild(o); });
    lbl.setAttribute("data-for", idx); lbl.classList.add("in-fb");
    fb.appendChild(lbl);
  }
  function pageTables() {
    if (["dashboard", "engine"].indexOf(document.body.dataset.tab) >= 0) return;
    $$("#v .tbl > table").forEach(function (tb, idx) {
      var wrap = tb.parentNode, nx = wrap.nextElementSibling;
      if (wrap.hasAttribute("data-nopage")) return;  /* short tables that always show every row */
      if (nx && nx.classList.contains("pgx") && nx.hasAttribute("data-server")) { placeRows(nx, wrap, idx); return; }
      var rows = Array.prototype.filter.call(tb.rows, function (r) { return !r.querySelector("th"); });
      if (nx && nx.classList.contains("pgx")) nx.parentNode.removeChild(nx);
      var key = "pg:" + location.pathname + ":" + idx, st = {};
      try { st = JSON.parse(sessionStorage.getItem(key)) || {}; } catch (e) { st = {}; }
      var per = PER.indexOf(st.per) >= 0 ? st.per : 10, cur = st.page || 1;
      var bar = document.createElement("div"); bar.className = "pgx";
      wrap.parentNode.insertBefore(bar, wrap.nextSibling);
      function btn(lbl, p, cls, aria) {
        var b = document.createElement(p ? "button" : "span");
        b.className = "pgb" + (cls ? " " + cls : ""); b.textContent = lbl;
        if (p) { b.type = "button"; b.onclick = function () { cur = p; draw(); }; } else b.setAttribute("aria-disabled", "true");
        if (aria) b.setAttribute("aria-label", aria);
        return b;
      }
      function draw() {
        var np = Math.max(1, Math.ceil(rows.length / per));
        cur = Math.min(Math.max(1, cur), np);
        try { sessionStorage.setItem(key, JSON.stringify({ per: per, page: cur })); } catch (e) { /* private mode */ }
        rows.forEach(function (r, i) { r.hidden = i < (cur - 1) * per || i >= cur * per; });
        bar.innerHTML = '<label class="pgr">Rows <select aria-label="Rows per page">' +
          PER.map(function (n) { return "<option" + (n === per ? " selected" : "") + ">" + n + "</option>"; }).join("") + "</select></label>";
        bar.querySelector("select").onchange = function () { per = +this.value; cur = 1; draw(); };
        placeRows(bar, wrap, idx);
        var nav = document.createElement("div"); nav.className = "pgn"; nav.setAttribute("role", "navigation"); nav.setAttribute("aria-label", "Pages");
        nav.appendChild(btn("‹", cur > 1 ? cur - 1 : 0, "", "Previous page"));
        var last = 0;
        for (var i = 1; i <= np; i++) {
          if (i === 1 || i === np || Math.abs(i - cur) <= 1) {
            if (i - last > 1) nav.appendChild(btn("…", 0, "gap"));
            var b = btn(String(i), i === cur ? 0 : i, i === cur ? "on" : "");
            if (i === cur) b.setAttribute("aria-current", "page");
            nav.appendChild(b); last = i;
          }
        }
        nav.appendChild(btn("›", cur < np ? cur + 1 : 0, "", "Next page"));
        bar.appendChild(nav);
      }
      draw();
    });
  }

  /* ---------------- compact table toolbar: Search · Filters ▾ · Rows · Download ▾ (Security Events, Security Alerts) ---------------- */
  function esc(t) { return String(t).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function dval(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
  function tval(d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()); }
  function stamp(d) { return "" + d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + "-" + pad(d.getHours()) + pad(d.getMinutes()); }
  function tzLabel() {
    var o = -new Date().getTimezoneOffset(), h = Math.floor(Math.abs(o) / 60), m = Math.abs(o) % 60;
    return "Local time (UTC" + (o < 0 ? "-" : "+") + h + (m ? ":" + pad(m) : "") + ")";
  }
  function fbar(box) {
    if (box._fb) return; box._fb = 1;
    var kind = box.dataset.kind, chips = box.nextElementSibling;
    var fbtn = $(".fbtn", box), fpop = $(".fpop", box), dbtn = $(".dbtn", box), dpop = $(".dpop", box);
    var sels = $$(".fpop select[name]", box);
    function fire() { box.dispatchEvent(new Event("input", { bubbles: true })); }
    function close(p, b) { p.hidden = true; b.setAttribute("aria-expanded", "false"); }
    function open(p, b) { close(fpop, fbtn); close(dpop, dbtn); p.hidden = false; b.setAttribute("aria-expanded", "true"); }
    function render() {
      var on = sels.filter(function (s) { return s.value; });
      var n = $(".fbn", box); n.textContent = on.length; n.hidden = !on.length;
      fbtn.classList.toggle("on", !!on.length);
      chips.hidden = !on.length;
      chips.innerHTML = on.map(function (s) {
        var lbl = s.parentNode.firstChild.textContent.trim(), txt = s.options[s.selectedIndex].text;
        return '<span class="fchip">' + esc(lbl) + ": <b>" + esc(txt) + '</b><button type="button" data-clr="' + esc(s.name) + '" aria-label="Remove ' + esc(lbl) + ' filter">×</button></span>';
      }).join("") + (on.length ? '<button type="button" class="fclr" data-clr="*">Clear all</button>' : "");
    }
    chips.addEventListener("click", function (e) {
      var b = e.target.closest("[data-clr]"); if (!b) return;
      sels.forEach(function (s) { if (b.dataset.clr === "*" || s.name === b.dataset.clr) s.value = ""; });
      render(); fire();
    });
    fbtn.onclick = function () { if (fpop.hidden) open(fpop, fbtn); else close(fpop, fbtn); };
    fpop.addEventListener("click", function (e) {
      var x = e.target.closest("[data-fx]"); if (!x) return;
      if (x.dataset.fx === "reset") { sels.forEach(function (s) { s.value = ""; }); render(); fire(); }
      else close(fpop, fbtn);
    });
    sels.forEach(function (s) { s.addEventListener("change", render); });

    /* download panel */
    var st = { q: "24h", fmt: "csv", scope: "cur" }, estT;
    var noun = kind === "events" ? "events" : "alerts";
    function range() {
      if (st.q !== "custom") {
        var b = new Date(), h = { "1h": 1, "24h": 24, "7d": 168 }[st.q];
        return { a: new Date(b - h * 3600e3), b: b };
      }
      var v = function (k) { return $("[data-d=" + k + "]", dpop).value; };
      var a = v("fd") && v("ft") ? new Date(v("fd") + "T" + v("ft")) : null, b = v("td") && v("tt") ? new Date(v("td") + "T" + v("tt")) : null;
      return { a: a, b: b };
    }
    function check(r) {
      if (!r.a || !r.b || isNaN(r.a) || isNaN(r.b)) return "Fill in the start and end date and time.";
      if (r.a >= r.b) return "The start must be before the end.";
      if (r.b - r.a > 31 * 864e5) return "Choose a range up to 31 days.";
      return "";
    }
    function params(r, extra) {
      var q = st.scope === "cur" ? new URLSearchParams(location.search) : new URLSearchParams();
      ["page", "sel", "per", "partial"].forEach(function (k) { q.delete(k); });
      if (st.scope === "cur") $$("input[name],select[name]", box).forEach(function (i) { if (i.name !== "per") { if (i.value) q.set(i.name, i.value); else q.delete(i.name); } });
      q.set("from", Math.floor(r.a / 1000)); q.set("to", Math.floor(r.b / 1000)); q.set("scope", st.scope); q.set("fmt", st.fmt);
      Object.keys(extra || {}).forEach(function (k) { q.set(k, extra[k]); });
      return box.dataset.export + "?" + q.toString();
    }
    function estimate() {
      var r = range(), err = check(r), e = $(".derr", dpop), c = $(".dcnt", dpop);
      e.textContent = err; e.hidden = !err; $(".dgo", dpop).disabled = !!err;
      if (err) { c.textContent = ""; return; }
      c.textContent = "Counting…"; clearTimeout(estT);
      estT = setTimeout(function () {
        fetch(params(r, { count: 1 }), { credentials: "same-origin" }).then(function (x) { return x.json(); }).then(function (j) {
          c.textContent = j.err ? "" : "~" + (j.n || 0).toLocaleString("en-US") + " rows";
        }).catch(function () { c.textContent = ""; });
      }, 200);
    }
    function drawD() {
      var now = new Date(), a = new Date(now - 3600e3);
      dpop.innerHTML = '<h3>Download ' + noun + '</h3><div class="dl">Quick range</div><div class="pills" role="group" aria-label="Quick range">' +
        [["1h", "1 hour"], ["24h", "24 hours"], ["7d", "7 days"], ["custom", "Custom"]].map(function (p) {
          return '<button type="button" class="pill' + (st.q === p[0] ? " on" : "") + '" data-q="' + p[0] + '" aria-pressed="' + (st.q === p[0]) + '">' + p[1] + "</button>";
        }).join("") + "</div>" +
        (st.q === "custom" ? '<div class="pg2"><label>From date<input type="date" data-d="fd" value="' + dval(a) + '"></label><label>Time<input type="time" data-d="ft" value="' + tval(a) +
          '"></label><label>To date<input type="date" data-d="td" value="' + dval(now) + '"></label><label>Time<input type="time" data-d="tt" value="' + tval(now) + '"></label></div>' : "") +
        '<p class="dtz">' + tzLabel() + '</p><div class="pg2"><label>Format<select data-d="fmt"><option value="csv">CSV</option><option value="json"' + (st.fmt === "json" ? " selected" : "") +
        '>JSON</option></select></label><label>Scope<select data-d="scope"><option value="cur">Current filters</option><option value="all"' + (st.scope === "all" ? " selected" : "") +
        '>All</option></select></label></div><p class="derr" role="alert" hidden></p><div class="pft"><span class="dcnt"></span><button type="button" class="btn" data-dx="cancel">Cancel</button><button type="button" class="btn dgo" data-dx="go">Download</button></div>';
      estimate();
    }
    /* the panel's own fields must not trigger the table filter */
    dpop.addEventListener("input", function (e) { e.stopPropagation(); var d = e.target.dataset.d; if (d === "fmt" || d === "scope") st[d] = e.target.value; estimate(); });
    dpop.addEventListener("click", function (e) {
      var p = e.target.closest("[data-q]"); if (p) { st.q = p.dataset.q; drawD(); return; }
      var x = e.target.closest("[data-dx]"); if (!x) return;
      if (x.dataset.dx === "cancel") { close(dpop, dbtn); return; }
      var r = range(); if (check(r)) return;
      x.disabled = true;
      fetch(params(r), { credentials: "same-origin" }).then(function (y) { return y.json(); }).then(function (j) {
        x.disabled = false;
        if (j.err) { var er = $(".derr", dpop); er.textContent = j.err; er.hidden = false; return; }
        if (!j.n) { flash("No " + noun + " in this range"); return; }
        var cols = Object.keys(j.rows[0]), body, type;
        if (st.fmt === "json") { body = JSON.stringify(j.rows, null, 2); type = "application/json"; }
        else {
          var cell = function (v) { v = v == null ? "" : String(v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
          body = "﻿" + [cols.map(cell).join(",")].concat(j.rows.map(function (o) { return cols.map(function (c) { return cell(o[c]); }).join(","); })).join("\r\n");
          type = "text/csv;charset=utf-8";
        }
        var href = URL.createObjectURL(new Blob([body], { type: type })), an = document.createElement("a");
        an.href = href; an.download = "apsovia-security-" + noun + "_" + stamp(r.a) + "_to_" + stamp(r.b) + "." + st.fmt;
        document.body.appendChild(an); an.click(); document.body.removeChild(an);
        setTimeout(function () { URL.revokeObjectURL(href); }, 1000);
        flash("Download ready: " + j.n.toLocaleString("en-US") + " rows"); close(dpop, dbtn);
      }).catch(function () { x.disabled = false; flash("Download failed, try again"); });
    });
    dbtn.onclick = function () { if (dpop.hidden) { open(dpop, dbtn); drawD(); } else close(dpop, dbtn); };
    document.addEventListener("click", function (e) {
      if (!box.isConnected) return;
      if (!fpop.hidden && !e.target.closest(".fpop") && !fbtn.contains(e.target)) close(fpop, fbtn);
      if (!dpop.hidden && !e.target.closest(".dpop") && !dbtn.contains(e.target)) close(dpop, dbtn);
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && box.isConnected) { close(fpop, fbtn); close(dpop, dbtn); } });
    render();
  }

  /* ---------------- sidebar menu search: type to filter, Enter opens the first match, "/" focuses ---------------- */
  (function () {
    var q = $("#nsq"); if (!q) return;
    function items() { return $$("#nav > button, #nav > .fw"); }
    function run() {
      var v = q.value.trim().toLowerCase(), first = null;
      items().forEach(function (el) {
        var b = el.matches("button") ? el : el.querySelector("button");
        var txt = ((b.dataset.tip || "") + " " + (b.dataset.kw || "")).toLowerCase();
        var hit = !v || txt.indexOf(v) >= 0;
        el.hidden = !hit; b.classList.toggle("nhit", !!v && hit && !first);
        if (v && hit && !first) first = b;
      });
      $$("#nav > .ng").forEach(function (g) {
        var n = g.nextElementSibling, any = false;
        while (n && !n.classList.contains("ng")) { if (!n.hidden) any = true; n = n.nextElementSibling; }
        g.hidden = !!v && !any;
      });
      $("#nsx").hidden = !v || !!first;
      return first;
    }
    q.addEventListener("input", run);
    q.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { var f = run(); if (f) { e.preventDefault(); f.click(); } }
      if (e.key === "Escape") { q.value = ""; run(); q.blur(); }
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement || {}).tagName || "") && !document.documentElement.classList.contains("sb-c")) { e.preventDefault(); q.focus(); }
    });
  })();

  function initPage() {
    pageTables();
    reopenBar();
    markOpenAlert();
    lockDenied();
    $$(".fbar").forEach(fbar); bindFilters(); bindDlp(); if (enc) drawEnc(null); second();
    if (location.hash && !initPage.done) { var t = document.querySelector(location.hash); if (t) t.scrollIntoView({ block: "start" }); }
    initPage.done = true;
  }
  initPage();
})();
