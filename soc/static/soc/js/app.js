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
    return (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) && a.type !== "checkbox") || isOpen("#np") || isOpen(".fly");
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

  function initPage() {
    pageTables();
    reopenBar();
    markOpenAlert();
    lockDenied();
    bindFilters(); bindDlp(); if (enc) drawEnc(null); second();
    if (location.hash && !initPage.done) { var t = document.querySelector(location.hash); if (t) t.scrollIntoView({ block: "start" }); }
    initPage.done = true;
  }
  initPage();
})();
