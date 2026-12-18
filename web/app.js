(function () {
  "use strict";

  var REG_ORDER = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP", "EFLAGS"];
  var WINDOW = 200;

  var T = null;          // whole trace
  var S = [];            // steps
  var REGS = [];         // full register set per step (reconstructed from deltas)
  var STACK = [];        // stack rows per step (carried forward)
  var API_IDX = [];      // steps that are API calls
  var EV_IDX = [];       // steps with events or API calls
  var cur = 0;
  var timer = null;
  var running = false;
  var openGhost = {};
  var el = {};

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  // ---------------------------------------------------------------- load

  function adaptV1(t) {
    // traces from the old demo engine (engine/engine.py)
    var steps = t.steps.map(function (s) {
      var n = { addr: s.addr, bytes: s.bytes, text: s.mnemonic, note: s.note, regs: s.regs };
      if (s.stack) n.stack = s.stack.map(function (r) { return [r.addr, r.value]; });
      if (s.mem) n.mem = [{ addr: s.mem.addr, old: s.mem.from, new: s.mem.to, ascii: s.mem.char }];
      if (s.apiCall) n.api = { kind: "api", api: s.apiCall.name, name: s.apiCall.name, args: [], detail: s.apiCall.detail, modeled: true };
      if (s.isBranch) n.branch = { taken: true, alt: (s.branchGhost && s.branchGhost[0] || {}).addr,
        ghost: (s.branchGhost || []).map(function (g) { return { addr: g.addr, bytes: g.bytes, text: g.mnemonic }; }),
        ghostEnd: s.branchGhostNote };
      if (s.final) n.final = true;
      return n;
    });
    return { schema: 1, meta: t.meta, steps: steps, events: [], env: null, stop: { reason: "end of demo trace", detail: "" } };
  }

  function prepare(t) {
    if (!t.schema) t = adaptV1(t);
    T = t;
    S = t.steps || [];
    REGS = new Array(S.length);
    STACK = new Array(S.length);
    API_IDX = [];
    EV_IDX = [];
    var regs = {}, stack = [];
    for (var i = 0; i < S.length; i++) {
      var s = S[i];
      if (s.regs) {
        regs = s.regs;
      } else if (s.rd && Object.keys(s.rd).length) {
        regs = Object.assign({}, regs, s.rd);
      }
      REGS[i] = regs;
      if (s.stack) stack = s.stack;
      STACK[i] = stack;
      if (s.api && s.api.kind === "api") API_IDX.push(i);
      if (s.events || s.api || s.exception) EV_IDX.push(i);
    }
  }

  var hooks = { load: [], render: [] };

  function loadTrace(t, startAt) {
    stopRun();
    openGhost = {};
    prepare(t);
    var m = T.meta || {};
    el.subtitle.textContent = [m.sample, m.os_label, m.preset ? "preset: " + m.preset : null,
      S.length + " steps"].filter(Boolean).join("  ·  ");
    el.scrub.max = Math.max(S.length - 1, 0);
    renderEnv();
    renderApiList();
    renderEventList();
    hooks.load.forEach(function (f) { try { f(T); } catch (e) { console.error(e); } });
    go(startAt || 0);
  }

  function hashParams() {
    var out = {};
    (location.hash || "").replace(/^#/, "").split("&").forEach(function (kv) {
      var p = kv.split("=");
      if (p[0]) out[decodeURIComponent(p[0])] = decodeURIComponent(p[1] || "");
    });
    return out;
  }

  function load() {
    var hp = hashParams();
    var start = hp.step ? parseInt(hp.step, 10) : 0;
    if (window.EMBEDDED_TRACE) { loadTrace(window.EMBEDDED_TRACE, start); return; }
    var url = hp.s ? "api/trace?session=" + encodeURIComponent(hp.s) : "trace.json";
    fetch(url, { cache: "no-store" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (t) { loadTrace(t, start); })
      .catch(function (err) {
        el.statusText.textContent = "NO TRACE";
        el.traceList.innerHTML = '<div class="empty-hint">Could not load ' + esc(url) + " (" + esc(err.message) +
          "). Run a sample from the Sessions tab (server mode), open a trace file there, or generate one with: " +
          "python3 -m engine.run samples/stager_hash.bin -o web/trace.json</div>";
        hooks.load.forEach(function (f) { try { f(null); } catch (e) { console.error(e); } });
      });
  }

  // ---------------------------------------------------------- navigation

  function go(i) {
    if (!S.length) return;
    cur = Math.max(0, Math.min(S.length - 1, i));
    render();
  }

  function nextIn(list, dir) {
    if (dir > 0) {
      for (var k = 0; k < list.length; k++) if (list[k] > cur) return list[k];
    } else {
      for (var j = list.length - 1; j >= 0; j--) if (list[j] < cur) return list[j];
    }
    return null;
  }

  function stopRun() {
    running = false;
    if (timer) { clearInterval(timer); timer = null; }
    renderStatus();
  }

  function bpHit(i) { return window.ST && window.ST.bpAt ? window.ST.bpAt(i) : false; }

  function startRun() {
    if (cur >= S.length - 1) return;
    running = true;
    var v = el.speed.value;
    var turbo = v === "turbo";
    var first = true;
    timer = setInterval(function () {
      if (cur >= S.length - 1) { stopRun(); return; }
      var n = turbo ? 97 : 1, i = cur;
      for (var k = 0; k < n && i < S.length - 1; k++) {
        i++;
        if (!(first && k === 0) && bpHit(i)) { go(i); stopRun(); toast("breakpoint: " + bpHit(i)); return; }
      }
      first = false;
      go(i);
      if (cur >= S.length - 1) stopRun();
    }, turbo ? 30 : parseInt(v, 10));
    renderStatus();
  }

  function toast(msg) {
    var t = $("toast");
    if (!t) return;
    t.textContent = msg;
    t.className = "toast show";
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.className = "toast"; }, 2600);
  }

  // ------------------------------------------------------------- render

  function render() {
    renderStatus();
    renderProgress();
    renderRegs();
    renderCurrent();
    renderTrace();
    renderStack();
    renderMem();
    markLists();
    hooks.render.forEach(function (f) { try { f(cur); } catch (e) { console.error(e); } });
  }

  function renderStatus() {
    var atEnd = cur >= S.length - 1;
    var color = running ? "#7CFFB2" : (atEnd ? "#f87171" : "#fbbf24");
    el.statusDot.style.background = color;
    el.statusText.textContent = running ? "RUNNING" : (atEnd ? "STOPPED" : "PAUSED");
    el.statusText.style.color = color;
    el.btnRun.textContent = running ? "PAUSE" : "RUN";
    el.btnRun.className = "btn " + (running ? "btn-pause" : "btn-run");
  }

  function renderProgress() {
    var s = S[cur];
    el.progressLabel.textContent = "step " + cur + " / " + (S.length - 1);
    el.addrLabel.textContent = s.addr;
    el.scrub.value = cur;
    if (cur >= S.length - 1 && T.stop) {
      el.stopBanner.textContent = "Stopped: " + T.stop.reason + (T.stop.detail ? " (" + T.stop.detail + ")" : "");
      el.stopBanner.className = "stop-banner show";
    } else {
      el.stopBanner.className = "stop-banner";
    }
  }

  function renderRegs() {
    var r = REGS[cur] || {};
    var p = cur > 0 ? REGS[cur - 1] : r;
    var html = "";
    REG_ORDER.forEach(function (n) {
      var v = r[n] || "—";
      var changed = p && p !== r && p[n] !== undefined && p[n] !== v;
      html += '<div class="reg-cell"><span class="reg-label">' + n + '</span><span class="reg-value' +
        (changed ? " changed" : "") + '">' + esc(v) + "</span></div>";
    });
    el.regGrid.innerHTML = html;
  }

  function ghostOf(i) {
    var b = S[i].branch;
    if (!b) return null;
    if (b.ghost) return { rows: b.ghost, end: b.ghostEnd, ref: null };
    if (b.ghostRef !== undefined && S[b.ghostRef] && S[b.ghostRef].branch) {
      var g = S[b.ghostRef].branch;
      return { rows: g.ghost || [], end: g.ghostEnd, ref: b.ghostRef };
    }
    return null;
  }

  function ghostHtml(i) {
    var g = ghostOf(i);
    var b = S[i].branch;
    if (!g) return "";
    var h = '<div class="branch-ghost"><div class="ghost-title">Untaken path from ' + esc(b.alt) +
      (g.ref !== null ? ' <span class="hint">(same branch as step ' + g.ref + ', ghost shown from there)</span>' : "") + "</div>";
    g.rows.forEach(function (row) {
      h += '<div class="ghost-row"><span class="ghost-addr">' + esc(row.addr) + '</span><span class="ghost-bytes">' +
        esc(row.bytes || "") + "</span><span>" + esc(row.text) + "</span></div>";
    });
    if (g.end) h += '<div class="ghost-note">ghost path ' + esc(g.end) + "</div>";
    return h + "</div>";
  }

  function renderCurrent() {
    var s = S[cur];
    el.curText.textContent = (s.label ? s.label + ": " : "") + (s.text || "");
    var cb = $("confBadge");
    if (cb) {
      if (s.cf !== undefined && s.cf < 1) {
        cb.innerHTML = '<span class="conf conf-' + (s.cf < 0.5 ? "low" : "mid") + '" title="' + esc(s.cfr || "") +
          '">confidence ' + Math.round(s.cf * 100) + "%: " + esc(s.cfr || "") + "</span>";
      } else cb.textContent = s.forced ? "(forked here)" : "";
    }
    el.noteLine.innerHTML = s.note ? '<span class="note-prefix">&gt;</span>' + esc(s.note) : "";
    var h = "";
    if (s.api) {
      var a = s.api;
      if (a.args && a.args.length) {
        h += '<table class="args">';
        a.args.forEach(function (x) {
          h += "<tr><td>" + esc(x.name) + "</td><td>" + esc(x.value) + "</td><td>" + esc(x.text || "") + "</td></tr>";
        });
        h += "</table>";
      }
      if (a.ret !== undefined) h += '<div class="kv">returns <b>0x' + (a.ret >>> 0).toString(16).toUpperCase() + "</b>" +
        (a.category ? ' · <span class="cat cat-' + esc(a.category) + '">' + esc(a.category) + "</span>" : "") +
        (a.modeled === false ? ' · <span class="warn">not modeled</span>' : "") + "</div>";
      (a.notes || []).forEach(function (n) { h += '<div class="flag">' + esc(n) + "</div>"; });
      (a.iocs || []).forEach(function (n) { h += '<div class="ioc">' + esc(n.type) + ": " + esc(n.value) + "</div>"; });
    }
    if (s.branch) {
      h += '<div class="kv">branch <b>' + (s.branch.taken ? "taken" : "not taken") + "</b> → " +
        esc(s.branch.taken ? s.branch.target : s.branch.fallthrough) + "</div>";
      h += ghostHtml(cur);
    }
    (s.events || []).forEach(function (e) {
      h += '<div class="flag">' + esc(e.kind) + (e.detail ? ": " + esc(e.detail) : (e.name ? ": " + esc(e.name) : "")) + "</div>";
    });
    el.curDetail.innerHTML = h;
  }

  function rowClass(s) {
    if (s.api) return " api-row";
    if (s.exception) return " exc-row";
    if (s.branch) return " branch-row";
    return "";
  }

  function renderTrace() {
    var start = Math.max(0, cur - WINDOW + 1);
    var html = "";
    if (start > 0) html += '<div class="empty-hint">… ' + start + " earlier steps (use the slider to go back)</div>";
    for (var i = start; i <= cur; i++) {
      var s = S[i];
      var isCur = i === cur;
      html += '<div class="trace-item"><div class="trace-row' + (isCur ? " current" : "") + rowClass(s) +
        '" data-i="' + i + '"><span class="trace-idx">' + i + '</span><span class="trace-addr">' + esc(s.addr) +
        '</span><span class="trace-bytes">' + esc(s.bytes || "") + '</span><span class="trace-mnem">' +
        esc(s.text || "") + "</span></div>";
      if (s.branch && !isCur && ghostOf(i)) {
        var open = !!openGhost[i];
        html += '<button class="branch-toggle' + (open ? " open" : "") + '" data-g="' + i + '">' +
          (open ? "hide untaken path" : "show untaken path") + "</button>";
        if (open) html += ghostHtml(i);
      }
      html += "</div>";
    }
    el.traceList.innerHTML = html;
    el.traceList.scrollTop = el.traceList.scrollHeight;
  }

  function renderStack() {
    var rows = STACK[cur] || [];
    if (!rows.length) { el.stackList.innerHTML = '<div class="empty-hint">—</div>'; return; }
    el.stackList.innerHTML = rows.map(function (r, k) {
      return '<div class="stack-row' + (k === 0 ? " top" : "") + '"><span>' + esc(r[0]) + "</span><span>" + esc(r[1]) + "</span></div>";
    }).join("");
  }

  function renderMem() {
    var out = [];
    for (var i = cur; i >= 0 && i > cur - 4000 && out.length < 12; i--) {
      var m = S[i].mem;
      if (m) for (var k = m.length - 1; k >= 0 && out.length < 12; k--) out.push({ w: m[k], i: i });
    }
    if (!out.length) { el.memList.innerHTML = '<div class="empty-hint">no writes yet</div>'; return; }
    el.memList.innerHTML = out.map(function (e, n) {
      return '<div class="mem-entry' + (n === 0 && e.i === cur ? " latest" : "") + '"><span class="mem-badge">W</span><div>' +
        '<div class="mem-addr">' + esc(e.w.addr) + ' <span class="hint">step ' + e.i + "</span></div>" +
        '<div class="mem-bytes">' + esc(e.w.new) + ' <span class="mem-char">' + esc(e.w.ascii || "") + "</span></div></div></div>";
    }).join("");
  }

  function renderApiList() {
    el.apiCount.textContent = "(" + API_IDX.length + ")";
    if (!API_IDX.length) { el.apiList.innerHTML = '<div class="empty-hint">no API calls</div>'; return; }
    el.apiList.innerHTML = API_IDX.map(function (i) {
      var a = S[i].api;
      return '<div class="api-entry" data-i="' + i + '"><span class="api-badge cat-' + esc(a.category || "misc") + '">' +
        esc((a.category || "api").slice(0, 1).toUpperCase()) + '</span><div><div class="api-name">' + esc(a.api) +
        ' <span class="hint">#' + i + "</span></div>" + '<div class="api-detail">' + esc(a.detail || S[i].text) + "</div></div></div>";
    }).join("");
  }

  var EV_KINDS = { exception: 1, exception_resume: 1, enter_code: 1, getpc: 1, vm_probe: 1, syscall: 1, thread: 1, module: 1 };

  function renderEventList() {
    var evs = (T.events || []).filter(function (e) { return EV_KINDS[e.kind] || (e.kind === "cpuid"); }).slice(0, 400);
    el.evCount.textContent = "(" + evs.length + ")";
    if (!evs.length) { el.eventList.innerHTML = '<div class="empty-hint">no events</div>'; return; }
    el.eventList.innerHTML = evs.map(function (e) {
      var text = e.detail || e.name || (e.kind === "cpuid" ? "cpuid leaf 0x" + e.leaf.toString(16) : e.kind);
      return '<div class="api-entry" data-i="' + e.step + '"><span class="api-badge ev">' + esc(e.kind.slice(0, 1).toUpperCase()) +
        '</span><div><div class="api-name">' + esc(e.kind) + ' <span class="hint">#' + e.step + '</span></div><div class="api-detail">' +
        esc(text) + "</div></div></div>";
    }).join("");
  }

  function markLists() {
    [el.apiList, el.eventList].forEach(function (list) {
      var items = list.querySelectorAll(".api-entry");
      for (var k = 0; k < items.length; k++) {
        var i = parseInt(items[k].getAttribute("data-i"), 10);
        items[k].classList.toggle("future", i > cur);
        items[k].classList.toggle("at", i === cur);
      }
    });
  }

  function section(title, items, fmt) {
    if (!items || !items.length) return "";
    return '<div class="env-sec"><div class="env-title">' + esc(title) + "</div>" +
      items.map(function (x) { return '<div class="env-item">' + fmt(x) + "</div>"; }).join("") + "</div>";
  }

  function renderEnv() {
    var e = T.env;
    if (!e) { el.envPanel.innerHTML = '<div class="empty-hint">not available for this trace</div>'; return; }
    var p = e.profile || {};
    var h = '<div class="env-sec"><div class="env-title">Machine</div><div class="env-item">' + esc(p.os) + " · " +
      esc(p.preset) + (p.vm ? " · VM: " + esc(p.vm) : "") + (p.debugger ? " · debugger attached" : "") +
      " · network: " + esc(p.network) + "</div></div>";
    h += section("Processes started", e.processes, function (x) {
      return esc(x.command_line || x.application) + (x.io_redirected_to_socket ? ' <span class="warn">shell over ' + esc(x.io_redirected_to_socket) + "</span>" : "");
    });
    h += section("Files written", e.files_written, function (x) {
      return esc(x.path) + ' <span class="hint">' + x.size + " bytes" + (x.deleted ? ", deleted" : "") + "</span>";
    });
    h += section("Registry written", e.registry_written, function (x) {
      return esc(x.key) + Object.keys(x.values).map(function (k) { return "<br>&nbsp;&nbsp;" + esc(k) + " = " + esc(x.values[k]); }).join("");
    });
    h += section("Network", e.network, function (x) {
      return esc(x.remote || x.bound || "?") + ' <span class="hint">' + x.sent_bytes + " bytes sent</span>" +
        (x.sent ? '<div class="sent">' + esc(x.sent.slice(0, 160)) + "</div>" : "");
    });
    h += section("Injection", e.injections, function (x) { return esc(x.action) + " → " + esc(x.target || x.address || ""); });
    h += section("Memory allocated", e.allocations, function (x) {
      return esc(x.base) + " " + x.size + " bytes " + esc(x.prot.join("→")) + " via " + esc(x.source) +
        (x.executed ? ' <span class="warn">executed</span>' : "");
    });
    h += section("Mutexes", e.mutexes, function (x) { return esc(x); });
    var um = Object.keys(e.unmodeled_apis || {});
    h += section("APIs not modeled (default return used)", um, function (x) { return esc(x) + " ×" + e.unmodeled_apis[x]; });
    if (e.sleep_ms) h += section("Time skipped", [e.sleep_ms], function (x) { return x + " ms of Sleep fast-forwarded"; });
    el.envPanel.innerHTML = h;
  }

  // -------------------------------------------------------------- wiring

  function wire() {
    ["subtitle", "statusDot", "statusText", "btnStep", "btnRun", "speed", "btnPrevApi", "btnNextApi", "btnNextEvent",
      "btnReset", "btnEnd", "progressLabel", "scrub", "addrLabel", "stopBanner", "regGrid", "curText", "noteLine",
      "curDetail", "traceList", "stackList", "memList", "apiList", "apiCount", "eventList", "evCount", "envPanel"
    ].forEach(function (id) { el[id] = $(id); });

    el.btnStep.onclick = function () { stopRun(); go(cur + 1); };
    $("btnBack").onclick = function () { stopRun(); go(cur - 1); };
    el.btnRun.onclick = function () { if (running) stopRun(); else startRun(); };
    el.speed.onchange = function () { if (running) { stopRun(); startRun(); } };
    el.btnReset.onclick = function () { stopRun(); openGhost = {}; go(0); };
    el.btnEnd.onclick = function () { stopRun(); go(S.length - 1); };
    el.btnNextApi.onclick = function () { stopRun(); var n = nextIn(API_IDX, 1); if (n !== null) go(n); };
    el.btnPrevApi.onclick = function () { stopRun(); var n = nextIn(API_IDX, -1); if (n !== null) go(n); };
    el.btnNextEvent.onclick = function () { stopRun(); var n = nextIn(EV_IDX, 1); if (n !== null) go(n); };
    el.scrub.oninput = function () { stopRun(); go(parseInt(el.scrub.value, 10)); };
    el.traceList.addEventListener("click", function (ev) {
      var b = ev.target.closest(".branch-toggle");
      if (b) { var g = b.getAttribute("data-g"); openGhost[g] = !openGhost[g]; renderTrace(); return; }
      var r = ev.target.closest(".trace-row");
      if (r) { stopRun(); go(parseInt(r.getAttribute("data-i"), 10)); }
    });
    [el.apiList, el.eventList].forEach(function (list) {
      list.addEventListener("click", function (ev) {
        var it = ev.target.closest(".api-entry");
        if (it) { stopRun(); go(parseInt(it.getAttribute("data-i"), 10)); }
      });
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.target.tagName === "INPUT" || ev.target.tagName === "SELECT" || ev.target.tagName === "TEXTAREA") return;
      if (ev.key === "ArrowRight") { stopRun(); go(cur + 1); ev.preventDefault(); }
      else if (ev.key === "ArrowLeft") { stopRun(); go(cur - 1); ev.preventDefault(); }
      else if (ev.key === " ") { if (running) stopRun(); else startRun(); ev.preventDefault(); }
      else if (ev.key === "F9" && window.ST.jumpBp) { window.ST.jumpBp(ev.shiftKey ? -1 : 1); ev.preventDefault(); }
    });
  }

  window.ST = {
    get T() { return T; }, get S() { return S; }, get REGS() { return REGS; }, get cur() { return cur; },
    go: function (i) { stopRun(); go(i); }, loadTrace: loadTrace, hooks: hooks, esc: esc, toast: toast,
    stop: stopRun, hashParams: hashParams, API_IDX: function () { return API_IDX; }
  };

  document.addEventListener("DOMContentLoaded", function () {
    wire();
    if (window.ST_INIT) window.ST_INIT();
    load();
  });
})();
