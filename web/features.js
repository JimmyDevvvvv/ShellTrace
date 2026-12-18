/* ShellTrace UI features on top of app.js (window.ST):
   tabs, timeline strip, breakpoints, bookmarks, hex view, forks/replay,
   detection graph + CFG heatmap, path explorer, report, diff, library, sessions. */
(function () {
  "use strict";

  var SERVER = false;
  var ST = null;
  var esc = null;
  var BPS = [];             // {id, kind, a, b, on}
  var BP_HITS = {};         // step -> label
  var BP_SORTED = [];
  var MARKS = [];           // {step, note}
  var CHECK_AT = {};        // step -> check
  var LOOP_AT = [];
  var addrToBlock = {};
  var graphMode = "story";
  var hexState = { addr: null, follow: true };
  var STRIP = null;         // precomputed strip buckets

  function $(id) { return document.getElementById(id); }
  function h(tag, attrs, html) {
    var e = document.createElement(tag);
    for (var k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (html !== undefined) e.innerHTML = html;
    return e;
  }
  function num(x) { if (x === undefined || x === null || x === "") return NaN; return parseInt(String(x).trim(), String(x).trim().match(/^-?0x/i) ? 16 : 10); }
  function hex8(n) { return "0x" + ("00000000" + (n >>> 0).toString(16).toUpperCase()).slice(-8); }
  function api(path, body) {
    var opt = body ? { method: "POST", headers: { "content-type": "application/json", "X-ShellTrace": "1" },
                       body: JSON.stringify(body) } : { headers: { "X-ShellTrace": "1" } };
    return fetch("api/" + path, opt).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ("HTTP " + r.status)); return j; });
    });
  }
  function download(name, text, type) {
    var b = new Blob([text], { type: type || "text/plain" });
    var a = h("a", { href: URL.createObjectURL(b), download: name });
    document.body.appendChild(a); a.click(); a.remove();
  }
  function busy(msg) { ST.toast(msg); document.body.classList.add("busy"); }
  function idle() { document.body.classList.remove("busy"); }
  function A() { return (ST.T && ST.T.analysis) || null; }
  function sha() { return ST.T && ST.T.meta ? ST.T.meta.sha256 || ST.T.meta.sample : "none"; }
  function store(k, v) { try { localStorage.setItem("st:" + k + ":" + sha(), JSON.stringify(v)); } catch (e) { /* storage unavailable */ } }
  function recall(k) { try { return JSON.parse(localStorage.getItem("st:" + k + ":" + sha()) || "null"); } catch (e) { return null; } }

  // ======================================================== tabs
  function showTab(name) {
    var tabs = document.querySelectorAll(".tab");
    for (var i = 0; i < tabs.length; i++) tabs[i].classList.toggle("active", tabs[i].getAttribute("data-tab") === name);
    var panes = document.querySelectorAll(".tabpane");
    for (var j = 0; j < panes.length; j++) panes[j].classList.toggle("active", panes[j].id === "pane-" + name);
    if (name === "graph") renderGraph();
    if (name === "library" && SERVER) libList();
    if (name === "sessions") renderSessions();
  }

  // ======================================================== timeline strip
  function buildStrip() {
    var S = ST.S, a = A(), W = 1200;
    var n = S.length || 1;
    var b = [];
    for (var k = 0; k < W; k++) b.push({ api: 0, chk: 0, exc: 0, stage: 0, low: 0, cnt: 0, bp: 0, mark: 0 });
    function at(i) { return b[Math.min(W - 1, Math.floor(i * W / n))]; }
    for (var i = 0; i < S.length; i++) {
      var s = S[i], x = at(i);
      x.cnt++;
      if (s.api && s.api.kind === "api") x.api++;
      if (s.exception) x.exc++;
      if (s.cf !== undefined && s.cf < 1) x.low++;
    }
    (ST.T.stages || []).slice(1).forEach(function (st) { at(st.step).stage++; });
    if (a) (a.checks || []).forEach(function (c) { if (c.kind && c.kind !== "resolver") at(c.step).chk++; });
    STRIP = { b: b, W: W, n: n, at: at };
  }

  function drawStrip() {
    var c = $("strip");
    if (!c || !STRIP) return;
    var w = c.clientWidth || 800, H = 34;
    if (c.width !== w) c.width = w;
    var g = c.getContext("2d");
    g.clearRect(0, 0, w, H);
    g.fillStyle = "#0a1016"; g.fillRect(0, 0, w, H);
    var b = STRIP.b, W = STRIP.W;
    function px(k) { return Math.floor(k * w / W); }
    for (var k = 0; k < W; k++) {
      var x = b[k], X = px(k), bw = Math.max(1, px(k + 1) - X);
      if (x.low) { g.fillStyle = "rgba(251,191,36," + Math.min(0.55, 0.15 + x.low / x.cnt) + ")"; g.fillRect(X, 26, bw, 8); }
    }
    function tick(k, color, y0, y1) { var X = px(k); g.fillStyle = color; g.fillRect(X, y0, Math.max(2, px(k + 1) - X), y1 - y0); }
    for (var k2 = 0; k2 < W; k2++) {
      var y = b[k2];
      if (y.api) tick(k2, "#fb923c", 2, 24);
      if (y.chk) tick(k2, "#60a5fa", 6, 20);
      if (y.exc) tick(k2, "#f87171", 0, 26);
      if (y.stage) tick(k2, "#7CFFB2", 0, 26);
    }
    BP_SORTED.forEach(function (i) { var k = Math.min(W - 1, Math.floor(i * W / STRIP.n)); tick(k, "#f472b6", 0, 5); });
    MARKS.forEach(function (m) { var k = Math.min(W - 1, Math.floor(m.step * W / STRIP.n)); tick(k, "#e5e7eb", 22, 34); });
    var cx = Math.floor(ST.cur * w / STRIP.n);
    g.fillStyle = "#22d3ee"; g.fillRect(cx - 1, 0, 2, H);
  }

  // ======================================================== breakpoints
  var BP_HELP = {
    addr: ["address", "", "Stops each time EIP reaches this address."],
    api: ["API name (part ok)", "", "Stops at each call, e.g. VirtualAlloc or Reg."],
    reg: ["register (EAX…)", "value (0x…)", "Stops when the register becomes this value."],
    mem: ["start address", "length (default 4)", "Stops when an instruction reads or writes this range."],
    memw: ["start address", "length (default 4)", "Stops when this range is written."],
    unresolved: ["", "", "Stops at the first API call that is not modeled or whose lookup failed."],
    event: ["event kind", "", "exception, exception_resume, enter_code, vm_probe, syscall, thread, cpuid…"],
    lowconf: ["threshold (default 0.5)", "", "Stops where a low-confidence stretch begins (value from an unmodeled API or faked syscall)."]
  };

  function bpLabel(bp) {
    switch (bp.kind) {
      case "addr": return "EIP = " + bp.a;
      case "api": return "API " + bp.a;
      case "reg": return bp.a.toUpperCase() + " = " + bp.b;
      case "mem": return "access " + bp.a + (bp.b ? " +" + bp.b : "");
      case "memw": return "write " + bp.a + (bp.b ? " +" + bp.b : "");
      case "unresolved": return "first unresolved API";
      case "event": return "event " + bp.a;
      case "lowconf": return "confidence < " + (bp.a || "0.5");
    }
    return bp.kind;
  }

  function bpHitsFor(bp) {
    var S = ST.S, R = ST.REGS, out = [];
    var A0, L, i;
    if (bp.kind === "addr") {
      A0 = num(bp.a);
      for (i = 0; i < S.length; i++) if (num(S[i].addr) === A0) out.push(i);
    } else if (bp.kind === "api") {
      var q = (bp.a || "").toLowerCase();
      for (i = 0; i < S.length; i++) { var ap = S[i].api; if (ap && ap.kind === "api" && (ap.api || ap.name || "").toLowerCase().indexOf(q) >= 0) out.push(i); }
    } else if (bp.kind === "reg") {
      var r = (bp.a || "").toUpperCase(), v = num(bp.b);
      for (i = 0; i < S.length; i++) {
        var rv = R[i] && R[i][r] !== undefined ? num(R[i][r]) : NaN;
        var pv = i && R[i - 1] && R[i - 1][r] !== undefined ? num(R[i - 1][r]) : NaN;
        if (rv === v && pv !== v) out.push(i);
      }
    } else if (bp.kind === "mem" || bp.kind === "memw") {
      A0 = num(bp.a); L = num(bp.b) || 4;
      for (i = 0; i < S.length; i++) {
        var s = S[i], hit = false;
        (s.mem || []).forEach(function (w) { var wa = num(w.addr), wl = w.len || (w.new || "").length / 2 || 1; if (wa < A0 + L && wa + wl > A0) hit = true; });
        if (!hit && bp.kind === "mem") (s.ma || []).forEach(function (m) { var ma = num(m); if (ma >= A0 - 3 && ma < A0 + L) hit = true; });
        if (hit) out.push(i);
      }
    } else if (bp.kind === "unresolved") {
      for (i = 0; i < S.length; i++) {
        var a2 = S[i].api;
        if (a2 && (a2.modeled === false || a2.kind === "autostub" || /not found|failed|unknown export/i.test(a2.detail || ""))) { out.push(i); break; }
      }
    } else if (bp.kind === "event") {
      var k = (bp.a || "").toLowerCase();
      for (i = 0; i < S.length; i++) {
        var evs = S[i].events || [];
        if ((S[i].exception && k.indexOf("exception") === 0) || evs.some(function (e) { return (e.kind || "").toLowerCase() === k; })) out.push(i);
      }
    } else if (bp.kind === "lowconf") {
      var th = parseFloat(bp.a) || 0.5, prevLow = false;
      for (i = 0; i < S.length; i++) {
        var low = S[i].cf !== undefined && S[i].cf < th;
        if (low && !prevLow) out.push(i);
        prevLow = low;
      }
    }
    return out;
  }

  function recomputeBps() {
    BP_HITS = {};
    BPS.forEach(function (bp) {
      bp.hits = bp.on ? bpHitsFor(bp) : [];
      bp.hits.forEach(function (i) { if (!BP_HITS[i]) BP_HITS[i] = bpLabel(bp); });
    });
    BP_SORTED = Object.keys(BP_HITS).map(Number).sort(function (a, b) { return a - b; });
    renderBps();
    drawStrip();
    store("bps", BPS.map(function (b) { return { kind: b.kind, a: b.a, b: b.b, on: b.on }; }));
  }

  function renderBps() {
    var list = $("bpList");
    if (!BPS.length) { list.innerHTML = '<div class="empty-hint">no breakpoints</div>'; return; }
    list.innerHTML = BPS.map(function (bp, k) {
      var nxt = bp.hits.filter(function (i) { return i > ST.cur; })[0];
      return '<div class="bp-row' + (bp.on ? "" : " off") + '"><input type="checkbox" data-bpon="' + k + '"' + (bp.on ? " checked" : "") +
        '><span class="bp-label">' + esc(bpLabel(bp)) + '</span><span class="hint">' + bp.hits.length + " hit" + (bp.hits.length === 1 ? "" : "s") +
        "</span>" + (bp.hits.length ? '<button class="mini" data-bpgo="' + (nxt !== undefined ? nxt : bp.hits[0]) + '">' + (nxt !== undefined ? "next #" + nxt : "first #" + bp.hits[0]) + "</button>" : "") +
        '<button class="mini danger" data-bpdel="' + k + '">×</button></div>';
    }).join("");
  }

  function addBp(kind, a, b) {
    BPS.push({ id: Date.now() + Math.random(), kind: kind, a: a, b: b, on: true });
    recomputeBps();
  }

  function jumpBp(dir) {
    var c = ST.cur, t = null;
    if (dir > 0) { for (var k = 0; k < BP_SORTED.length; k++) if (BP_SORTED[k] > c) { t = BP_SORTED[k]; break; } }
    else { for (var j = BP_SORTED.length - 1; j >= 0; j--) if (BP_SORTED[j] < c) { t = BP_SORTED[j]; break; } }
    if (t === null) { ST.toast(BP_SORTED.length ? "no more breakpoint hits that way" : "no breakpoints set"); return; }
    ST.go(t);
    ST.toast("breakpoint: " + BP_HITS[t]);
  }

  // ======================================================== bookmarks
  function renderMarks() {
    var el = $("markList");
    if (!el) return;
    if (!MARKS.length) { el.innerHTML = '<div class="empty-hint">no bookmarks (use "+ bookmark" in the debugger)</div>'; return; }
    el.innerHTML = MARKS.slice().sort(function (a, b) { return a.step - b.step; }).map(function (m) {
      return '<div class="bp-row"><button class="mini" data-goto="' + m.step + '">#' + m.step + '</button><span class="bp-label">' +
        esc(m.note || "") + '</span><button class="mini danger" data-markdel="' + m.step + '">×</button></div>';
    }).join("");
  }

  // ======================================================== check info / fork
  function renderCheckInfo(i) {
    var el = $("checkInfo");
    var c = CHECK_AT[i];
    var html = "";
    if (c) {
      var sv = c.solve || {};
      html += '<div class="check-card"><div class="check-title">' + esc(c.label || "branch") + "</div>";
      (c.origins || []).slice(0, 3).forEach(function (o) { html += '<div class="hint">value from: ' + esc(o.text) + "</div>"; });
      if (sv.holds) html += '<div class="kv">now: ' + esc(sv.holds) + "</div>";
      if (sv.flip) html += '<div class="kv">to flip: ' + esc(sv.flip) + "</div>";
      if (sv.patch && sv.patch.why) html += '<div class="hint">suggested patch at step ' + sv.patch.step + ": " + esc(sv.patch.why) + "</div>";
      if (SERVER) {
        html += '<div class="row-actions">';
        if (sv.patch) html += '<button class="mini" data-solve="patch">apply suggested patch & rerun</button>';
        html += '<button class="mini" data-solve="force">force the other side</button></div>';
      }
      html += "</div>";
    }
    LOOP_AT.forEach(function (l) {
      if (i >= l.first_step && i <= l.last_step && num(ST.S[i].addr) >= num(l.head || l.site) - 64) {
        if (html.indexOf(l.label) < 0) html += '<div class="loop-card">inside: ' + esc(l.label) + " · " + l.iterations +
          ' iterations <button class="mini" data-goto="' + (l.last_step + 1) + '">skip loop ▶</button></div>';
      }
    });
    el.innerHTML = html;
  }

  function renderForkPanel() {
    var el = $("forkPanel");
    var s = ST.S[ST.cur];
    if (!SERVER) {
      el.innerHTML = '<div class="empty-hint">Forks re-run the emulator, so they need the local server: <code>python3 -m engine.server</code>. ' +
        "Static mode can still browse ghost paths and the path explorer results.</div>";
      $("forkHint").textContent = "";
      return;
    }
    $("forkHint").textContent = "(re-run from step " + ST.cur + " with a change)";
    var html = "";
    if (s && s.branch) html += '<button class="mini" data-fork="force">Force the ' + (s.branch.taken ? "fall-through" : "taken") + " side of this branch</button> ";
    html += '<div class="fork-form"><select id="fkKind" class="inp"><option value="reg">set register</option><option value="flag">set flag</option>' +
      '<option value="mem">write memory</option><option value="eip">set EIP</option></select>' +
      '<input id="fkA" class="inp" placeholder="EAX / ZF / 0xADDR / 0xADDR"><input id="fkB" class="inp" placeholder="value / value / hex bytes">' +
      '<button class="mini" data-fork="patch">patch & rerun</button></div>' +
      '<div class="fork-form"><span class="hint">replay whole run on</span><select id="rpOs" class="inp"><option>winxp</option><option>win7</option><option selected>win10</option><option>win11</option></select>' +
      '<select id="rpPreset" class="inp"><option>workstation</option><option>sandbox</option><option>debugged</option></select><button class="mini" data-fork="replay">replay & diff</button></div>';
    el.innerHTML = html;
  }

  function openForkResult(t, step) {
    idle();
    ST.loadTrace(t, step || 0);
    if (t.session) location.hash = "s=" + t.session.id + "&step=" + (step || 0);
    if (t.fork_diff) renderDiff(t.fork_diff);
    ST.toast(t.fork_diff ? t.fork_diff.headline : "loaded");
  }

  function sessionId() { return ST.T && ST.T.session ? ST.T.session.id : null; }

  function doFork(body, step) {
    if (!sessionId()) { ST.toast("this trace has no server session: run it from the Sessions tab first"); return; }
    body.session = sessionId();
    busy("re-running with the change…");
    api("fork", body).then(function (t) { openForkResult(t, step); }).catch(function (e) { idle(); ST.toast("fork failed: " + e.message); });
  }

  function forkChain(steps) {
    // force several checks in a row (path explorer nodes)
    if (!sessionId()) { ST.toast("needs a server session"); return; }
    busy("forcing " + steps.length + " check(s)…");
    var sid = sessionId();
    var p = Promise.resolve(null);
    steps.forEach(function (st) {
      p = p.then(function (t) { return api("fork", { session: t ? t.session.id : sid, step: st, force: true }); });
    });
    p.then(function (t) { openForkResult(t, steps[steps.length - 1]); }).catch(function (e) { idle(); ST.toast("fork failed: " + e.message); });
  }

  function renderForkBanner() {
    var el = $("forkBanner"), t = ST.T;
    if (!t || !t.session || !t.session.parent) { el.className = "fork-banner"; return; }
    var ps = (t.session.patches || []).map(function (p) {
      return "#" + p.step + " " + (p.force_branch ? "forced branch" : p.reg ? p.reg + "=" + hex8(p.value) : p.flag ? p.flag + "=" + p.value :
        p.mem !== undefined ? "mem " + hex8(p.mem) + "=" + p.hex : p.eip !== undefined ? "EIP=" + hex8(p.eip) : "patch");
    }).join(" · ");
    el.innerHTML = "FORK of <a href=\"#s=" + esc(t.session.parent) + '" data-session="' + esc(t.session.parent) + '">' + esc(t.session.parent) +
      "</a> · changes: " + esc(ps || "different environment") + (t.fork_diff ? '<br><span class="hint">' + esc(t.fork_diff.headline) + "</span>" : "");
    el.className = "fork-banner show";
  }

  // ======================================================== hex view
  var IMAGE = [];
  function buildImage() {
    IMAGE = (ST.T.image_maps || []).map(function (m) {
      var bytes = [];
      for (var k = 0; k < m.hex.length; k += 2) bytes.push(parseInt(m.hex.substr(k, 2), 16));
      return { addr: num(m.addr), bytes: bytes, name: m.name };
    });
  }

  function staticBytes(addr, len, upto) {
    // original image bytes, then every recorded write up to and including step `upto`
    var out = new Array(len), k, i;
    for (k = 0; k < len; k++) out[k] = null;
    IMAGE.forEach(function (m) {
      for (k = 0; k < len; k++) { var o = addr + k - m.addr; if (o >= 0 && o < m.bytes.length) out[k] = m.bytes[o]; }
    });
    var S = ST.S;
    for (i = 0; i <= upto && i < S.length; i++) {
      (S[i].mem || []).forEach(function (w) {
        var wa = num(w.addr), hx = w.new || "";
        if (wa >= addr + len || wa + hx.length / 2 <= addr) return;
        if (w.len && hx.length / 2 < w.len) return; // truncated record: skip, bytes unknown
        for (var j = 0; j < hx.length / 2; j++) { var o2 = wa + j - addr; if (o2 >= 0 && o2 < len) out[o2] = parseInt(hx.substr(j * 2, 2), 16); }
      });
    }
    return out;
  }

  function hexRender(addr, after, changed, note) {
    var rows = [];
    for (var r = 0; r < after.length; r += 16) {
      var hx = "", asc = "";
      for (var c = 0; c < 16 && r + c < after.length; c++) {
        var b = after[r + c], ch = changed[r + c] ? " chg" : "";
        hx += '<span class="hb' + ch + '">' + (b === null || b === undefined ? "??" : ("0" + b.toString(16)).slice(-2)) + "</span>";
        asc += '<span class="' + ch + '">' + (b === null || b === undefined ? "·" : (b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : ".")) + "</span>";
      }
      rows.push('<div class="hex-row"><span class="hex-addr">' + hex8(addr + r) + '</span><span class="hex-bytes">' + hx + '</span><span class="hex-ascii">' + asc + "</span></div>");
    }
    $("hexView").innerHTML = rows.join("");
    $("hexRegion").textContent = note || "";
  }

  var hexTimer = null;
  function renderHex() {
    var addr = hexState.addr;
    if (addr === null) {
      // default: follow the most recent write, else the sample base
      var S = ST.S;
      for (var i = ST.cur; i >= 0 && i > ST.cur - 5000; i--) if (S[i].mem && S[i].mem.length) { addr = num(S[i].mem[S[i].mem.length - 1].addr) & ~0xF; break; }
      if (addr === null) addr = num((ST.T.meta || {}).base) || 0;
      addr = Math.max(0, addr - 16);
    }
    var len = parseInt($("hexLen").value, 10);
    $("hexAddr").placeholder = hex8(addr);
    var step = ST.cur;
    if (SERVER && sessionId()) {
      $("hexMode").textContent = "(exact memory after step " + step + "; changed bytes highlighted)";
      clearTimeout(hexTimer);
      hexTimer = setTimeout(function () {
        api("mem?session=" + sessionId() + "&step=" + step + "&addr=" + addr + "&len=" + len).then(function (m) {
          if (step !== ST.cur) return;
          var ch = {}; m.changed.forEach(function (k) { ch[k] = 1; });
          hexRender(addr, m.after, ch, m.region || "");
        }).catch(function (e) { $("hexRegion").textContent = e.message; });
      }, 120);
    } else {
      $("hexMode").textContent = "(static: original bytes + recorded writes; ?? = not recorded)";
      var before = staticBytes(addr, len, step - 1), after = staticBytes(addr, len, step), ch2 = {};
      for (var k = 0; k < len; k++) if (before[k] !== after[k]) ch2[k] = 1;
      var nm = "";
      IMAGE.forEach(function (m) { if (addr >= m.addr && addr < m.addr + m.bytes.length) nm = m.name; });
      hexRender(addr, after, ch2, nm);
    }
  }

  // ======================================================== graph
  var SVGNS = "http://www.w3.org/2000/svg";
  function svgEl(tag, attrs, parent) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function heatColor(x) {
    // dark teal -> bright green
    var t = Math.max(0, Math.min(1, x));
    var r = Math.round(13 + t * (34 - 13)), g = Math.round(40 + t * (197 - 40)), b = Math.round(40 + t * (94 - 40));
    return "rgb(" + r + "," + g + "," + b + ")";
  }

  var KIND_STYLE = {
    entry: ["#0f2a1f", "#7CFFB2"], loop: ["#102033", "#60a5fa"], stage: ["#0f2a1f", "#7CFFB2"], func: ["#111c26", "#93c5fd"],
    check: ["#2a1a0c", "#fbbf24"], ghost: ["#1d1328", "#c084fc"], api: ["#2a170c", "#fb923c"], effect: ["#2a0f14", "#f87171"],
    exception: ["#2a0f14", "#f87171"], end: ["#1a1f26", "#cbd5e1"]
  };

  function storyLayout(st, collapse, ghosts) {
    var main = [], side = {};
    var byId = {};
    st.nodes.forEach(function (n) { byId[n.id] = n; });
    st.nodes.forEach(function (n) {
      if (n.main) {
        main.push(n);
        if (!collapse && n.kind === "func" && n.children && n.children.length) {
          n.children.forEach(function (c, k) { main.push(Object.assign({ id: n.id + "c" + k, child: true }, c)); });
        }
      }
    });
    st.edges.forEach(function (e) {
      if (e.kind !== "flow" && byId[e.to] && !byId[e.to].main) {
        if (e.kind === "ghost" && !ghosts) return;
        (side[e.from] = side[e.from] || []).push({ node: byId[e.to], kind: e.kind });
      }
    });
    return { main: main, side: side };
  }

  function nodeLabel(n) {
    var l = n.label || n.kind;
    if (n.kind === "loop" && n.count) l += "  ×" + n.count;
    return l;
  }

  function wrapText(t, max) {
    var words = String(t).split(/\s+/), lines = [], line = "";
    words.forEach(function (w) {
      if ((line + " " + w).trim().length > max) { if (line) lines.push(line); line = w; }
      else line = (line + " " + w).trim();
    });
    if (line) lines.push(line);
    return lines.slice(0, 3);
  }

  var GNODES = [];
  function renderStory(svgHost) {
    var a = A();
    var st = a.graph.story;
    var L = storyLayout(st, $("gCollapse").checked, $("gGhosts").checked);
    var W = 340, X0 = 30, GX = 430, GW = 330, y = 20, gap = 22;
    var svg = svgEl("svg", { "class": "gsvg" });
    var defs = svgEl("defs", {}, svg);
    var mk = svgEl("marker", { id: "arr", viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "9", markerHeight: "9", markerUnits: "userSpaceOnUse", orient: "auto-start-reverse" }, defs);
    svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: "#3a5568" }, mk);
    var gEdges = svgEl("g", {}, svg), gNodes = svgEl("g", {}, svg);
    GNODES = [];
    var prev = null;
    L.main.forEach(function (n) {
      var lines = wrapText(nodeLabel(n), 42);
      var hgt = 22 + lines.length * 16 + (n.steps ? 14 : 0);
      var x = X0 + (n.child ? 28 : 0), w = W - (n.child ? 28 : 0);
      var box = drawNode(gNodes, n, x, y, w, hgt, lines);
      if (prev) svgEl("line", { x1: prev.x + 40, y1: prev.y + prev.h, x2: x + 40, y2: y, stroke: "#3a5568", "stroke-width": 1.5, "marker-end": "url(#arr)" }, gEdges);
      var sy = y;
      (L.side[n.id] || []).forEach(function (sd) {
        var gl = wrapText(nodeLabel(sd.node), 40);
        var gh = 22 + gl.length * 16 + 14;
        drawNode(gNodes, sd.node, GX, sy, GW, gh, gl, sd.kind === "ghost");
        svgEl("path", { d: "M" + (x + w) + "," + (y + hgt / 2) + " C" + (x + w + 40) + "," + (y + hgt / 2) + " " + (GX - 40) + "," + (sy + gh / 2) + " " + GX + "," + (sy + gh / 2),
          fill: "none", stroke: sd.kind === "ghost" ? "#c084fc" : "#f87171", "stroke-width": 1.5, "stroke-dasharray": sd.kind === "ghost" ? "5 4" : "", "marker-end": "url(#arr)" }, gEdges);
        sy += gh + 10;
      });
      prev = box;
      y = Math.max(y + hgt + gap, sy + 4);
    });
    svg.setAttribute("width", GX + GW + 30);
    svg.setAttribute("height", y + 10);
    svgHost.appendChild(svg);
  }

  function drawNode(parent, n, x, y, w, hgt, lines, dashed) {
    var sty = KIND_STYLE[n.kind] || ["#111c26", "#93c5fd"];
    var g = svgEl("g", { "class": "gnode", "data-id": n.id }, parent);
    var fill = sty[0];
    if (n.heat !== undefined && n.kind === "block") fill = heatColor(n.heat);
    var r = svgEl("rect", { x: x, y: y, width: w, height: hgt, rx: 8, fill: fill, stroke: sty[1], "stroke-width": 1.3 }, g);
    if (dashed || n.kind === "ghost") r.setAttribute("stroke-dasharray", "5 4");
    svgEl("text", { x: x + 10, y: y + 14, fill: sty[1], "font-size": 9.5, "font-weight": 700, "letter-spacing": 1 }, g).textContent = String(n.kind).toUpperCase() + (n.severity === "danger" ? " ⚠" : "");
    lines.forEach(function (l, k) { svgEl("text", { x: x + 10, y: y + 32 + k * 16, fill: "#e6f1f5", "font-size": 12 }, g).textContent = l; });
    if (n.steps) svgEl("text", { x: x + 10, y: y + hgt - 7, fill: "#5b7083", "font-size": 10 }, g).textContent = n.steps[0] === n.steps[1] ? "step " + n.steps[0] : "steps " + n.steps[0] + "–" + n.steps[1];
    var obj = { n: n, x: x, y: y, w: w, h: hgt, el: g, rect: r };
    GNODES.push(obj);
    g.addEventListener("click", function () { inspect(n); });
    g.addEventListener("dblclick", function () { var s = n.steps ? n.steps[0] : n.first; if (s !== undefined) { ST.go(s); showTab("debugger"); } });
    return obj;
  }

  function renderCfg(svgHost) {
    var a = A(), g = a.graph.cfg;
    var ghosts = $("gGhosts").checked, collapse = $("gCollapse").checked;
    var nodes = g.nodes.filter(function (n) { return ghosts || n.kind !== "ghost"; });
    var ranks = {};
    nodes.forEach(function (n) { var r = n.rank || 0; (ranks[r] = ranks[r] || []).push(n); });
    var keys = Object.keys(ranks).map(Number).sort(function (a, b) { return a - b; });
    var W = 250, colGap = 40, rowGap = 46, y = 20, pos = {}, maxX = 0;
    var svg = svgEl("svg", { "class": "gsvg" });
    var defs = svgEl("defs", {}, svg);
    var mk = svgEl("marker", { id: "arr2", viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "9", markerHeight: "9", markerUnits: "userSpaceOnUse", orient: "auto-start-reverse" }, defs);
    svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: "#3a5568" }, mk);
    var gE = svgEl("g", {}, svg), gN = svgEl("g", {}, svg);
    GNODES = [];
    addrToBlock = {};
    keys.forEach(function (r) {
      var row = ranks[r].sort(function (a, b) { return (a.first || 0) - (b.first || 0); });
      var x = 20, rowH = 0;
      row.forEach(function (n) {
        var lines;
        if (n.kind === "api") lines = [n.label];
        else {
          var ls = (n.lines || []).map(function (l) { return l[1]; });
          lines = collapse && ls.length > 5 ? ls.slice(0, 2).concat(["… " + (ls.length - 3 + (n.more || 0)) + " more …"], ls.slice(-1)) : ls.concat(n.more ? ["… " + n.more + " more"] : []);
        }
        var hgt = 30 + lines.length * 14;
        var obj = drawCfgNode(gN, n, x, y, W, hgt, lines);
        pos[n.id] = obj;
        (n.lines || []).forEach(function (l) { addrToBlock[num(l[0])] = obj; });
        x += W + colGap;
        rowH = Math.max(rowH, hgt);
        maxX = Math.max(maxX, x);
      });
      y += rowH + rowGap;
    });
    g.edges.forEach(function (e) {
      var A1 = pos[e.from], B = pos[e.to];
      if (!A1 || !B) return;
      var col = e.kind === "ghost" ? "#c084fc" : "#3a5568";
      var wdt = e.count ? Math.min(5, 1 + Math.log(e.count + 1) / Math.log(10)) : 1.2;
      var d;
      if (A1 === B) {
        d = "M" + (A1.x + A1.w) + "," + (A1.y + 12) + " c40,0 40," + (A1.h - 24) + " 0," + (A1.h - 24);
        svgEl("text", { x: A1.x + A1.w + 30, y: A1.y + A1.h / 2, fill: "#60a5fa", "font-size": 10 }, gE).textContent = "×" + e.count;
      } else if (B.y <= A1.y) {
        var lx = Math.min(A1.x, B.x) - 14;
        d = "M" + (A1.x) + "," + (A1.y + A1.h / 2) + " C" + lx + "," + (A1.y + A1.h / 2) + " " + lx + "," + (B.y + B.h / 2) + " " + B.x + "," + (B.y + B.h / 2);
      } else {
        var x1 = A1.x + A1.w / 2, y1 = A1.y + A1.h, x2 = B.x + B.w / 2, y2 = B.y;
        d = "M" + x1 + "," + y1 + " C" + x1 + "," + (y1 + 30) + " " + x2 + "," + (y2 - 30) + " " + x2 + "," + y2;
      }
      svgEl("path", { d: d, fill: "none", stroke: col, "stroke-width": wdt, "stroke-dasharray": e.kind === "ghost" ? "5 4" : "", "marker-end": "url(#arr2)", opacity: 0.85 }, gE);
    });
    svg.setAttribute("width", Math.max(maxX + 60, 600));
    svg.setAttribute("height", y + 10);
    svgHost.appendChild(svg);
  }

  function drawCfgNode(parent, n, x, y, w, hgt, lines) {
    var g = svgEl("g", { "class": "gnode", "data-id": n.id }, parent);
    var fill = n.kind === "ghost" ? "#1d1328" : n.kind === "api" ? "#2a170c" : heatColor(0.15 + 0.85 * (n.heat || 0));
    var stroke = n.kind === "ghost" ? "#c084fc" : n.kind === "api" ? "#fb923c" : "#2f5d46";
    var r = svgEl("rect", { x: x, y: y, width: w, height: hgt, rx: 6, fill: fill, stroke: stroke, "stroke-width": 1.2 }, g);
    if (n.kind === "ghost") r.setAttribute("stroke-dasharray", "5 4");
    var hdr = n.kind === "api" ? "API" : (n.kind === "ghost" ? "GHOST " : "") + (n.addr || "") + (n.count ? "  ×" + n.count : "");
    if (CHECK_SITES[n.id]) hdr += "  ◆ " + CHECK_SITES[n.id];
    svgEl("text", { x: x + 8, y: y + 14, fill: n.kind === "api" ? "#fb923c" : "#e6f1f5", "font-size": 10, "font-weight": 700 }, g).textContent = hdr.slice(0, 44);
    lines.forEach(function (l, k) { svgEl("text", { x: x + 8, y: y + 30 + k * 14, fill: n.kind === "ghost" ? "#d8b4fe" : "#dbeafe", "font-size": 10.5, "font-family": "monospace" }, g).textContent = String(l).slice(0, 38); });
    var obj = { n: n, x: x, y: y, w: w, h: hgt, el: g, rect: r };
    GNODES.push(obj);
    g.addEventListener("click", function () { inspect(n); });
    g.addEventListener("dblclick", function () { if (n.first !== undefined) { ST.go(n.first); showTab("debugger"); } });
    return obj;
  }

  var CHECK_SITES = {};

  function inspect(n) {
    var html = '<div class="insp-title">' + esc(n.label || n.addr || n.id) + '</div><div class="hint">' + esc(n.kind) + "</div>";
    if (n.steps) html += '<div class="kv">steps ' + n.steps[0] + " – " + n.steps[1] + ' <button class="mini" data-goto="' + n.steps[0] + '">go</button></div>';
    if (n.first !== undefined) html += '<div class="kv">first executed at step ' + n.first + ' <button class="mini" data-goto="' + n.first + '">go</button></div>';
    if (n.count) html += '<div class="kv">executed ' + n.count + " times</div>";
    var d = n.detail || {};
    Object.keys(d).forEach(function (k) {
      var v = d[k];
      if (v === null || v === undefined || (Array.isArray(v) && !v.length)) return;
      html += '<div class="kv"><b>' + esc(k) + "</b>: " + esc(Array.isArray(v) ? v.map(function (x) { return typeof x === "object" ? JSON.stringify(x) : x; }).join("; ") : (typeof v === "object" ? JSON.stringify(v) : v)) + "</div>";
    });
    if (n.lines) html += '<pre class="insp-pre">' + esc(n.lines.map(function (l) { return l[0] + "  " + l[1]; }).join("\n")) + (n.more ? "\n… " + n.more + " more" : "") + "</pre>";
    if (n.rows) html += '<pre class="insp-pre ghost">' + esc(n.rows.map(function (r) { return r.addr + "  " + r.text; }).join("\n")) + "</pre>";
    if (n.explored) {
      var ex = n.explored;
      html += '<div class="kv"><b>path explorer</b>: ' + esc(ex.outcome_short) + "</div>";
      if (ex.new_effects && ex.new_effects.length) html += '<div class="good">+ ' + ex.new_effects.map(esc).join("<br>+ ") + "</div>";
      if (SERVER) html += '<button class="mini" data-forkpath="' + ex.path.join(",") + '">open this path as a fork</button>';
    }
    if (n.children && n.children.length) html += '<div class="kv"><b>inside</b>: ' + n.children.map(function (c) { return esc(c.label || c.kind); }).join(" · ") + "</div>";
    $("inspector").innerHTML = html;
  }

  function renderGraph() {
    var host = $("graphCanvas");
    host.innerHTML = "";
    var a = A();
    if (!a || !a.graph) { host.innerHTML = '<div class="empty-hint">This trace has no analysis. Re-run with a current engine (python3 -m engine.run …).</div>'; return; }
    CHECK_SITES = {};
    (a.checks || []).forEach(function (c) {
      if (!c.kind || c.kind === "resolver") return;
      (a.graph.cfg.nodes || []).forEach(function (n) {
        (n.lines || []).forEach(function (l) { if (l[0] === c.site) CHECK_SITES[n.id] = c.kind; });
      });
    });
    if (graphMode === "story") renderStory(host); else renderCfg(host);
    renderCoverage();
    syncGraph(ST.cur);
  }

  function syncGraph(i) {
    if (!$("pane-graph").classList.contains("active")) return;
    var best = null;
    GNODES.forEach(function (o) {
      o.el.classList.remove("cursor");
      var n = o.n;
      if (graphMode === "story" && n.steps && i >= n.steps[0] && i <= n.steps[1]) {
        if (!best || (n.steps[1] - n.steps[0]) < (best.n.steps[1] - best.n.steps[0])) best = o;
      }
    });
    if (graphMode === "cfg") best = addrToBlock[num((ST.S[i] || {}).addr)] || null;
    if (best) {
      best.el.classList.add("cursor");
      var host = $("graphCanvas");
      if (best.y < host.scrollTop || best.y > host.scrollTop + host.clientHeight - 60) host.scrollTop = Math.max(0, best.y - 120);
    }
  }

  function renderCoverage() {
    var el = $("coverage"), t = ST.T, m = t.meta || {};
    var base = num(m.base), size = m.size || 0;
    if (!size || isNaN(base)) { el.innerHTML = ""; return; }
    var exec = new Uint8Array(size), ghost = new Uint8Array(size), wrote = new Uint8Array(size);
    function mark(arr, addr, len) { var o = addr - base; for (var k = 0; k < len; k++) if (o + k >= 0 && o + k < size) arr[o + k] = 1; }
    ST.S.forEach(function (s) {
      if (s.bytes) mark(exec, num(s.addr), s.bytes.split(" ").length);
      if (s.branch && s.branch.ghost) s.branch.ghost.forEach(function (r) { if (r.bytes) mark(ghost, num(r.addr), r.bytes.split(" ").length); });
      (s.mem || []).forEach(function (w) { mark(wrote, num(w.addr), w.len || 1); });
    });
    var ce = 0, cg = 0, cw = 0;
    for (var k = 0; k < size; k++) { if (exec[k]) ce++; else if (ghost[k]) cg++; else if (wrote[k]) cw++; }
    var W = 1000, html = "";
    for (var p = 0; p < W; p++) {
      var lo = Math.floor(p * size / W), hi = Math.max(lo + 1, Math.floor((p + 1) * size / W)), e = 0, g2 = 0, w2 = 0;
      for (var q = lo; q < hi && q < size; q++) { if (exec[q]) e++; else if (ghost[q]) g2++; else if (wrote[q]) w2++; }
      var cls = e ? "cv-e" : g2 ? "cv-g" : w2 ? "cv-w" : "cv-n";
      html += '<i class="' + cls + '"></i>';
    }
    el.innerHTML = '<div class="cv-bar">' + html + '</div><div class="hint">sample bytes: ' + Math.round(100 * ce / size) + "% executed · " +
      Math.round(100 * cg / size) + "% seen only as ghost paths · " + Math.round(100 * cw / size) + "% only written (decoded data / stage) · " +
      Math.round(100 * (size - ce - cg - cw) / size) + "% never reached</div>";
  }

  // ======================================================== paths
  function renderPaths() {
    var el = $("pathsView"), a = A();
    if (!a) { el.innerHTML = '<div class="empty-hint">no analysis in this trace</div>'; return; }
    if (!a.paths || !a.paths.length) { el.innerHTML = '<div class="empty-hint">No environment checks were forced (none found, or the explorer was off for this run).</div>'; return; }
    function node(n, depth) {
      var cls = n.new_effects && n.new_effects.length ? " unlock" : n.lost_effects && n.lost_effects.length ? " lose" : "";
      var s = '<div class="path-node' + cls + '" style="margin-left:' + depth * 26 + 'px"><div class="path-head"><span class="path-kind">' + esc(n.kind || "check") +
        "</span> step " + n.step + ": " + esc(n.label) + "</div>" +
        '<div class="kv">forced to ' + esc(n.forced_to) + " → " + esc(n.outcome_short) + ' <span class="hint">(' + n.steps + " more steps)</span></div>";
      if (n.new_effects && n.new_effects.length) s += '<div class="good">+ ' + n.new_effects.map(esc).join("<br>+ ") + "</div>";
      if (n.lost_effects && n.lost_effects.length) s += '<div class="bad">− ' + n.lost_effects.map(esc).join("<br>− ") + "</div>";
      if (n.truncated) s += '<div class="hint">(this fork hit its step budget before finishing)</div>';
      (n.unexplored || []).forEach(function (u) {
        s += '<div class="hint unexplored">&#8627; did not explore ' + esc(u.label) + " (step " + u.step + "): " + esc(u.reason) + "</div>";
      });
      s += '<div class="row-actions"><button class="mini" data-goto="' + n.step + '">show the check</button>' +
        (SERVER ? '<button class="mini" data-forkpath="' + n.path.join(",") + '">open as fork</button>' : "") + "</div></div>";
      (n.children || []).forEach(function (c) { s += node(c, depth + 1); });
      return s;
    }
    el.innerHTML = a.paths.map(function (n) { return node(n, 0); }).join("");
    renderExploreStats();
  }

  function renderExploreStats() {
    var se = $("exploreStats");
    if (!se) return;
    var st = (A() || {}).explore_stats;
    if (!st) { se.innerHTML = ""; return; }
    var reason = st.stopped_early === "time" ? "stopped early: time budget" :
      st.stopped_early === "forks" ? "stopped early: fork budget" : "explored fully within budget";
    se.innerHTML = "ran " + st.forks_run + " fork(s), depth up to " + st.max_depth + ", " +
      st.budget_steps.toLocaleString() + " steps each &middot; " + st.unexplored + " branch(es) left unexplored &middot; " +
      reason + '. <button class="mini" id="deepen">explore deeper</button>';
    var d = $("deepen");
    if (d) d.onclick = function () {
      if (!SERVER || !sessionId()) { ST.toast("deeper exploration needs a server session"); return; }
      busy("re-running the explorer deeper...");
      api("reanalyze", { session: sessionId(), explore_depth: st.max_depth + 3, explore_forks: st.max_forks + 12 })
        .then(function (t) { idle(); ST.loadTrace(t, ST.cur); showTab("paths"); })
        .catch(function (e) { idle(); ST.toast(e.message); });
    };
  }

  // ======================================================== trust ledger
  var GRADE_COL = { high: "#7CFFB2", medium: "#fbbf24", low: "#f87171" };

  function renderTrust() {
    var el = $("trustLedger");
    if (!el) return;
    var tr = ST.T && ST.T.trust;
    if (!tr) { el.innerHTML = '<div class="empty-hint">no trust ledger (older trace)</div>'; return; }
    var c = tr.counts || {};
    var segs = [
      ["verified", c["cpu-verified"], "#7CFFB2", "Python CPU, matched Unicorn"],
      ["unicorn", c["cpu-unicorn"], "#34d399", "executed by Unicorn"],
      ["folded", c["cpu-folded"], "#22d3ee", "folded hot loops (Unicorn)"],
      ["python", c["cpu-python"], "#60a5fa", "Python CPU (not cross-checked)"],
      ["modelled", c["cpu-model"], "#a78bfa", "modelled instructions (cpuid/rdtsc/...)"],
      ["mismatch", c["cpu-mismatch"], "#f87171", "DISAGREED with Unicorn"],
      ["api", c["api-modeled"], "#fb923c", "modelled API calls"],
      ["stub", (c["api-unmodeled"] || 0) + (c["syscall-faked"] || 0), "#fbbf24", "unmodelled API / faked syscall"]
    ].filter(function (x) { return x[1]; });
    var total = segs.reduce(function (a, x) { return a + x[1]; }, 0) || 1;
    var bar = segs.map(function (x) {
      return '<i title="' + esc(x[3]) + ": " + x[1] + '" style="width:' + (100 * x[1] / total) + "%;background:" + x[2] + '"></i>';
    }).join("");
    var g = tr.grade;
    var head = g ? '<span class="grade" style="color:' + (GRADE_COL[g] || "#ccc") + '">trust: ' + g.toUpperCase() + "</span>" +
      " <span class='hint'>" + Math.round((tr.real_cpu_share || 0) * 100) + "% real CPU" +
      (c["cpu-mismatch"] ? ", " + c["cpu-mismatch"] + " mismatches" : "") + "</span>"
      : "<span class='hint'>run with --backend verify for a trust grade</span>";
    el.innerHTML = head + '<div class="trust-bar">' + bar + "</div>" +
      '<div class="trust-legend">' + segs.map(function (x) {
        return '<span><i style="background:' + x[2] + '"></i>' + esc(x[0]) + " " + Math.round(100 * x[1] / total) + "%</span>";
      }).join("") + "</div>" +
      (tr.mismatches && tr.mismatches.length ?
        '<details class="trust-mism"><summary>' + tr.mismatches.length + ' instruction(s) where the Python CPU and Unicorn disagreed</summary>' +
        tr.mismatches.slice(0, 12).map(function (m) {
          return '<div class="kv"><code>' + esc(m.insn) + "</code> @ " + esc(m.addr) + ": " + esc((m.diffs || []).join("; ")) + "</div>";
        }).join("") + "</details>" : "");
  }

  function renderSyncMini(i) {
    var el = $("syncGraphMini");
    if (!el) return;
    var a = A();
    if (!a || !a.graph) { el.innerHTML = ""; return; }
    var cur = null;
    (a.graph.story.nodes || []).forEach(function (n) {
      if (n.steps && i >= n.steps[0] && i <= n.steps[1]) {
        if (!cur || (n.steps[1] - n.steps[0]) < (cur.steps[1] - cur.steps[0])) cur = n;
      }
    });
    if (!cur) { el.innerHTML = '<div class="hint">&mdash;</div>'; return; }
    var sty = { entry: "#7CFFB2", loop: "#60a5fa", stage: "#7CFFB2", func: "#93c5fd", check: "#fbbf24",
                ghost: "#c084fc", api: "#fb923c", effect: "#f87171", end: "#cbd5e1" }[cur.kind] || "#93c5fd";
    el.innerHTML = '<div class="mini-node" style="border-color:' + sty + '"><span class="mini-kind" style="color:' + sty +
      '">' + esc(cur.kind) + '</span> ' + esc(cur.label) + '</div>' +
      '<div class="row-actions"><button class="mini" data-tabgoto="graph">open graph</button></div>';
  }

  // ======================================================== report
  var LEVEL_COL = { critical: "#f87171", high: "#fb923c", medium: "#fbbf24", low: "#60a5fa", none: "#8aa0b2" };

  function renderReport() {
    var el = $("reportView"), a = A(), t = ST.T;
    var acts = $("reportActions");
    if (!a) { el.innerHTML = '<div class="empty-hint">no analysis in this trace</div>'; acts.innerHTML = ""; return; }
    var sid = sessionId();
    var ah = "";
    if (SERVER && sid) {
      ["html", "pdf", "yara", "sigma", "ida", "triage", "trace"].forEach(function (f) {
        var label = { html: "HTML report", pdf: "PDF report", yara: "YARA", sigma: "Sigma", ida: "IDA annotations", triage: "LLM triage prompt", trace: "trace JSON" }[f];
        ah += '<a class="mini" target="_blank" href="api/report?session=' + sid + "&fmt=" + f + '">' + label + "</a>";
      });
    } else {
      ah += '<button class="mini" data-dl="yara">YARA</button><button class="mini" data-dl="sigma">Sigma</button><button class="mini" data-dl="trace">trace JSON</button>' +
        '<button class="mini" data-dl="print">print / save as PDF</button><span class="hint">HTML/PDF/IDA/triage exports: python3 -m engine.run … --report / --pdf, engine.ida_export, engine.triage</span>';
    }
    acts.innerHTML = ah;
    var sc = a.score;
    var html = '<div class="score-big" style="border-color:' + LEVEL_COL[sc.level] + ";color:" + LEVEL_COL[sc.level] + '">' + sc.value + "/10 · " + esc(sc.level.toUpperCase()) + "</div>";
    html += "<h3>Summary</h3><p>" + esc(a.summary) + "</p>";
    html += '<h3>Why this score</h3><table class="tbl"><tr><th>Finding</th><th>ATT&CK</th><th>Points</th><th>Evidence</th></tr>' + a.findings.map(function (f) {
      return "<tr><td>" + esc(f.name) + '<div class="hint">' + esc(f.detail) + "</div></td><td>" + esc(f.attack || "–") + "</td><td>" + f.weight + "</td><td>" +
        f.evidence.slice(0, 6).map(function (s) { return '<button class="mini" data-goto="' + s + '">#' + s + "</button>"; }).join("") + "</td></tr>";
    }).join("") + "</table>";
    var checks = (a.checks || []).filter(function (c) { return c.kind && c.kind !== "resolver"; });
    if (checks.length) html += '<h3>Environment checks</h3><table class="tbl"><tr><th>Step</th><th>Check</th><th>Now / to flip</th></tr>' + checks.map(function (c) {
      var sv = c.solve || {};
      return '<tr><td><button class="mini" data-goto="' + c.step + '">#' + c.step + "</button></td><td>" + esc(c.label) + "</td><td>" + esc(sv.holds || "") + '<div class="hint">' + esc(sv.flip || "") + "</div></td></tr>";
    }).join("") + "</table>";
    if (a.loops && a.loops.length) html += '<h3>Loops</h3><table class="tbl">' + a.loops.map(function (l) {
      return '<tr><td><button class="mini" data-goto="' + l.first_step + '">#' + l.first_step + "</button></td><td>" + esc(l.label) + "</td><td>" + l.iterations + " iterations</td></tr>";
    }).join("") + "</table>";
    html += '<h3>Indicators</h3><table class="tbl">' + (a.iocs.length ? a.iocs.map(function (i) {
      return "<tr><td>" + esc(i.type) + "</td><td><code>" + esc(i.value) + "</code></td><td class=\"hint\">" + esc(i.source) + "</td></tr>";
    }).join("") : '<tr><td class="hint">none</td></tr>') + "</table>";
    var dec = (a.strings || {}).decoded || [];
    if (dec.length) html += "<h3>Strings that only exist after decoding</h3><pre class=\"insp-pre\">" + esc(dec.map(function (d) { return d.string; }).join("\n")) + "</pre>";
    var c = a.confidence || {};
    html += "<h3>Confidence</h3><p>" + (c.low_confidence_steps || 0) + " low-confidence steps." + Object.keys(c.reasons || {}).map(function (k) { return " " + esc(k) + ": " + c.reasons[k] + "."; }).join("") +
      (Object.keys(c.unmodeled_apis || {}).length ? " Unmodeled APIs: " + esc(Object.keys(c.unmodeled_apis).join(", ")) + "." : "") + "</p>";
    if (a.yara) html += '<h3>YARA draft</h3><pre class="insp-pre">' + esc(a.yara) + "</pre>";
    if (a.sigma && a.sigma.length) html += '<h3>Sigma drafts</h3><pre class="insp-pre">' + esc(a.sigma.join("\n---\n")) + "</pre>";
    if (t.children && t.children.length) html += "<h3>Followed payloads</h3>" + t.children.map(function (ch) { return '<div class="kv">' + esc(ch.target) + " @ " + esc(ch.start) + " → " + esc(ch.file) + " (score " + ch.score + ")</div>"; }).join("");
    el.innerHTML = html;
  }

  // ======================================================== diff
  function apiSeq(t) { return t.steps.filter(function (s) { return s.api && s.api.kind === "api"; }).map(function (s) { return s.api.name; }); }
  function effectsOf(t) {
    var e = t.env || {}, out = [];
    (e.processes || []).forEach(function (p) { out.push("process: " + (p.command_line || p.application)); });
    (e.files_written || []).forEach(function (f) { out.push("file: " + f.path); });
    (e.registry_written || []).forEach(function (r) { Object.keys(r.values).forEach(function (k) { out.push("registry: " + r.key + "\\" + k + " = " + r.values[k]); }); });
    (e.network || []).forEach(function (n) { if (n.remote) out.push("connect: " + n.remote); if (n.bound) out.push("listen: " + n.bound); });
    (e.injections || []).forEach(function (i) { out.push("injection: " + i.action + " " + (i.target || "")); });
    return out;
  }
  function setDiff(a, b) {
    return { only_a: a.filter(function (x) { return b.indexOf(x) < 0; }), only_b: b.filter(function (x) { return a.indexOf(x) < 0; }) };
  }
  function jsDiff(ta, tb, la, lb) {
    var fd = null, n = Math.min(ta.steps.length, tb.steps.length);
    for (var i = 0; i < n; i++) if (ta.steps[i].addr !== tb.steps[i].addr) { fd = { step: i, a: ta.steps[i].addr + " " + ta.steps[i].text, b: tb.steps[i].addr + " " + tb.steps[i].text }; break; }
    if (!fd && ta.steps.length !== tb.steps.length) fd = { step: n, a: n < ta.steps.length ? ta.steps[n].text : "ends", b: n < tb.steps.length ? tb.steps[n].text : "ends" };
    var aa = ta.analysis || {}, ab = tb.analysis || {};
    if (fd) { var ck = (aa.checks || []).filter(function (c) { return c.step === fd.step - 1; })[0]; if (ck) fd.check = ck.label; }
    var d = {
      a: { label: la, sample: ta.meta.sample, profile: ta.meta.os_label, preset: ta.meta.preset, steps: ta.steps.length, stop: ta.stop, score: aa.score && aa.score.value },
      b: { label: lb, sample: tb.meta.sample, profile: tb.meta.os_label, preset: tb.meta.preset, steps: tb.steps.length, stop: tb.stop, score: ab.score && ab.score.value },
      same_sample: ta.meta.sha256 === tb.meta.sha256, first_divergence: fd, effects: setDiff(effectsOf(ta), effectsOf(tb)),
      findings: setDiff((aa.findings || []).map(function (f) { return f.name; }), (ab.findings || []).map(function (f) { return f.name; })),
      apis_a: apiSeq(ta), apis_b: apiSeq(tb)
    };
    var parts = [d.same_sample ? "Same sample, " + d.a.preset + " vs " + d.b.preset + "." : d.a.sample + " vs " + d.b.sample + "."];
    if (fd) parts.push("Runs split at step " + fd.step + (fd.check ? " (" + fd.check + ")" : "") + ".");
    if (d.effects.only_a.length) parts.push("Only " + la + ": " + d.effects.only_a.slice(0, 4).join("; ") + ".");
    if (d.effects.only_b.length) parts.push("Only " + lb + ": " + d.effects.only_b.slice(0, 4).join("; ") + ".");
    if (!d.effects.only_a.length && !d.effects.only_b.length) parts.push("Same visible effects.");
    d.headline = parts.join(" ");
    return d;
  }

  function renderDiff(d) {
    var el = $("diffView");
    if (!d) { el.innerHTML = ""; return; }
    function list(xs, cls, sign) { return xs.length ? xs.map(function (x) { return '<div class="' + cls + '">' + sign + " " + esc(x) + "</div>"; }).join("") : '<div class="hint">none</div>'; }
    var fd = d.first_divergence;
    var apisA = d.apis_a || [], apisB = d.apis_b || [];
    if (d.apis && !d.apis_a) { d.apis.forEach(function (op) { apisA = apisA.concat(op.a); apisB = apisB.concat(op.b); }); }
    el.innerHTML = '<div class="diff-head">' + esc(d.headline) + "</div>" +
      '<div class="diff-cols"><div><h3>' + esc(d.a.label) + "</h3><div class=\"hint\">" + esc(d.a.sample) + " · " + esc(d.a.profile) + " / " + esc(d.a.preset) + " · " + d.a.steps + " steps · score " + d.a.score + "</div>" +
      "<h4>Only here</h4>" + list(d.effects.only_a, "bad", "−") + list(d.findings.only_a, "hint", "finding:") +
      "<h4>API calls</h4><pre class=\"insp-pre\">" + esc(apisA.join("\n")) + "</pre></div>" +
      "<div><h3>" + esc(d.b.label) + "</h3><div class=\"hint\">" + esc(d.b.sample) + " · " + esc(d.b.profile) + " / " + esc(d.b.preset) + " · " + d.b.steps + " steps · score " + d.b.score + "</div>" +
      "<h4>Only here</h4>" + list(d.effects.only_b, "good", "+") + list(d.findings.only_b, "hint", "finding:") +
      "<h4>API calls</h4><pre class=\"insp-pre\">" + esc(apisB.join("\n")) + "</pre></div></div>" +
      (fd ? '<div class="kv">first difference at step ' + fd.step + (fd.check ? " — " + esc(fd.check) : "") + ': <code>' + esc(fd.a) + "</code> vs <code>" + esc(fd.b) + '</code> <button class="mini" data-goto="' + Math.max(0, fd.step - 1) + '">go</button></div>' : "");
  }

  function renderDiffControls() {
    var el = $("diffControls");
    var html = '<span class="hint">Compare this run with:</span> <input type="file" id="diffFile" class="inp" accept=".json"> ';
    if (SERVER) html += '<select id="diffSess" class="inp"><option value="">a recent run…</option></select><button class="mini" id="diffGo">compare</button> ' +
      '<span class="hint">or replay on</span> <select id="dOs" class="inp"><option>winxp</option><option>win7</option><option selected>win10</option><option>win11</option></select>' +
      '<select id="dPreset" class="inp"><option>workstation</option><option selected>sandbox</option><option>debugged</option></select><button class="mini" id="diffReplay">replay & diff</button>';
    el.innerHTML = html;
    $("diffFile").onchange = function (ev) {
      var f = ev.target.files[0]; if (!f) return;
      f.text().then(function (txt) { var o = JSON.parse(txt); if (o.format === "shelltrace-session") o = o.trace; renderDiff(jsDiff(ST.T, o, "this run", f.name)); });
    };
    if (SERVER) {
      api("sessions").then(function (ss) {
        var sel = $("diffSess");
        ss.forEach(function (s) { var o = h("option", { value: s.id }); o.textContent = s.name + " · " + (s.opts.os || "win10") + "/" + (s.opts.preset || "workstation") + (s.parent ? " (fork)" : "") + " · " + s.id; sel.appendChild(o); });
      });
      $("diffGo").onclick = function () {
        var id = $("diffSess").value; if (!id) return;
        api("trace?session=" + id).then(function (t) { renderDiff(jsDiff(ST.T, t, "this run", t.meta.sample + " (" + id + ")")); });
      };
      $("diffReplay").onclick = function () {
        if (!sessionId()) { ST.toast("needs a server session"); return; }
        busy("replaying…");
        api("replay", { session: sessionId(), os: $("dOs").value, preset: $("dPreset").value }).then(function (t) {
          idle(); renderDiff(t.fork_diff); ST.toast("replayed as session " + t.session.id + " (open it from Sessions)");
        }).catch(function (e) { idle(); ST.toast(e.message); });
      };
    }
  }

  // ======================================================== library
  function libRender(rows, mode) {
    var el = $("libView");
    if (!rows.length) {
      el.innerHTML = '<div class="empty-hint">' + (mode === "similar" ? "No other runs in the library to compare with yet." : mode === "search" ? "No matches." :
        'Empty. Add runs with "add this run", python3 -m engine.library add, or python3 -m engine.batch --library.') + "</div>";
      return;
    }
    el.innerHTML = '<table class="tbl"><tr><th>Score</th><th>Sample</th><th>Environment</th><th>' + (mode === "similar" ? "Similarity / shared" : mode === "search" ? "Matched in" : "Techniques") + "</th><th></th></tr>" +
      rows.map(function (r) {
        var e = r.entry || r;
        var col = mode === "similar" ? Math.round(r.similarity * 100) + "% · " + esc(r.shared.join(", ")) : mode === "search" ? esc(r.matched.join(", ")) : esc(e.techniques.join(" "));
        return '<tr><td style="color:' + (LEVEL_COL[e.level] || "#ccc") + '">' + e.score + "</td><td>" + esc(e.name) + '<div class="hint">' + esc((e.summary || "").slice(0, 160)) + "</div></td><td>" + esc(e.preset) +
          "</td><td>" + col + '</td><td><button class="mini" data-libopen="' + esc(e.key) + '">open</button></td></tr>';
      }).join("") + "</table>";
  }
  function libList() {
    if (!SERVER) { $("libView").innerHTML = '<div class="empty-hint">The library is kept by the server (python3 -m engine.server) or the CLI (python3 -m engine.library).</div>'; return; }
    api("library").then(function (r) { libRender(r, "list"); });
  }

  // ======================================================== sessions
  function renderSessions() {
    var t = ST.T, el = $("sessionInfo");
    $("runHint").textContent = SERVER ? "" : "(needs the server: python3 -m engine.server)";
    if (t) {
      var m = t.meta || {};
      el.innerHTML = '<div class="kv"><b>' + esc(m.sample) + "</b> · " + esc(m.input || "") + " · " + (m.size || "?") + " bytes</div>" +
        '<div class="kv">sha256 <code>' + esc(m.sha256 || "") + "</code></div>" +
        '<div class="kv">' + esc(m.os_label) + " / " + esc(m.preset) + " · " + t.steps.length + " steps" + (m.elapsed_s ? " · emulated in " + m.elapsed_s + " s" : "") + "</div>" +
        (t.session ? '<div class="kv">server session <code>' + esc(t.session.id) + "</code>" + (t.session.parent ? " (fork of " + esc(t.session.parent) + ")" : "") + "</div>" : "") +
        ((m.import_notes || []).length ? '<div class="hint">' + m.import_notes.map(esc).join("<br>") + "</div>" : "");
    } else el.innerHTML = '<div class="empty-hint">no trace loaded</div>';
    renderMarks();
    if (SERVER) {
      api("samples").then(function (ss) {
        $("sampleList").innerHTML = ss.map(function (n) { return '<button class="chip" data-sample="' + esc(n) + '">' + esc(n) + "</button>"; }).join("");
      });
      api("sessions").then(function (ss) {
        $("sessionList").innerHTML = ss.slice(0, 30).map(function (s) {
          return '<div class="bp-row"><button class="mini" data-session="' + esc(s.id) + '">open</button><span class="bp-label">' + esc(s.name) + " · " + esc((s.opts.os || "win10") + "/" + (s.opts.preset || "workstation")) +
            (s.parent ? ' <span class="hint">fork of ' + esc(s.parent) + " @" + s.fork_step + "</span>" : "") + '</span><span class="hint">' + new Date(s.created * 1000).toLocaleString() + "</span></div>";
        }).join("") || '<div class="empty-hint">none yet</div>';
      });
    } else {
      $("sampleList").innerHTML = '<div class="empty-hint">server mode only</div>';
      $("sessionList").innerHTML = '<div class="empty-hint">server mode only</div>';
    }
  }

  function runUpload() {
    if (!SERVER) { ST.toast("start the server: python3 -m engine.server"); return; }
    var f = $("upFile").files[0], txt = $("upText").value.trim();
    var opts = { format: $("upFmt").value, os: $("upOs").value, preset: $("upPreset").value, explore: $("upExplore").checked };
    function go(b64, name) {
      busy("emulating " + name + "…");
      api("run", Object.assign({ data_b64: b64, name: name }, opts)).then(function (t) { openForkResult(t, 0); showTab("debugger"); })
        .catch(function (e) { idle(); ST.toast("run failed: " + e.message); });
    }
    if (f) {
      var rd = new FileReader();
      rd.onload = function () { var b = new Uint8Array(rd.result), s = ""; for (var i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); go(btoa(s), f.name); };
      rd.readAsArrayBuffer(f);
    } else if (txt) go(btoa(unescape(encodeURIComponent(txt))), "pasted.txt");
    else ST.toast("pick a file or paste bytes first");
  }

  function sessionFile() {
    return JSON.stringify({ format: "shelltrace-session", version: 1, cursor: ST.cur, bookmarks: MARKS,
      breakpoints: BPS.map(function (b) { return { kind: b.kind, a: b.a, b: b.b, on: b.on }; }), trace: ST.T });
  }

  function openFileTrace(o, name) {
    if (o.format === "shelltrace-session") {
      ST.loadTrace(o.trace, 0);
      MARKS = o.bookmarks || []; BPS = (o.breakpoints || []).map(function (b) { return Object.assign({ id: Math.random() }, b); });
      recomputeBps(); renderMarks(); ST.go(o.cursor || 0);
    } else ST.loadTrace(o, 0);
    ST.toast("opened " + name);
    showTab("debugger");
  }

  // ======================================================== wiring
  function onLoad(t) {
    $("modePill").textContent = SERVER ? "SERVER MODE" : "STATIC MODE";
    $("modePill").className = "mode-pill" + (SERVER ? " on" : "");
    if (!t) { renderSessions(); return; }
    var a = A();
    CHECK_AT = {};
    LOOP_AT = a ? a.loops || [] : [];
    if (a) (a.checks || []).forEach(function (c) { if (c.kind && c.kind !== "resolver") CHECK_AT[c.step] = c; });
    var sp = $("scorePill");
    if (a && a.score) { sp.textContent = "RISK " + a.score.value + " · " + a.score.level.toUpperCase(); sp.style.color = LEVEL_COL[a.score.level]; sp.style.borderColor = LEVEL_COL[a.score.level]; sp.style.display = ""; }
    else sp.style.display = "none";
    buildImage();
    buildStrip();
    MARKS = recall("marks") || [];
    var saved = recall("bps");
    if (saved) BPS = saved.map(function (b) { return Object.assign({ id: Math.random() }, b); });
    recomputeBps();
    hexState.addr = null;
    renderForkBanner();
    renderPaths();
    renderTrust();
    renderReport();
    renderDiffControls();
    if (t.fork_diff) renderDiff(t.fork_diff); else renderDiff(null);
    if ($("pane-graph").classList.contains("active")) renderGraph();
    renderSessions();
  }

  function onRender(i) {
    if (!ST.T || !ST.S.length) return;
    drawStrip();
    renderCheckInfo(i);
    renderForkPanel();
    renderBps();
    if (hexState.follow) hexState.addr = null;
    renderHex();
    syncGraph(i);
    renderSyncMini(i);
  }

  function wire() {
    ST = window.ST; esc = ST.esc;
    ST.bpAt = function (i) { return BP_HITS[i]; };
    ST.jumpBp = jumpBp;
    ST.hooks.load.push(onLoad);
    ST.hooks.render.push(onRender);

    $("tabs").addEventListener("click", function (ev) { var b = ev.target.closest(".tab"); if (b) showTab(b.getAttribute("data-tab")); });
    $("btnFwdBp").onclick = function () { jumpBp(1); };
    $("btnRevBp").onclick = function () { jumpBp(-1); };
    $("strip").addEventListener("click", function (ev) {
      if (!STRIP) return;
      var r = ev.target.getBoundingClientRect();
      ST.go(Math.round((ev.clientX - r.left) / r.width * (STRIP.n - 1)));
    });
    window.addEventListener("resize", drawStrip);

    function bpHelp() { var k = $("bpKind").value, hp = BP_HELP[k]; $("bpA").placeholder = hp[0]; $("bpB").placeholder = hp[1]; $("bpA").style.display = hp[0] ? "" : "none"; $("bpB").style.display = hp[1] ? "" : "none"; $("bpHelp").textContent = hp[2]; }
    $("bpKind").onchange = bpHelp; bpHelp();
    $("bpAdd").onclick = function () { addBp($("bpKind").value, $("bpA").value.trim(), $("bpB").value.trim()); $("bpA").value = ""; $("bpB").value = ""; };
    $("btnBpHere").onclick = function () { addBp("addr", ST.S[ST.cur].addr, ""); ST.toast("breakpoint at " + ST.S[ST.cur].addr); };
    $("btnMark").onclick = function () {
      var note = window.prompt("Note for step " + ST.cur, ST.S[ST.cur].text || "");
      if (note === null) return;
      MARKS = MARKS.filter(function (m) { return m.step !== ST.cur; }).concat([{ step: ST.cur, note: note }]);
      store("marks", MARKS); renderMarks(); drawStrip();
    };
    $("hexGo").onclick = function () { var a = num($("hexAddr").value); if (!isNaN(a)) { hexState.addr = a; hexState.follow = false; renderHex(); } };
    $("hexAddr").addEventListener("keydown", function (ev) { if (ev.key === "Enter") $("hexGo").click(); });
    $("hexFollow").onclick = function () { hexState.follow = true; hexState.addr = null; renderHex(); };
    $("hexLen").onchange = renderHex;

    $("graphMode").addEventListener("click", function (ev) {
      var b = ev.target.closest(".segb"); if (!b) return;
      graphMode = b.getAttribute("data-g");
      var bs = document.querySelectorAll(".segb"); for (var i = 0; i < bs.length; i++) bs[i].classList.toggle("active", bs[i] === b);
      renderGraph();
    });
    $("gGhosts").onchange = renderGraph; $("gCollapse").onchange = renderGraph;

    $("libSearch").onclick = function () { if (!SERVER) return libList(); api("library?q=" + encodeURIComponent($("libQ").value)).then(function (r) { libRender(r, "search"); }); };
    $("libQ").addEventListener("keydown", function (ev) { if (ev.key === "Enter") $("libSearch").click(); });
    $("libSimilar").onclick = function () { if (!SERVER || !sessionId()) { ST.toast("needs a server session"); return; } api("library?similar=" + sessionId()).then(function (r) { libRender(r, "similar"); }); };
    $("libAdd").onclick = function () { if (!SERVER || !sessionId()) { ST.toast("needs a server session"); return; } api("library/add", { session: sessionId() }).then(function () { ST.toast("added to library"); libList(); }); };

    $("upGo").onclick = runUpload;
    $("openTrace").onchange = function (ev) { var f = ev.target.files[0]; if (f) f.text().then(function (t) { openFileTrace(JSON.parse(t), f.name); }); };
    $("saveSession").onclick = function () { if (ST.T) download(((ST.T.meta || {}).sample || "session") + ".session.json", sessionFile(), "application/json"); };
    $("copyLink").onclick = function () {
      if (!SERVER || !sessionId()) { ST.toast("permalinks need a server session; use \"save session file\" to share instead"); return; }
      var link = location.origin + location.pathname + "#s=" + sessionId() + "&step=" + ST.cur;
      (navigator.clipboard ? navigator.clipboard.writeText(link) : Promise.reject()).then(function () { ST.toast("copied " + link); }, function () { window.prompt("Permalink", link); });
    };

    // delegated buttons
    document.addEventListener("click", function (ev) {
      var t = ev.target, g;
      if ((g = t.closest("[data-tabgoto]"))) { showTab(g.getAttribute("data-tabgoto")); return; }
      if ((g = t.closest("[data-goto]"))) { ST.go(parseInt(g.getAttribute("data-goto"), 10)); if (!$("pane-debugger").classList.contains("active") && !t.closest("#pane-graph")) showTab("debugger"); return; }
      if ((g = t.closest("[data-bpgo]"))) { ST.go(parseInt(g.getAttribute("data-bpgo"), 10)); return; }
      if ((g = t.closest("[data-bpdel]"))) { BPS.splice(parseInt(g.getAttribute("data-bpdel"), 10), 1); recomputeBps(); return; }
      if ((g = t.closest("[data-markdel]"))) { var st = parseInt(g.getAttribute("data-markdel"), 10); MARKS = MARKS.filter(function (m) { return m.step !== st; }); store("marks", MARKS); renderMarks(); drawStrip(); return; }
      if ((g = t.closest("[data-sample]"))) {
        busy("emulating " + g.getAttribute("data-sample") + "…");
        api("run", { sample: g.getAttribute("data-sample"), os: $("upOs").value, preset: $("upPreset").value, explore: $("upExplore").checked })
          .then(function (tr) { openForkResult(tr, 0); showTab("debugger"); }).catch(function (e) { idle(); ST.toast(e.message); });
        return;
      }
      if ((g = t.closest("[data-session]"))) {
        ev.preventDefault();
        var id = g.getAttribute("data-session");
        api("trace?session=" + id).then(function (tr) { location.hash = "s=" + id; ST.loadTrace(tr, 0); showTab("debugger"); });
        return;
      }
      if ((g = t.closest("[data-libopen]"))) { api("library/trace?key=" + encodeURIComponent(g.getAttribute("data-libopen"))).then(function (tr) { ST.loadTrace(tr, 0); showTab("debugger"); }); return; }
      if ((g = t.closest("[data-forkpath]"))) { forkChain(g.getAttribute("data-forkpath").split(",").map(Number)); return; }
      if ((g = t.closest("[data-solve]"))) {
        var c = CHECK_AT[ST.cur], sv = c.solve || {};
        if (g.getAttribute("data-solve") === "patch" && sv.patch) doFork({ step: sv.patch.step, patch: sv.patch.patch }, sv.patch.step);
        else doFork({ step: ST.cur, force: true }, ST.cur);
        return;
      }
      if ((g = t.closest("[data-fork]"))) {
        var kind = g.getAttribute("data-fork");
        if (kind === "force") return doFork({ step: ST.cur, force: true }, ST.cur);
        if (kind === "replay") {
          busy("replaying…");
          return api("replay", { session: sessionId(), os: $("rpOs").value, preset: $("rpPreset").value }).then(function (tr) { openForkResult(tr, ST.cur); }).catch(function (e) { idle(); ST.toast(e.message); });
        }
        var k = $("fkKind").value, A1 = $("fkA").value.trim(), B = $("fkB").value.trim(), p = {};
        if (k === "reg") p = { reg: A1.toUpperCase(), value: B };
        else if (k === "flag") p = { flag: A1.toUpperCase(), value: B };
        else if (k === "mem") p = { mem: A1, hex: B.replace(/\s+/g, "") };
        else p = { eip: A1 };
        return doFork({ step: ST.cur, patch: p }, ST.cur);
      }
      if ((g = t.closest("[data-dl]"))) {
        var a = A(), what = g.getAttribute("data-dl"), nm = (ST.T.meta || {}).sample || "sample";
        if (what === "yara") download(nm + ".yar", a.yara || "");
        if (what === "sigma") download(nm + ".sigma.yml", (a.sigma || []).join("\n---\n"));
        if (what === "trace") download(nm + ".trace.json", JSON.stringify(ST.T), "application/json");
        if (what === "print") { showTab("report"); window.print(); }
      }
    });
  }

  window.ST_INIT = function () {
    wire();
    // detect server mode before the first load finishes; harmless in static mode
    if (location.protocol.indexOf("http") === 0 && !window.EMBEDDED_TRACE) {
      fetch("api/health", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) { SERVER = !!(j && j.server); if (ST.T) onLoad(ST.T); else renderSessions(); onRender(ST.cur); })
        .catch(function () { SERVER = false; });
    }
  };
})();
