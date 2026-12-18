/* ShellTrace team UI: login overlay, who-am-I chip, and per-step comments.
   All optional: with no server auth it stays out of the way. */
(function () {
  "use strict";
  var ST, esc, me = { user: null, role: null, auth: false };

  function $(id) { return document.getElementById(id); }
  function api(path, body) {
    var opt = { headers: { "X-ShellTrace": "1" } };
    if (body) { opt.method = "POST"; opt.headers["content-type"] = "application/json"; opt.body = JSON.stringify(body); }
    return fetch("api/" + path, opt).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ("HTTP " + r.status)); return j; });
    });
  }
  function can(role) {
    var order = { viewer: 0, analyst: 1, admin: 2 };
    return !me.auth || order[me.role] >= order[role];
  }

  function showLogin(show) {
    var ov = $("loginOverlay");
    if (ov) ov.style.display = show ? "flex" : "none";
  }

  function refreshMe() {
    return fetch("api/me").then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
      if (!j) return;
      me = j;
      var w = $("whoami");
      if (me.auth && me.user) {
        w.innerHTML = esc(me.user) + ' <span class="role">' + esc(me.role) + '</span> <a id="logout">sign out</a>';
        w.style.display = "";
        $("logout").onclick = function () { api("logout", {}).then(function () { location.reload(); }); };
        showLogin(false);
      } else if (me.auth) {
        showLogin(true);
      } else {
        w.style.display = "none";
      }
    }).catch(function () {});
  }

  function wireLogin() {
    var box = $("loginBox");
    if (!box) return;
    box.onsubmit = function (e) {
      e.preventDefault();
      $("loginErr").textContent = "";
      api("login", { user: $("loginUser").value, password: $("loginPass").value })
        .then(function () { location.reload(); })
        .catch(function (err) { $("loginErr").textContent = err.message; });
    };
  }

  // -- comments -----------------------------------------------------------
  function sessionId() { return ST.T && ST.T.session ? ST.T.session.id : null; }

  function renderComments(step) {
    var el = $("commentsPanel"), hint = $("commentHint");
    if (!el) return;
    if (!ST.T) { el.innerHTML = ""; return; }
    if (!sessionId()) {
      el.innerHTML = '<div class="hint">Comments are shared through the server. Run this sample from the Sessions tab to comment.</div>';
      if (hint) hint.textContent = "";
      return;
    }
    if (hint) hint.textContent = "step " + step;
    api("comments?session=" + sessionId()).then(function (list) {
      if (sessionId() !== comments_sid()) return;
      var here = list.filter(function (c) { return c.step === step; });
      var other = list.length - here.length;
      var html = here.map(function (c) {
        var mine = !me.auth || c.author === me.user || me.role === "admin";
        return '<div class="comment"><span class="c-author">' + esc(c.author) + '</span> ' + esc(c.text) +
          (mine ? ' <button class="mini danger" data-delc="' + c.id + '">x</button>' : "") + "</div>";
      }).join("") || '<div class="hint">no comments on this step</div>';
      if (can("analyst")) {
        html += '<div class="comment-form"><input id="commentText" class="inp" placeholder="comment on step ' + step +
          '"><button class="mini" id="commentAdd">add</button></div>';
      }
      if (other) html += '<div class="hint">' + other + " comment(s) on other steps — " +
        '<a id="jumpComments">list</a></div>';
      el.innerHTML = html;
      var add = $("commentAdd");
      if (add) {
        var send = function () {
          var txt = $("commentText").value.trim();
          if (!txt) return;
          api("comment", { session: sessionId(), step: step, text: txt }).then(function () { renderComments(step); });
        };
        add.onclick = send;
        $("commentText").addEventListener("keydown", function (e) { if (e.key === "Enter") send(); });
      }
      var jc = $("jumpComments");
      if (jc) jc.onclick = function () {
        var steps = Array.prototype.slice.call(new Set(list.map(function (c) { return c.step; }))).sort(function (a, b) { return a - b; });
        ST.toast("comments on steps: " + steps.join(", "));
      };
      el.querySelectorAll("[data-delc]").forEach(function (b) {
        b.onclick = function () {
          api("comment/delete", { session: sessionId(), id: b.getAttribute("data-delc") }).then(function () { renderComments(step); });
        };
      });
    }).catch(function (e) { el.innerHTML = '<div class="hint">' + esc(e.message) + "</div>"; });
  }
  var _sid = null;
  function comments_sid() { return _sid; }

  window.ST_TEAM_INIT = function () {
    ST = window.ST; esc = ST.esc;
    wireLogin();
    refreshMe();
    ST.hooks.load.push(function () { _sid = sessionId(); renderComments(ST.cur); });
    var last = -1;
    ST.hooks.render.push(function (i) { if (i !== last) { last = i; _sid = sessionId(); renderComments(i); } });
    if (ST.T) { _sid = sessionId(); renderComments(ST.cur); }
  };
  if (window.ST && window.ST.hooks) window.ST_TEAM_INIT();
  else document.addEventListener("DOMContentLoaded", function () { if (window.ST_TEAM_INIT && window.ST) window.ST_TEAM_INIT(); });
})();
