/* Deck controller: navigation, searchable Quick-Jump sitemap, Light/Dark theme,
   session timer, speaker notes drawer, demo phases, wrapped terminal, and
   authenticated communication with slides/serve.py. */
(function () {
  'use strict';

  var slides = Array.prototype.slice.call(document.querySelectorAll('.slide'));
  var current = 0;
  var typed = '';

  var curNumEl = document.getElementById('cur-slide-num');
  var totNumEl = document.getElementById('tot-slide-num');
  var jumpMenu = document.getElementById('jump-menu');
  var jumpList = document.getElementById('jump-list');
  var jumpSearch = document.getElementById('jump-search');
  var helpModal = document.getElementById('help-modal');
  var notesBtn = document.getElementById('btn-notes');
  var themeBtn = document.getElementById('btn-theme');

  if (totNumEl) { totNumEl.textContent = String(slides.length); }

  /* ---------- Light / Midnight Obsidian Dark Theme ---------- */
  function applyTheme(mode) {
    if (mode === 'dark') { document.documentElement.classList.add('dark'); }
    else { document.documentElement.classList.remove('dark'); }
    if (themeBtn) { themeBtn.textContent = mode === 'dark' ? 'Light' : 'Dark'; }
  }
  function toggleTheme() {
    var next = document.documentElement.classList.contains('dark') ? 'light' : 'dark';
    applyTheme(next);
    try { localStorage.setItem('ebpf-dlp-deck-theme', next); } catch (e) {}
  }
  try { applyTheme(localStorage.getItem('ebpf-dlp-deck-theme') || 'light'); } catch (e) { applyTheme('light'); }
  if (themeBtn) { themeBtn.addEventListener('click', toggleTheme); }

  /* ---------- Independent Terminal Light / Dark Contrast Toggle ---------- */
  function applyTermTheme(mode) {
    var isLight = mode === 'light';
    document.querySelectorAll('.term').forEach(function (t) {
      t.classList.toggle('term-light', isLight);
    });
    document.querySelectorAll('.btn-term-theme').forEach(function (b) {
      b.textContent = isLight ? 'Dark' : 'Light';
    });
  }
  function toggleTermTheme() {
    var first = document.querySelector('.term');
    var next = (first && first.classList.contains('term-light')) ? 'dark' : 'light';
    applyTermTheme(next);
    try { localStorage.setItem('ebpf-dlp-term-theme', next); } catch (e) {}
  }
  try { applyTermTheme(localStorage.getItem('ebpf-dlp-term-theme') || 'dark'); } catch (e) { applyTermTheme('dark'); }
  document.querySelectorAll('.btn-term-theme').forEach(function (b) {
    b.addEventListener('click', function () { toggleTermTheme(); b.blur(); });
  });

  /* ---------- Sitemap / Quick Jump ---------- */
  function buildJumpList(filter) {
    if (!jumpList) { return; }
    var q = (filter || '').toLowerCase().trim();
    jumpList.textContent = '';
    slides.forEach(function (s, i) {
      var name = s.getAttribute('data-name') || ('Slide ' + (i + 1));
      if (q && name.toLowerCase().indexOf(q) === -1 && String(i + 1).indexOf(q) === -1) { return; }
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'jump-item' + (i === current ? ' active' : '');
      var num = document.createElement('span');
      num.className = 'jump-num';
      num.textContent = String(i + 1);
      var lbl = document.createElement('span');
      lbl.textContent = name;
      b.appendChild(num);
      b.appendChild(lbl);
      b.addEventListener('click', function () {
        show(i);
        closeJump();
      });
      jumpList.appendChild(b);
    });
  }
  function closeJump() { if (jumpMenu) { jumpMenu.classList.remove('open'); } }
  var jumpTrigger = document.getElementById('jump-btn');
  if (jumpTrigger) {
    jumpTrigger.addEventListener('click', function (ev) {
      ev.stopPropagation();
      jumpMenu.classList.toggle('open');
      if (jumpMenu.classList.contains('open')) {
        buildJumpList(jumpSearch ? jumpSearch.value : '');
        if (jumpSearch) { jumpSearch.focus(); }
      }
    });
  }
  if (jumpSearch) {
    jumpSearch.addEventListener('input', function () { buildJumpList(jumpSearch.value); });
  }
  document.addEventListener('click', function (ev) {
    if (jumpMenu && jumpMenu.classList.contains('open') && !jumpMenu.contains(ev.target)) { closeJump(); }
  });

  /* ---------- Navigation ---------- */
  function clamp(n) { return Math.max(0, Math.min(slides.length - 1, n)); }
  function fromHash() {
    var m = /(\d+)$/.exec(location.hash);
    return m ? clamp(parseInt(m[1], 10) - 1) : 0;
  }
  function show(n) {
    n = clamp(n);
    slides[current].classList.remove('current');
    current = n;
    slides[current].classList.add('current');
    document.body.classList.toggle('is-cover', current === 0);
    document.body.classList.toggle('show-disclaimer', current >= 3);
    if (curNumEl) { curNumEl.textContent = String(current + 1); }
    document.title = (current + 1) + ' / ' + slides.length + ' · ' + (document.documentElement.getAttribute('data-title') || 'Deck');
    try { history.replaceState(null, '', '#/' + (current + 1)); } catch (e) {}
    renderNotes();
  }
  function next() { show(current + 1); }
  function prev() { show(current - 1); }

  var btnPrev = document.getElementById('btn-prev');
  var btnNext = document.getElementById('btn-next');
  var btnFs = document.getElementById('btn-fs');
  if (btnPrev) { btnPrev.addEventListener('click', prev); }
  if (btnNext) { btnNext.addEventListener('click', next); }
  if (btnFs) {
    btnFs.addEventListener('click', function () {
      if (document.fullscreenElement) { document.exitFullscreen(); }
      else if (document.documentElement.requestFullscreen) { document.documentElement.requestFullscreen(); }
    });
  }

  /* ---------- Phases on Demo Slides ---------- */
  function selectPhase(slideEl, phaseId) {
    if (!slideEl) { return; }
    slideEl.querySelectorAll('.phase-tab').forEach(function (t) {
      t.setAttribute('aria-pressed', t.getAttribute('data-phase') === String(phaseId) ? 'true' : 'false');
    });
    slideEl.querySelectorAll('.phase-pane').forEach(function (p) {
      if (p.getAttribute('data-phase') === String(phaseId)) { p.classList.add('current'); }
      else { p.classList.remove('current'); }
    });
  }
  document.querySelectorAll('.phase-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      selectPhase(tab.closest('.slide'), tab.getAttribute('data-phase'));
    });
  });

  /* ---------- Appendix Chart Switcher ---------- */
  document.querySelectorAll('.chart-tab').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var wrap = btn.closest('.slide');
      var target = btn.getAttribute('data-chart');
      wrap.querySelectorAll('.chart-tab').forEach(function (b) { b.classList.toggle('active', b === btn); });
      wrap.querySelectorAll('.chart-panel').forEach(function (p) { p.classList.toggle('active', p.getAttribute('data-chart') === target); });
    });
  });

  /* ---------- Speaker Notes ---------- */
  function fmtClock(ms) {
    var s = Math.max(0, Math.round(ms / 1000));
    return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
  }
  function renderNotes() {
    var s = slides[current];
    var src = document.getElementById('notes-' + (current + 1));
    var body = document.getElementById('notes-body');
    var meta = document.getElementById('notes-meta');
    var nxt = document.getElementById('notes-next');
    if (!body) { return; }
    body.innerHTML = src ? src.innerHTML : '<p>No notes for this slide.</p>';
    if (meta) {
      meta.textContent = 'Slide ' + (current + 1) + ' / ' + slides.length + ' · ' + (s.getAttribute('data-name') || '');
    }
    if (nxt) {
      var nextSlide = slides[current + 1];
      nxt.textContent = nextSlide ? ('Next: ' + (current + 2) + '. ' + nextSlide.getAttribute('data-name')) : 'End of deck';
    }
  }
  function toggleNotes() {
    document.body.classList.toggle('notes-on');
    if (notesBtn) { notesBtn.classList.toggle('active', document.body.classList.contains('notes-on')); }
  }
  if (notesBtn) { notesBtn.addEventListener('click', toggleNotes); }
  var closeNotesBtn = document.getElementById('btn-notes-close');
  if (closeNotesBtn) { closeNotesBtn.addEventListener('click', toggleNotes); }

  /* ---------- Keyboard Shortcuts ---------- */
  document.addEventListener('keydown', function (ev) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) { return; }
    var tag = ev.target && ev.target.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA') { return; }
    var k = ev.key;
    if (helpModal && helpModal.classList.contains('open')) { helpModal.classList.remove('open'); ev.preventDefault(); return; }
    if (k === 'ArrowRight' || k === 'ArrowDown' || k === 'PageDown') { next(); }
    else if (k === 'ArrowLeft' || k === 'ArrowUp' || k === 'PageUp') { prev(); }
    else if (k === ' ' && tag !== 'BUTTON' && tag !== 'A') { if (ev.shiftKey) { prev(); } else { next(); } }
    else if (k === 'Home') { show(0); }
    else if (k === 'End') { show(slides.length - 1); }
    else if (k === 'a' || k === 'A') {
      for (var i = 0; i < slides.length; i++) { if (slides[i].getAttribute('data-appendix')) { show(i); break; } }
    }
    else if (k === 'n' || k === 'N') { toggleNotes(); }
    else if (k === 'd' || k === 'D') { toggleTheme(); }
    else if (k === 't' || k === 'T') { toggleTermTheme(); }
    else if (k === 'e' || k === 'E') { var t = slides[current].querySelector('.term'); if (t) { t.classList.toggle('expanded'); } }
    else if (k === 'f' || k === 'F') {
      if (document.fullscreenElement) { document.exitFullscreen(); }
      else if (document.documentElement.requestFullscreen) { document.documentElement.requestFullscreen(); }
    }
    else if (k === '?' || k === 'h' || k === 'H') { if (helpModal) { helpModal.classList.add('open'); } }
    else if (k === 'Escape') {
      closeJump();
      var ex = slides[current].querySelector('.term.expanded');
      if (ex) { ex.classList.remove('expanded'); }
    }
    else if (/^[0-9]$/.test(k)) { typed = (typed + k).slice(-2); return; }
    else if (k === 'Enter' && typed) { show(parseInt(typed, 10) - 1); typed = ''; }
    else { return; }
    typed = '';
    ev.preventDefault();
  });
  if (helpModal) { helpModal.addEventListener('click', function () { helpModal.classList.remove('open'); }); }
  window.addEventListener('hashchange', function () { var n = fromHash(); if (n !== current) { show(n); } });

  /* ---------- Authenticated Demo Runner (slides/serve.py) ---------- */
  var token = null;
  var connected = false;
  var active = null;
  var stateWords = { running: 'running', succeeded: 'succeeded', failed: 'failed', stopped: 'stopped', timeout: 'timed out' };

  function readToken() {
    if (location.protocol !== 'http:' && location.protocol !== 'https:') { return null; }
    var t = null;
    try {
      t = new URLSearchParams(location.search).get('token');
      if (t) {
        sessionStorage.setItem('deck-token', t);
        history.replaceState(null, '', location.pathname + location.hash);
      } else { t = sessionStorage.getItem('deck-token'); }
    } catch (e) {}
    return t;
  }

  function api(path, body) {
    var opts = { method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'omit', headers: { 'X-Deck-Token': token } };
    if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    return fetch(path, opts);
  }

  function termOf(step) { return step.closest('.slide').querySelector('.term'); }

  function setState(step, state, text) {
    var el = step.querySelector('.step-state');
    if (el) { el.setAttribute('data-state', state); el.textContent = text; }
    var term = termOf(step);
    if (term) {
      var ts = term.querySelector('.term-state');
      if (ts) { ts.setAttribute('data-state', state); ts.textContent = text; }
    }
    var phase = step.getAttribute('data-phase');
    if (phase) {
      var dot = step.closest('.slide').querySelector('.phase-tab[data-phase="' + phase + '"] .phase-dot');
      if (dot) { dot.setAttribute('data-state', state); }
    }
  }

  function setButtons() {
    document.querySelectorAll('.step-card[data-cmd]').forEach(function (step) {
      var busy = !!active;
      var runBtn = step.querySelector('.btn-run');
      var stopBtn = step.querySelector('.btn-stop');
      if (runBtn) { runBtn.disabled = !connected || busy; }
      if (stopBtn) { stopBtn.disabled = !(active && active.step === step); }
    });
    document.querySelectorAll('.btn-open-report').forEach(function (a) {
      if (connected) { a.setAttribute('href', '/report.html?token=' + encodeURIComponent(token)); a.removeAttribute('aria-disabled'); }
    });
  }

  function cleanAnsi(text) {
    return text.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '').replace(/\x1b[()][A-Za-z0-9]/g, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  }

  function appendTerm(term, text) {
    if (!text || !term) { return; }
    var out = term.querySelector('.term-out');
    var stick = out.scrollTop + out.clientHeight >= out.scrollHeight - 40;
    out.appendChild(document.createTextNode(cleanAnsi(text)));
    if (out.textContent.length > 600000) {
      out.textContent = '[earlier output trimmed in view; full output is in slides/runner.log]\n' + out.textContent.slice(-400000);
    }
    if (stick) { out.scrollTop = out.scrollHeight; }
  }

  function finish(step, state, text) {
    if (active) { clearInterval(active.tick); }
    active = null;
    setState(step, state, text);
    setButtons();
  }

  function follow(runId, step, offset) {
    var term = termOf(step);
    var failures = 0;
    active = { run: runId, step: step, started: Date.now() };
    active.tick = setInterval(function () {
      if (active && active.step === step) { setState(step, 'running', 'running ' + fmtClock(Date.now() - active.started)); }
    }, 500);
    setState(step, 'running', 'running 0:00');
    setButtons();
    function poll() {
      api('/api/output?run=' + runId + '&offset=' + offset).then(function (r) {
        if (!r.ok) { throw new Error('runner answered ' + r.status); }
        return r.json();
      }).then(function (j) {
        failures = 0;
        appendTerm(term, j.data);
        offset = j.offset;
        if (j.state === 'running') { active.started = Date.now() - j.elapsed * 1000; poll(); return; }
        finish(step, j.state, (stateWords[j.state] || j.state) + (j.code === null || j.code === undefined ? '' : ', exit ' + j.code) + ', ' + j.elapsed.toFixed(1) + ' s');
      }).catch(function (err) {
        failures += 1;
        if (failures < 5) { setTimeout(poll, 1000); return; }
        finish(step, 'error', 'lost runner: ' + err.message);
      });
    }
    poll();
  }

  function startCmd(step) {
    if (!connected || active) { return; }
    var term = termOf(step);
    var out = term.querySelector('.term-out');
    out.textContent = '';
    term.querySelector('.term-title').textContent = '$ ' + step.getAttribute('data-display');
    appendTerm(term, '$ ' + step.getAttribute('data-display') + '\n');
    api('/api/run', { id: step.getAttribute('data-cmd') }).then(function (r) {
      return r.json().then(function (j) { return { status: r.status, body: j }; });
    }).then(function (res) {
      if (res.status === 200) { follow(res.body.run, step, 0); return; }
      setState(step, 'error', res.status === 409 ? 'another command is running' : 'refused: ' + (res.body.error || res.status));
    }).catch(function (err) { setState(step, 'error', 'no answer: ' + err.message); });
  }

  function stopCmd(step) {
    if (active && active.step === step) { api('/api/stop', { run: active.run }).catch(function () {}); }
  }

  function copyText(text, button) {
    function done(ok) {
      var old = button.textContent;
      button.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(function () { button.textContent = old; }, 1400);
    }
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta);
      done(ok);
    }
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(function () { done(true); }, fallback); }
    else { fallback(); }
  }

  document.querySelectorAll('.step-card').forEach(function (step) {
    var runBtn = step.querySelector('.btn-run');
    var stopBtn = step.querySelector('.btn-stop');
    var copyBtn = step.querySelector('.btn-copy');
    if (runBtn) { runBtn.addEventListener('click', function () { startCmd(step); runBtn.blur(); }); }
    if (stopBtn) { stopBtn.addEventListener('click', function () { stopCmd(step); stopBtn.blur(); }); }
    if (copyBtn) { copyBtn.addEventListener('click', function () { copyText(step.getAttribute('data-display'), copyBtn); copyBtn.blur(); }); }
  });
  document.querySelectorAll('.btn-expand').forEach(function (b) {
    b.addEventListener('click', function () { b.closest('.term').classList.toggle('expanded'); b.blur(); });
  });
  document.querySelectorAll('.btn-clear').forEach(function (b) {
    b.addEventListener('click', function () { b.closest('.term').querySelector('.term-out').textContent = ''; b.blur(); });
  });
  document.querySelectorAll('.btn-copy-out').forEach(function (b) {
    b.addEventListener('click', function () { copyText(b.closest('.term').querySelector('.term-out').textContent, b); b.blur(); });
  });
  document.querySelectorAll('.btn-open-report').forEach(function (a) {
    a.addEventListener('click', function (ev) { if (!connected) { ev.preventDefault(); } });
  });

  function connect() {
    token = readToken();
    if (!token) { setButtons(); return; }
    api('/api/commands').then(function (r) {
      if (!r.ok) { throw new Error(String(r.status)); }
      return r.json();
    }).then(function (j) {
      var known = {};
      j.commands.forEach(function (c) { known[c.id] = c; });
      connected = true;
      document.querySelectorAll('.step-card[data-cmd]').forEach(function (step) {
        if (!known[step.getAttribute('data-cmd')]) { step.removeAttribute('data-cmd'); }
      });
      document.querySelectorAll('.term-out .hint').forEach(function (h) {
        h.textContent = 'Runner connected (127.0.0.1). Click Run on any step to stream live output here.';
      });
      setButtons();
      return api('/api/status').then(function (r) { return r.json(); }).then(function (s) {
        if (s.run && s.run.state === 'running') {
          var step = document.querySelector('.step-card[data-cmd="' + s.run.id + '"]');
          if (step) {
            selectPhase(step.closest('.slide'), step.getAttribute('data-phase'));
            termOf(step).querySelector('.term-out').textContent = '';
            follow(s.run.run, step, 0);
          }
        }
      });
    }).catch(function () { connected = false; setButtons(); });
  }

  /* ---------- Start ---------- */
  current = fromHash();
  show(current);
  connect();
}());
