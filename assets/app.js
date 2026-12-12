/* FuryShield — логика страницы: форма, ход проверки, выгрузка отчёта. */
(function () {
  'use strict';

  var boot = JSON.parse(document.getElementById('fs-boot').textContent);
  var ui = boot.ui;
  var R = window.FuryReport;
  var h = R.h;
  var $ = function (id) { return document.getElementById(id); };

  var home = $('fs-home');
  var progress = $('fs-progress');
  var reportBox = $('fs-report');
  var errorBox = $('fs-error');
  var steps = $('fs-steps');
  var busy = false;
  var verifyBox = $('fs-verify');

  // ── автор в подвале ──
  var card = R.authorCard(boot.author, ui);
  if (card) { $('fs-author').appendChild(card); }

  // ── вкладки ──
  var tabs = { site: $('fs-tab-site'), server: $('fs-tab-server') };
  var forms = { site: $('fs-form-site'), server: $('fs-form-server') };
  function selectTab(name) {
    Object.keys(tabs).forEach(function (k) {
      tabs[k].setAttribute('aria-selected', k === name ? 'true' : 'false');
      forms[k].hidden = k !== name;
    });
    showError('');
    if (verifyBox) { hideVerify(); }
  }
  tabs.site.addEventListener('click', function () { selectTab('site'); });
  tabs.server.addEventListener('click', function () { selectTab('server'); });

  function showError(text) {
    errorBox.textContent = text;
    errorBox.hidden = !text;
  }

  function api(params) {
    var body = new URLSearchParams();
    Object.keys(params).forEach(function (k) { body.append(k, params[k]); });
    return fetch('api.php', { method: 'POST', body: body, credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (res) { return res.json(); })
      .catch(function () { return { ok: false, error: ui.err_network, network: true }; });
  }

  function setBusy(state) {
    busy = state;
    Array.prototype.forEach.call(document.querySelectorAll('#fs-home .fs-btn'), function (b) { b.disabled = state; });
  }

  // ── запуск ──
  forms.site.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var target = $('fs-target');
    if (busy || !target) { return; }
    if (!target.value.trim()) { target.focus(); return; }
    if (!$('fs-consent').checked) { showError(ui.err_consent); return; }
    var pass = $('fs-site-pass');
    start({ action: 'start', mode: 'site', target: target.value.trim(), consent: '1', password: pass ? pass.value : '' });
  });
  forms.server.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var pass = $('fs-server-pass');
    if (busy || !pass) { return; }
    if (!pass.value) { pass.focus(); return; }
    start({ action: 'start', mode: 'server', password: pass.value });
  });

  function start(params) {
    showError('');
    setBusy(true);
    api(params).then(function (res) {
      if (!res.ok) {
        setBusy(false);
        if (res.need_verify && res.verify) {
          showVerify(params, res, !!verifyBox.firstChild);
          return;
        }
        showError(res.error || ui.err_network);
        return;
      }
      hideVerify();
      run(res);
    });
  }

  function hideVerify() {
    verifyBox.textContent = '';
    verifyBox.hidden = true;
  }

  // ── подтверждение владения сайтом ──
  function showVerify(params, res, retried) {
    var v = res.verify;
    var fill = function (text, host) { return String(text).replace('{host}', host); };
    var pass = null;
    var kids = [
      h('h3', { text: fill(ui.verify_title, v.host) }),
      h('p', { 'class': 'fs-note', text: ui.verify_intro }),
      h('ol', null, [
        h('li', null, [h('span', { text: ui.verify_file }), h('pre', { text: v.file + '\n' + v.code })]),
        h('li', null, [h('span', { text: ui.verify_meta }), h('pre', { text: v.meta })]),
        h('li', null, [h('span', { text: fill(ui.verify_txt, v.txt_host) }), h('pre', { text: v.txt })])
      ]),
      h('p', { 'class': 'fs-note', text: ui.verify_after })
    ];
    if (res.can_password) {
      pass = h('input', { 'class': 'fs-input', type: 'password', autocomplete: 'current-password' });
      kids.push(h('div', { 'class': 'fs-field' }, [h('label', { 'class': 'fs-label', text: ui.verify_pass }), pass]));
    }
    kids.push(h('div', { 'class': 'fs-row' }, [
      h('button', { type: 'button', 'class': 'fs-btn', text: ui.verify_btn, onclick: function () {
        if (busy) { return; }
        var p = {};
        Object.keys(params).forEach(function (k) { p[k] = params[k]; });
        if (pass && pass.value) { p.password = pass.value; }
        start(p);
      } }),
      h('button', { type: 'button', 'class': 'fs-btn-ghost', text: ui.verify_cancel, onclick: function () { hideVerify(); showError(''); } })
    ]));
    verifyBox.textContent = '';
    kids.forEach(function (k) { verifyBox.appendChild(k); });
    verifyBox.hidden = false;
    showError(retried ? ui.verify_needed : '');
  }

  function run(session) {
    home.hidden = true;
    reportBox.textContent = '';
    progress.hidden = false;
    $('fs-progress-target').textContent = session.target.host;
    steps.textContent = '';
    var rows = {};
    session.modules.forEach(function (m) {
      var state = h('span', { 'class': 'fs-step-state', text: ui.step_wait });
      var li = h('li', { 'data-state': 'wait' }, [h('span', { 'class': 'fs-dot' }), h('span', { 'class': 'fs-step-name', text: m.title }), state]);
      rows[m.id] = { li: li, state: state };
      steps.appendChild(li);
    });
    window.scrollTo(0, 0);

    var report = {
      tool: 'FuryShield', version: session.version, mode: session.mode,
      target: session.target, date: new Date().toISOString(), modules: [], findings: []
    };
    var queue = session.modules.slice();

    function mark(id, status) {
      rows[id].li.setAttribute('data-state', status);
      rows[id].state.textContent = ui['step_' + status];
    }

    function next() {
      var m = queue.shift();
      if (!m) { finish(report); return; }
      mark(m.id, 'run');
      api({ action: 'run', token: session.token, module: m.id }).then(function (res) {
        if (!res.ok) {
          mark(m.id, 'error');
          report.modules.push({ id: m.id, title: m.title, status: 'error', note: res.error || '' });
        } else {
          mark(m.id, res.status === 'done' ? 'done' : res.status);
          report.modules.push({ id: m.id, title: res.title, status: res.status, note: res.note || '' });
          res.findings.forEach(function (f) { report.findings.push(f); });
        }
        next();
      });
    }
    next();
  }

  function finish(report) {
    var result = R.score(report.findings);
    report.score = result.score;
    report.grade = result.grade;
    report.counts = result.counts;
    setTimeout(function () {
      progress.hidden = true;
      setBusy(false);
      var actions = [
        h('button', { type: 'button', 'class': 'fs-btn-ghost', text: ui.btn_html, onclick: function () { downloadHtml(report); } }),
        h('button', { type: 'button', 'class': 'fs-btn-ghost', text: ui.btn_print, onclick: function () { window.print(); } }),
        h('button', { type: 'button', 'class': 'fs-btn-ghost', text: ui.btn_json, onclick: function () {
          save(JSON.stringify(report, null, 2), 'application/json', fileName(report, 'json'));
        } }),
        h('span', { 'class': 'fs-spacer' }),
        h('button', { type: 'button', 'class': 'fs-btn-ghost', text: ui.btn_new, onclick: reset })
      ];
      $('fs-author').hidden = true; // в отчёте есть свой блок об авторе
      R.render(report, ui, boot.author, reportBox, { actions: actions });
      window.scrollTo(0, 0);
    }, 350);
  }

  function reset() {
    reportBox.textContent = '';
    hideVerify();
    home.hidden = false;
    $('fs-author').hidden = false;
    window.scrollTo(0, 0);
    var target = $('fs-target');
    if (target && !forms.site.hidden) { target.focus(); target.select(); }
  }

  // ── выгрузка ──
  function fileName(report, ext) {
    var host = String(report.target.host || 'report').replace(/[^a-z0-9.\-]+/gi, '_');
    return 'furyshield-' + host + '-' + report.date.slice(0, 10) + '.' + ext;
  }

  function save(text, type, name) {
    var url = URL.createObjectURL(new Blob([text], { type: type + ';charset=utf-8' }));
    var a = h('a', { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }

  /** Самодостаточный HTML-файл: стили, скрипт и данные встроены. Тот же шаблон — в Scanner::standaloneHtml(). */
  function downloadHtml(report) {
    Promise.all([
      fetch('assets/style.css').then(function (r) { return r.text(); }),
      fetch('assets/report.js').then(function (r) { return r.text(); })
    ]).then(function (parts) {
      var data = JSON.stringify({ report: report, ui: ui, author: boot.author }).replace(/</g, '\\u003c').replace(/\u2028|\u2029/g, '');
      var esc = function (s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); };
      var open = '<scr' + 'ipt';
      var close = '</scr' + 'ipt>';
      var html = '<!DOCTYPE html><html lang="' + esc(boot.lang) + '"><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + esc('FuryShield — ' + report.target.host) + '</title>'
        + '<style>' + parts[0] + '</style></head><body class="fs-standalone"><main class="fs-wrap"><div id="fs-report"></div></main>'
        + open + ' type="application/json" id="fs-data">' + data + close
        + open + '>' + parts[1] + close
        + open + '>(function(){var d=JSON.parse(document.getElementById("fs-data").textContent);'
        + 'FuryReport.render(d.report,d.ui,d.author,document.getElementById("fs-report"),{standalone:true});})();' + close
        + '</body></html>';
      save(html, 'text/html', fileName(report, 'html'));
    }).catch(function () { showError(ui.err_network); });
  }
})();
