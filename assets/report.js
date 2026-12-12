/* FuryShield — отрисовка отчёта. Используется и на странице, и в скачанном HTML-файле. */
(function (global) {
  'use strict';

  var SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'ok'];
  var SVG_NS = 'http://www.w3.org/2000/svg';

  /** Создаёт элемент. Данные попадают в документ только как текст. */
  function h(tag, attrs, children) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (attrs[k] === null || attrs[k] === undefined || attrs[k] === false) { return; }
        if (k === 'class') { el.className = attrs[k]; }
        else if (k === 'text') { el.textContent = attrs[k]; }
        else if (k === 'onclick') { el.addEventListener('click', attrs[k]); }
        else { el.setAttribute(k, attrs[k] === true ? '' : attrs[k]); }
      });
    }
    (children || []).forEach(function (c) {
      if (c === null || c === undefined || c === false) { return; }
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return el;
  }

  function svg(tag, attrs) {
    var el = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, attrs[k]); });
    return el;
  }

  function logo() {
    var s = svg('svg', { viewBox: '0 0 32 32', 'class': 'fs-logo', 'aria-hidden': 'true' });
    s.appendChild(svg('path', { 'class': 'fs-logo-body', d: 'M16 2.5 4.5 6.6v8.2c0 7 4.6 12.4 11.5 14.7 6.9-2.3 11.5-7.7 11.5-14.7V6.6Z' }));
    s.appendChild(svg('path', { 'class': 'fs-logo-mark', d: 'm10.8 16.2 3.6 3.6 6.8-7.4' }));
    return s;
  }

  /** `код` внутри строки. */
  function inline(text, parent) {
    text.split('`').forEach(function (part, i) {
      if (part === '') { return; }
      parent.appendChild(i % 2 ? h('code', { text: part }) : document.createTextNode(part));
    });
  }

  /** Текст с блоками ``` кода ``` и абзацами. */
  function rich(text) {
    var box = document.createDocumentFragment();
    String(text || '').split('```').forEach(function (part, i) {
      if (i % 2) {
        box.appendChild(h('pre', { text: part.replace(/^\n+|\n+$/g, '') }));
        return;
      }
      part.split('\n').forEach(function (line) {
        if (line.trim() === '') { return; }
        var p = h('p');
        inline(line, p);
        box.appendChild(p);
      });
    });
    return box;
  }

  /** Итоговый балл. Та же формула — в src/Scanner.php. */
  /** Пояснение к оценке. Та же логика — в Scanner::score(). */
  function verdict(result, ui) {
    var c = result.counts;
    var key = c.critical > 0 ? 'verdict_crit' : (c.high > 0 ? 'verdict_high' : (result.score < 75 ? 'verdict_many' : (c.medium + c.low > 0 ? 'verdict_some' : 'verdict_clean')));
    var text = ui[key] || ui['verdict_' + result.grade] || '';
    return String(text).replace('{n}', c.critical > 0 ? c.critical : c.high);
  }

  function score(findings) {
    var weights = { critical: 30, high: 15, medium: 7, low: 2 };
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, ok: 0 };
    var penalty = 0;
    findings.forEach(function (f) {
      if (counts[f.severity] !== undefined) { counts[f.severity]++; }
      penalty += weights[f.severity] || 0;
    });
    var s = Math.max(0, 100 - penalty);
    if (counts.critical > 0) { s = Math.min(s, 39); }
    else if (counts.high > 0) { s = Math.min(s, 74); }
    var grade = s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F';
    return { score: s, grade: grade, counts: counts };
  }

  function ring(result, ui) {
    var r = 52;
    var len = 2 * Math.PI * r;
    var s = svg('svg', { viewBox: '0 0 120 120', role: 'img', 'aria-label': ui.grade_label + ' ' + result.grade + ', ' + result.score + ' ' + ui.score_of });
    s.appendChild(svg('circle', { 'class': 'fs-ring-track', cx: 60, cy: 60, r: r }));
    s.appendChild(svg('circle', {
      'class': 'fs-ring-value', cx: 60, cy: 60, r: r,
      'stroke-dasharray': (Math.max(result.score, 2) / 100 * len).toFixed(1) + ' ' + len.toFixed(1)
    }));
    return h('div', { 'class': 'fs-ring' }, [
      s,
      h('div', { 'class': 'fs-ring-label' }, [h('b', { text: result.grade }), h('span', { text: result.score + ' ' + ui.score_of })])
    ]);
  }

  function item(f, ui, moduleTitles, open) {
    var body = h('div', { 'class': 'fs-item-body' });
    if (f.why) {
      body.appendChild(h('h3', { text: ui.why_label }));
      body.appendChild(rich(f.why));
    }
    if (f.evidence) {
      body.appendChild(h('h3', { text: ui.evidence_label }));
      body.appendChild(h('pre', { 'class': 'fs-evidence', text: f.evidence }));
    }
    if (f.fix) {
      body.appendChild(h('h3', { text: ui.fix_label }));
      body.appendChild(rich(f.fix));
    }
    return h('details', { 'class': 'fs-item fs-sev-' + f.severity, open: open }, [
      h('summary', null, [
        h('span', { 'class': 'fs-tags' }, [
          h('span', { 'class': 'fs-badge', text: ui['sev_' + f.severity] }),
          h('span', { 'class': 'fs-module', text: moduleTitles[f.module] || '' })
        ]),
        h('span', { 'class': 'fs-item-title', text: f.title })
      ]),
      body
    ]);
  }

  function authorCard(author, ui) {
    if (!author || !author.name) { return null; }
    var links = h('div', { 'class': 'fs-author-links' });
    (author.links || []).forEach(function (l) {
      if (/^(https?:\/\/|mailto:)/i.test(l.url)) {
        links.appendChild(h('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.label || l.url }));
      }
    });
    return h('div', { 'class': 'fs-card fs-author' }, [
      h('div', { 'class': 'fs-avatar', 'aria-hidden': 'true', text: author.name.trim().charAt(0).toUpperCase() }),
      h('div', null, [
        h('b', { text: author.name }),
        author.role ? h('div', { 'class': 'fs-role', text: author.role }) : null,
        author.about ? h('p', { text: author.about }) : null,
        links.childNodes.length ? links : null
      ])
    ]);
  }

  /**
   * Рисует отчёт в container.
   * opts: { standalone: bool, actions: [узлы кнопок] }
   */
  function render(report, ui, author, container, opts) {
    opts = opts || {};
    var result = score(report.findings);
    var order = {};
    SEVERITIES.forEach(function (s, i) { order[s] = i; });
    var moduleTitles = {};
    report.modules.forEach(function (m) { moduleTitles[m.id] = m.title; });

    var issues = report.findings.filter(function (f) { return f.severity !== 'ok' && f.severity !== 'info'; })
      .sort(function (a, b) { return order[a.severity] - order[b.severity]; });
    var infos = report.findings.filter(function (f) { return f.severity === 'info'; });
    var oks = report.findings.filter(function (f) { return f.severity === 'ok'; });

    var root = h('div', { 'class': 'fs-report' });

    if (opts.standalone) {
      root.appendChild(h('div', { 'class': 'fs-brand fs-report-brand' }, [logo(), 'FuryShield']));
    }

    var date = new Date(report.date);
    var dateText = isNaN(date) ? report.date : date.toLocaleString(document.documentElement.lang || undefined, { dateStyle: 'long', timeStyle: 'short' });
    root.appendChild(h('div', { 'class': 'fs-report-head' }, [
      h('div', { 'class': 'fs-eyebrow', text: ui.report_title + ' · ' + (report.mode === 'server' ? ui.mode_server : ui.mode_site) }),
      h('h1', { text: report.target.url || report.target.host }),
      h('div', { 'class': 'fs-meta' }, [
        h('span', { text: ui.generated + ': ' + dateText }),
        report.target.ip ? h('span', { text: ui.ip + ': ' + report.target.ip }) : null,
        h('span', { text: 'FuryShield ' + (report.version || '') })
      ])
    ]));

    var chips = h('div', { 'class': 'fs-chips' });
    ['critical', 'high', 'medium', 'low', 'ok'].forEach(function (s) {
      var n = result.counts[s];
      chips.appendChild(h('span', { 'class': 'fs-chip fs-sev-' + s + (n ? '' : ' fs-zero') }, [h('b', { text: String(n) }), ui['sev_' + s]]));
    });
    root.appendChild(h('div', { 'class': 'fs-card fs-summary fs-grade-' + result.grade }, [
      ring(result, ui),
      h('div', null, [h('p', { 'class': 'fs-verdict', text: verdict(result, ui) }), chips])
    ]));

    if (opts.actions && opts.actions.length) {
      root.appendChild(h('div', { 'class': 'fs-actions' }, opts.actions));
    }

    // ── проблемы ──
    var issuesSection = h('section', { 'class': 'fs-section' });
    var toggle = null;
    if (issues.length > 1) {
      var expanded = false;
      toggle = h('button', { type: 'button', 'class': 'fs-link', text: ui.btn_expand, onclick: function () {
        expanded = !expanded;
        Array.prototype.forEach.call(issuesSection.querySelectorAll('details'), function (d) { d.open = expanded; });
        toggle.textContent = expanded ? ui.btn_collapse : ui.btn_expand;
      } });
    }
    issuesSection.appendChild(h('div', { 'class': 'fs-section-head' }, [h('h2', { text: ui.issues_title + (issues.length ? ' (' + issues.length + ')' : '') }), toggle]));
    if (issues.length) {
      issuesSection.appendChild(h('p', { 'class': 'fs-note', text: ui.issues_hint }));
      issues.forEach(function (f, i) { issuesSection.appendChild(item(f, ui, moduleTitles, i === 0)); });
    } else {
      issuesSection.appendChild(h('p', { 'class': 'fs-note', text: ui.issues_none }));
    }
    root.appendChild(issuesSection);

    // ── в порядке ──
    if (oks.length) {
      var list = h('ul', { 'class': 'fs-oklist fs-card' });
      oks.forEach(function (f) {
        list.appendChild(h('li', null, [h('span', { 'class': 'fs-tick', 'aria-hidden': 'true' }), h('div', null, [h('b', { text: f.title }), h('span', { text: f.why })])]));
      });
      root.appendChild(h('section', { 'class': 'fs-section' }, [h('h2', { text: ui.ok_title + ' (' + oks.length + ')' }), list]));
    }

    // ── к сведению ──
    if (infos.length) {
      var infoSection = h('section', { 'class': 'fs-section' }, [h('h2', { text: ui.info_title })]);
      infos.forEach(function (f) { infoSection.appendChild(item(f, ui, moduleTitles, false)); });
      root.appendChild(infoSection);
    }

    // ── что проверялось ──
    var checks = h('ul', { 'class': 'fs-checks fs-card' });
    report.modules.forEach(function (m) {
      checks.appendChild(h('li', null, [
        h('span', { text: m.title }),
        h('span', { 'class': 'fs-state', text: ui['step_' + m.status] || m.status }),
        m.note ? h('span', { 'class': 'fs-check-note', text: m.note }) : null
      ]));
    });
    root.appendChild(h('section', { 'class': 'fs-section' }, [h('h2', { text: ui.checks_title }), checks]));

    // ── автор ──
    var card = authorCard(author, ui);
    var about = h('section', { 'class': 'fs-section' }, [
      card ? h('h2', { text: ui.author_title }) : null,
      card,
      h('p', { 'class': 'fs-disclaimer', text: ui.disclaimer })
    ]);
    root.appendChild(about);

    container.textContent = '';
    container.appendChild(root);
    return result;
  }

  // при печати раскрываем все пункты, чтобы в PDF попало всё
  if (typeof window !== 'undefined') {
    var reopen = [];
    window.addEventListener('beforeprint', function () {
      reopen = [];
      Array.prototype.forEach.call(document.querySelectorAll('details.fs-item'), function (d) {
        if (!d.open) { reopen.push(d); d.open = true; }
      });
    });
    window.addEventListener('afterprint', function () {
      reopen.forEach(function (d) { d.open = false; });
    });
  }

  global.FuryReport = { render: render, score: score, h: h, logo: logo, authorCard: authorCard, inline: inline };
})(typeof window !== 'undefined' ? window : this);
