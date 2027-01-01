/* Security Scanner dashboard, module of the ad-security-scanner: the attack paths, the affected objects (table, copy, export) and the details
   of a finding (risk, collection note, recommendation, remediation, references, tracking). Registered for dashboard.js, which is loaded after it. */
var ADSSDashboardModules = typeof ADSSDashboardModules !== 'undefined' ? ADSSDashboardModules : [];
ADSSDashboardModules.push(function (api) {
  'use strict';

  var D = api.D, L = api.L, M = api.M, esc = api.esc, cnt = api.cnt, num = api.num;
  var AD = D.ad || { pathCheck: false, pathCheckId: 'AD-1301', attackPaths: [], chokePoints: [] };
  var PATHS = AD.attackPaths;
  var PATH_ID = AD.pathCheckId;
  var GRAPH = AD.graph ? ADSSGraph(api, AD) : null;

  /* the affected objects of a finding as shown; more: rows that are in the findings JSON only (the dashboard embeds at most 250 per finding) */
  function objectTable(f) { return f.table || { columns: [], rows: [], more: 0 }; }
  /* one export button per table of affected objects; it offers the five formats of the findings export */
  function exportMenu(attribute) {
    return '<details class="xmenu"><summary class="toggle" title="' + esc(L.export + ': ' + L.affectedObjects) + '">' + esc(L.export) + ' ▾</summary><div class="xmenu-list">' +
      ADSSExport.formats.map(function (x) { return '<button type="button" ' + attribute + '="' + x + '">' + (x === 'md' ? 'Markdown' : x.toUpperCase()) + '</button>'; }).join('') + '</div></details>';
  }
  /* exports exactly the columns and rows shown, nothing else of the finding or the run (the file name carries the id) */
  function exportObjects(format, f, t) {
    var out = ADSSExport.buildTable(format, { meta: M, labels: L, exportedAt: new Date().toISOString() }, { id: f.id, title: f.title, columns: t.columns, rows: t.rows, omitted: t.more || 0 });
    api.saveFile(String(f.id).replace(/[^A-Za-z0-9._-]+/g, '_') + '-' + L.objectsFile + '.' + out.ext, out.content, out.mime);
  }
  // ------------------------------------------------------------ all objects of a finding (second tab)

  var NAMES_PAGE = 600;   // names drawn at once
  var namesShown = NAMES_PAGE, namesOf = null;

  function nameCount(f) { return (f.objectGroups || []).reduce(function (n, g) { return n + g.names.length; }, 0); }
  /* the groups with the names that match the filter */
  function matchingGroups() {
    var el = document.getElementById('dr-names-q'), needle = el ? el.value.trim().toLowerCase() : '';
    return namesOf.objectGroups.map(function (g) {
      var whole = !needle || (g.label + ' ' + g.kind).toLowerCase().indexOf(needle) >= 0;
      return { label: g.label, kind: g.kind, names: whole ? g.names : g.names.filter(function (n) { return n.toLowerCase().indexOf(needle) >= 0; }) };
    }).filter(function (g) { return g.names.length; });
  }
  function drawNames() {
    var left = namesShown, groups = matchingGroups(), total = nameCount({ objectGroups: groups });
    document.getElementById('dr-names').innerHTML = (groups.length ? groups.map(function (g) {
      var names = g.names.slice(0, left);
      left -= names.length;
      return names.length ? (g.label ? '<h3>' + esc(g.label) + ' <span>' + (g.kind ? esc(g.kind) + ' · ' : '') + num(g.names.length) + '</span></h3>' : '') +
        '<ul>' + names.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul>' : '';
    }).join('') : '<p class="empty">' + esc(L.accNoMatch) + '</p>') +
      (total > namesShown ? '<p><button type="button" class="toggle" id="dr-names-more">' + esc(L.accMore) + ' (' + num(namesShown) + ' / ' + num(total) + ')</button></p>' : '');
  }
  function namesTable() {
    var groups = matchingGroups(), labels = groups.some(function (g) { return g.label; }), kinds = groups.some(function (g) { return g.kind; });
    return { columns: [L.nameColumn].concat(labels ? [L.groupColumn] : [], kinds ? [L.kindColumn] : []),
      rows: [].concat.apply([], groups.map(function (g) { return g.names.map(function (n) { return [n].concat(labels ? [g.label] : [], kinds ? [g.kind] : []); }); })) };
  }
  document.addEventListener('input', function (e) { if (e.target.id === 'dr-names-q') { namesShown = NAMES_PAGE; drawNames(); } });
  function showTab(name) {
    ['finding', 'objects'].forEach(function (t) {
      document.getElementById('dr-tab-' + t).setAttribute('aria-selected', String(t === name));
      document.getElementById('dr-panel-' + t).hidden = t !== name;
    });
    if (name === 'objects') { drawNames(); }
  }
  function withTabs(f, html) {
    if (!nameCount(f)) { return html; }
    namesOf = f; namesShown = NAMES_PAGE;
    var tab = function (name, label, on) { return '<button type="button" role="tab" id="dr-tab-' + name + '" data-dr-tab="' + name + '" aria-controls="dr-panel-' + name + '" aria-selected="' + on + '">' + esc(label) + '</button>'; };
    return '<div class="dr-tabs" role="tablist">' + tab('finding', L.tabFinding, true) + tab('objects', L.tabObjects + ' (' + num(nameCount(f)) + ')', false) + '</div>' +
      '<div id="dr-panel-finding" role="tabpanel" aria-labelledby="dr-tab-finding">' + html + '</div>' +
      '<div id="dr-panel-objects" role="tabpanel" aria-labelledby="dr-tab-objects" hidden><div class="names-bar"><input type="search" id="dr-names-q" placeholder="' + esc(L.filterNames) + '" aria-label="' + esc(L.filterNames) + '">' +
      '<button type="button" class="toggle" id="dr-names-copy">' + esc(L.copy) + '</button>' + exportMenu('data-names-export') + '</div><div class="names" id="dr-names"></div></div>';
  }
  /* copied with tabs between the cells, so that it can be pasted into a spreadsheet */
  function copyTable(button, table, fallback) {
    var text = [table.columns].concat(table.rows).map(function (r) { return r.join('\t'); }).join('\n');
    var done = function () { button.textContent = L.copied; setTimeout(function () { button.textContent = L.copy; }, 1400); };
    if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function () { selectText(fallback); }); } else { selectText(fallback); }
  }
  function selectText(id) {
    var el = document.getElementById(id);
    if (!el) { return; }
    var range = document.createRange(); range.selectNodeContents(el);
    var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
  }

  // ------------------------------------------------------------ attack paths

  function kindLabel(kind) { return L['kind' + api.cap(kind)] || L.kindPrincipal; }

  function pathRow(p) {
    var exposure = p.kind !== 'broad' && p.exposed > 0 ? ' · ' + cnt(p.exposed, 'viaMembership') : '';
    return '<div class="path"><div class="entry"><b>' + esc(p.entry) + '</b><span>' + esc(kindLabel(p.kind) + exposure) + ' · ' + esc(cnt(p.length, 'steps')) + '</span></div>' +
      '<div class="chain"><span class="node' + (p.kind === 'broad' ? ' broad' : '') + '">' + esc(p.entry) + '</span>' + p.steps.map(function (s) {
        return '<span class="rel">' + esc(s.relation) + '</span><span class="node' + (s.tier0 ? ' t0' : '') + '">' + esc(s.to) + '</span>';
      }).join('') + '</div></div>';
  }

  /* does the path lead through the object (entry included)? */
  function through(p, node) { return p.entry === node || p.steps.some(function (s) { return !s.tier0 && s.to === node; }); }

  /*
   * The paths as one graph that ends at Tier 0 on the right. Every path is a shortest one, so an object has one next step and the graph is a tree:
   * an object stands in the column of its distance to Tier 0, in the middle of what leads to it, and no line crosses another.
   */
  function pathGraph(paths, node, kind) {
    var W = 212, H = 28, ROW = 40, T0 = 92, tree = { kids: [], depth: 0 }, byKey = {}, all = [], rows = 0;
    paths.forEach(function (p) {
      [{ to: p.entry }].concat(p.steps).slice(0, -1).map(function (s, i) {
        var depth = p.steps.length - i, key = depth + '|' + s.to;
        if (!byKey[key]) { all.push(byKey[key] = { name: s.to, depth: depth, kids: [], paths: 0, step: p.steps[i], linked: false }); }
        var n = byKey[key];
        n.paths++;
        if (i === 0) { n.entry = p.kind; }
        return n;
      }).forEach(function (n, i, chain) {
        if (!n.linked) { n.linked = true; n.next = chain[i + 1] || tree; n.next.kids.push(n); }
      });
    });
    function weight(n) { return (n.entry === 'broad' || n.kids.some(function (k) { return weight(k) >= 1e6; }) ? 1e6 : 0) + n.paths; }
    (function place(n) {
      if (!n.kids.length) { n.y = ROW * rows++ + ROW / 2; return; }
      n.kids.sort(function (a, b) { return weight(b) - weight(a); }).forEach(place);
      n.y = (n.kids[0].y + n.kids[n.kids.length - 1].y) / 2;
    })(tree);
    var columns = Math.max.apply(null, all.map(function (n) { return n.depth; }));
    var GAP = Math.max(56, Math.min(200, 948 / columns - W));   // up to three columns fill the panel, more of them scroll
    var width = columns * (W + GAP) + T0 + 2, height = rows * ROW;
    function x(n) { return 1 + (columns - n.depth) * (W + GAP); }
    function at(p, i) { return i < 0 ? null : i === 0 ? p.entry : p.steps[i - 1].to; }
    function lit(n) { return !node || paths.some(function (p) { return through(p, node) && at(p, p.steps.length - n.depth) === n.name; }); }
    var lines = '', boxes = '';
    all.forEach(function (n) {
      var x1 = x(n) + W, x2 = x(n.next), mid = (x1 + x2) / 2, off = lit(n) ? '' : ' off', q = new URLSearchParams();
      if (kind) { q.set('kind', kind); }
      if (n.name !== node) { q.set('node', n.name); }
      lines += '<path class="g-line' + off + '" d="M' + x1 + ',' + n.y + 'C' + mid + ',' + n.y + ' ' + mid + ',' + n.next.y + ' ' + x2 + ',' + n.next.y + '" stroke-width="' + Math.min(1.5 + (n.paths - 1), 6) + '"/>';
      boxes += '<a class="g-node' + (n.entry === 'broad' ? ' broad' : '') + (n.paths > 1 ? ' shared' : '') + (n.name === node ? ' sel' : '') + off + '" href="' + esc(api.hrefWith('paths', q)) + '"' +
        api.tip(n.name, n.step.relation + ' → ' + (n.next.name || n.step.to) + ' · ' + cnt(n.paths, 'nPaths')) + ' aria-label="' + esc(n.name + ': ' + n.step.relation + ' → ' + (n.next.name || n.step.to) + ', ' + cnt(n.paths, 'nPaths')) + '">' +
        '<rect x="' + x(n) + '" y="' + (n.y - H / 2) + '" width="' + W + '" height="' + H + '"/><text x="' + (x(n) + 9) + '" y="' + (n.y + 4) + '">' + esc(shorten(n.name, n.paths > 1 ? 25 : 28)) + '</text>' +
        (n.paths > 1 ? '<text class="n" x="' + (x(n) + W - 9) + '" y="' + (n.y + 4) + '" text-anchor="end">' + n.paths + '</text>' : '') + '</a>';
    });
    return '<div class="path-graph"><svg viewBox="0 0 ' + width + ' ' + height + '" style="width:100%;min-width:' + Math.round(width * 0.8) + 'px;max-width:' + width + 'px" role="group" aria-label="' + esc(L.navPaths) + '">' + lines + boxes +
      '<g class="g-t0"><rect x="' + x(tree) + '" y="' + (tree.y - 22) + '" width="' + T0 + '" height="44"/><text x="' + (x(tree) + T0 / 2) + '" y="' + (tree.y + 5) + '" text-anchor="middle">Tier 0</text></g></svg></div>';
  }
  /* the end of a long path or name says more than its middle */
  function shorten(s, max) { return s.length <= max ? s : s.slice(0, 8) + '…' + s.slice(s.length - max + 9); }

  /* objects that several paths share: securing one of them closes all of these paths */
  function chokePoints() {
    if (!AD.chokePoints.length) { return ''; }
    return '<div class="sub-head">' + esc(L.chokePoints) + '</div><ul class="choke">' + AD.chokePoints.map(function (c) {
      var q = new URLSearchParams(); q.set('node', c.node);
      return '<li><a href="' + esc(api.hrefWith('paths', q)) + '"><b>' + esc(c.node) + '</b><span>' + esc(L.chokePaths.replace('{0}', num(c.paths)).replace('{1}', num(PATHS.length))) + '</span></a></li>';
    }).join('') + '</ul>';
  }

  function viewPaths(params) {
    var main = api.main();
    api.keepScroll();
    var html = api.head(M.profileTitle, L.navPaths, api.metaRight()) + (L.pathsLead ? '<p class="lead">' + esc(L.pathsLead) + '</p>' : '');
    if (!GRAPH) { main.innerHTML = html + (L.pathsAdvancedOnly ? '<p class="empty">' + esc(L.pathsAdvancedOnly) + '</p>' : ''); api.setList([]); return; }
    var broad = PATHS.filter(function (p) { return p.kind === 'broad'; }).length, reach = GRAPH.queries.filter(function (q) { return q.id === 'members'; })[0].result.starts.length;
    html += (PATHS.length ? '<section class="panel" style="margin-bottom:18px"><div class="kpis" style="margin-top:0;border-top:0">' +
      '<div class="kpi static"><div class="k">' + esc(L.paths) + '</div><div class="v crit">' + num(PATHS.length) + '</div></div>' +
      '<div class="kpi static"><div class="k">' + esc(L.broadPaths) + '</div><div class="v' + (broad ? ' crit' : '') + '">' + broad + '</div></div>' +
      '<div class="kpi static"><div class="k">' + esc(L.shortest) + '</div><div class="v">' + esc(cnt(Math.min.apply(null, PATHS.map(function (p) { return p.length; })), 'steps')) + '</div></div>' +
      '<div class="kpi static"><div class="k">' + esc(L.qMembers) + '</div><div class="v">' + num(reach) + '</div></div></div></section>' : L.noPaths ? '<p class="empty">' + esc(L.noPaths) + '</p>' : '') +
      '<section class="panel" id="path-explorer"></section>' + (AD.chokePoints.length ? '<section class="panel" style="margin-top:18px">' + chokePoints() + '</section>' : '') +
      '<p style="margin-top:14px"><button type="button" class="link-btn" data-finding="' + esc(PATH_ID) + '">' + esc(PATH_ID) + ' · ' + esc((api.getFinding(PATH_ID) || {}).title || '') + ' →</button></p>';
    main.innerHTML = html;
    GRAPH.mount(document.getElementById('path-explorer'), params);
    api.setList([PATH_ID]);
  }

  // ------------------------------------------------------------ start page: what to do first, attack paths, timeline, areas

  function panel(cls, title, sub, link, body) {
    return '<section class="panel ' + cls + '"><div class="panel-head"><div><h3>' + esc(title) + '</h3>' + (sub ? '<div class="sub">' + esc(sub) + '</div>' : '') + '</div>' +
      (link ? '<a class="link-btn" href="' + esc(link) + '">' + esc(L.showAll) + ' →</a>' : '') + '</div>' + body + '</section>';
  }
  function kpi(label, value, crit, href) {
    var inner = '<div class="k">' + esc(label) + '</div><div class="v' + (crit ? ' crit' : '') + '">' + esc(value) + '</div>';
    return href ? '<a class="kpi" href="' + esc(href) + '">' + inner + '</a>' : '<div class="kpi static">' + inner + '</div>';
  }

  /* the first work packages in the order of the plan, with the index before and after each */
  function firstPackages() {
    var list = [];
    D.plan.phases.forEach(function (ph) { ph.packages.forEach(function (p) { list.push({ p: p, when: ph.when }); }); });
    if (!list.length) { return '<p class="empty">' + esc(L.noPlan) + '</p>'; }
    return '<ol class="todo">' + list.slice(0, 5).map(function (x) {
      var p = x.p, known = p.scoreBefore != null && p.scoreAfter != null, gain = known ? p.scoreAfter - p.scoreBefore : 0;
      return '<li><a href="#/plan"><span class="no">' + esc(p.no) + '</span><span class="what"><b>' + esc(p.title) + '</b><span>' +
        [x.when, cnt(p.fail, 'nFindings'), p.effort].filter(Boolean).map(esc).join(' · ') + '</span></span>' +
        (known ? '<span class="gain"><b>' + (gain > 0 ? '+' + gain : '±0') + '</b><span>' + p.scoreBefore + ' → ' + p.scoreAfter + '</span></span>' : '') + '</a></li>';
    }).join('') + '</ol>' + (D.plan.note && list.slice(0, 5).some(function (x) { return x.p.scoreBefore != null && x.p.scoreBefore === x.p.scoreAfter; }) ? '<p class="muted cap-note">' + esc(D.plan.note) + '</p>' : '') + (D.plan.course ? '<div class="sub-head">' + esc(L.scoreCourseSub) + '</div><div class="chart">' + api.scoreCourse(620, 130, true) + '</div>' : '');
  }

  function pathPreview() {
    if (!AD.pathCheck || !PATHS.length) { return '<p class="empty">' + esc((AD.pathCheck ? L.noPaths : L.pathsAdvancedOnly) || '–') + '</p>'; }
    var broad = PATHS.filter(function (p) { return p.kind === 'broad'; }).length;
    var first = PATHS.slice().sort(function (a, b) { return (b.kind === 'broad') - (a.kind === 'broad') || a.length - b.length; }).slice(0, 14);
    return '<div class="kpis flat">' + kpi(L.paths, PATHS.length, true, '#/paths') + kpi(L.broadPaths, broad, broad > 0, '#/paths?kind=broad') +
      kpi(L.shortest, cnt(Math.min.apply(null, PATHS.map(function (p) { return p.length; })), 'steps'), false, '#/paths') + '</div>' + pathGraph(first, '', '') +
      (first.length < PATHS.length ? '<p class="muted">' + esc(L.graphPart.replace('{0}', num(first.length)).replace('{1}', num(PATHS.length))) + '</p>' : '') + chokePoints();
  }

  /* the index of every compared run over the time; the runs stand at their date */
  function runChart(runs) {
    var W = 620, H = 190, l = 30, r = 14, t = 16, b = 26, first = runs[0].time, span = runs[runs.length - 1].time - first;
    function x(i) { return l + (W - l - r) * (span > 0 ? (runs[i].time - first) / span : i / Math.max(1, runs.length - 1)); }
    function y(v) { return t + (H - t - b) * (1 - v / 100); }
    var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(L.timeline + ': ' + runs.map(function (q) { return q.date + ' ' + q.index; }).join(', ')) + '">';
    [0, 50, 100].forEach(function (g) {
      s += '<line x1="' + l + '" x2="' + (W - r) + '" y1="' + y(g) + '" y2="' + y(g) + '" stroke="#e8e6e1"/><text class="axis-label" x="' + (l - 6) + '" y="' + (y(g) + 4) + '" text-anchor="end">' + g + '</text>';
    });
    s += '<path d="' + runs.map(function (q, i) { return (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(q.index).toFixed(1); }).join('') + '" fill="none" stroke="#6e2dc8" stroke-width="2" stroke-linejoin="round"/>';
    runs.forEach(function (q, i) {
      var last = i === runs.length - 1;
      s += '<g class="hit"' + api.tip(q.date, L.index + ' ' + q.index + ' · ' + cnt(q.open, 'nFindings')) + '><circle cx="' + x(i).toFixed(1) + '" cy="' + y(q.index).toFixed(1) + '" r="14" fill="transparent"/>' +
        '<circle class="mark" cx="' + x(i).toFixed(1) + '" cy="' + y(q.index).toFixed(1) + '" r="5" fill="' + (last ? '#b40f82' : '#6e2dc8') + '" stroke="#fff" stroke-width="2"/></g>';
      if (i === 0 || last) {
        s += '<text class="axis-label" x="' + x(i).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="' + (last ? 'end' : 'start') + '">' + esc(q.date) + '</text>' +
          '<text x="' + x(i).toFixed(1) + '" y="' + (y(q.index) - 11).toFixed(1) + '" text-anchor="' + (last ? 'end' : 'start') + '" font-family="DM Mono, monospace" font-size="12" fill="#1a1a1a">' + q.index + '</text>';
      }
    });
    return s + '</svg>';
  }
  function trendList(label, ids) {
    if (!ids.length) { return ''; }
    return '<div class="sub-head">' + esc(label) + '</div><div class="trend-ids">' + ids.slice(0, 12).map(function (id) {
      var f = api.getFinding(id);
      return f ? '<button type="button" class="chip" data-finding="' + esc(id) + '"' + api.tip(f.title) + '>' + esc(id) + '</button>' : '<span class="chip">' + esc(id) + '</span>';
    }).join('') + (ids.length > 12 ? '<span class="muted">+ ' + num(ids.length - 12) + '</span>' : '') + '</div>';
  }
  function timelinePanel() {
    var h = AD.history;
    if (!h) { return ''; }
    var body = '<div class="timeline"><div class="chart">' + runChart(h.runs) + '</div><div><div class="kpis flat">' +
      kpi(L.trendNew, num(h.newFindings.length), h.newFindings.length > 0) + kpi(L.trendBack, num(h.backAgain.length), h.backAgain.length > 0) +
      kpi(L.trendFixed, num(h.fixed.length)) + kpi(L.trendOverdue, num(h.overdue), h.overdue > 0) + kpi(L.trendMedian, h.medianDays == null ? '–' : num(h.medianDays)) + '</div>' +
      trendList(L.trendNew, h.newFindings) + trendList(L.trendBack, h.backAgain) + trendList(L.trendFixed, h.fixed) + '</div></div>';
    var sub = h.before == null || h.now == null ? '' : L.trendSub.replace('{0}', h.before).replace('{1}', h.now);
    return panel('span-12', L.timeline, sub, '', body);
  }

  /* the audit areas, the weakest first: index, grade and the open findings by severity */
  function areaRanking() {
    var by = {};
    // the entries of the area itself: a check can also count in a second area
    D.areas.forEach(function (a) {
      var c = by[a.id] = {};
      a.itemIds.map(api.getFinding).filter(function (f) { return f && api.isOpen(f); }).forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
    });
    var critical = function (a) { return (by[a.id] || {}).critical || 0; };
    var max = Math.max.apply(null, D.areas.map(function (a) { return a.fail; }).concat([1]));
    return '<div class="rank rank-head"><span>' + esc(L.area) + '</span><span>' + esc(L.areaScore) + '</span><span>' + esc(L.openBySeverity) + '</span><span></span></div>' +
      D.areas.slice().sort(function (a, b) { return (a.index == null ? 101 : a.index) - (b.index == null ? 101 : b.index) || critical(b) - critical(a); }).map(function (a) {
        var c = by[a.id] || {};
        return '<button type="button" class="rank" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.title + ': ' + L.areaScore + ' ' + api.areaScore(a) + ', ' + cnt(a.fail, 'nFindings')) + '">' +
          '<span class="lbl"><b>' + esc(a.code) + '</b>' + esc(a.short) + '</span><span class="idx"><span class="bar"><i style="width:' + (a.index || 0) + '%"></i></span><span>' + esc(api.areaScore(a)) + '</span></span>' +
          '<span class="stack">' + api.SEV.filter(function (s) { return c[s]; }).map(function (s) {
            return '<i style="width:' + (100 * c[s] / max).toFixed(2) + '%;background:var(--sev-' + s + ')"' + api.tip(a.title, api.sevLabel(s) + ': ' + c[s]) + '></i>';
          }).join('') + '</span><span class="val">' + num(a.fail) + '</span></button>';
      }).join('');
  }

  function manualProgress() {
    var b = api.manualBadge();
    return b ? '<div class="sub-head"><a href="#/manual">' + esc(L.navManual) + ': ' + esc(b) + '</a></div>' : '';
  }

  function viewStart() {
    var top = D.items.filter(api.isOpen).slice(0, 8);
    api.main().innerHTML = api.head(M.profileTitle, L.managementSummary, api.metaRight()) + '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="hero"><div class="donut-wrap">' + api.donut(api.P.index, api.P.grade, 190) + '<div class="cap">' + esc(L.overallIndex) + '</div></div>' +
      '<div><p class="summary-text">' + esc(D.summary) + '</p><div class="kpis">' + D.kpis.map(function (k) { return kpi(k.label, num(k.value), k.crit, k.href); }).join('') + '</div></div></div></section>' +
      panel('span-7', L.startFirst, L.startFirstSub, '#/plan', firstPackages()) +
      panel('span-5', L.openBySeverity, cnt(api.P.fail, 'nFindings'), api.itemsHref({ status: 'fail' }), '<div class="chart">' + api.severityBars() + '</div><div class="sub-head">' + esc(L.statusSplit) + '</div>' +
        '<table class="data-table">' + D.statusShown.map(function (k) {
          return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ status: k })) + '"><td><span class="status-chip">' + api.sq(k, true) + esc(api.SL[k]) + '</span></td><td class="num">' + num(api.P[k] || 0) + '</td></tr>';
        }).join('') + '</table>' + manualProgress()) +
      panel('span-12', L.navPaths, L.startPathsSub, PATHS.length ? '#/paths' : '', pathPreview()) +
      timelinePanel() +
      panel('span-12', L.areas, L.startAreasSub, '#/areas', areaRanking()) +
      panel('span-12', L.topItems, L.topItemsSub, api.itemsHref({ status: 'fail' }), api.itemTable(top, false)) + '</div>';
    api.setList(top.map(function (f) { return f.id; }));
  }

  // ------------------------------------------------------------ user and computer accounts

  var ACC = D.accounts || null;
  var ACC_PAGE = 200;   // rows drawn at once: a large domain has tens of thousands of accounts

  function accDate(iso) { return iso && M.language === 'de' ? iso.slice(8) + '.' + iso.slice(5, 7) + '.' + iso.slice(0, 4) : iso; }

  /* kind: users or computers; tiles: the marks shown as key figures */
  function viewAccounts(kind, title, tiles) {
    return function (params) {
      var A = ACC && ACC[kind];
      if (!A) { api.go('overview'); return; }
      api.keepScroll();
      var columns = A.list.columns, flagAt = columns.length - 1;
      var flagOf = {};
      A.flags.forEach(function (f) { flagOf[f.key] = f; });
      var state = { flags: (params.get('flags') || '').split(',').filter(function (k) { return flagOf[k]; }), q: params.get('q') || '', sort: 0, dir: 1, shown: ACC_PAGE };
      var list = [];
      var label = function (c) { return c === 'flags' ? L.accFlags : L['acc' + api.cap(c)]; };
      var isDate = function (c) { return c === 'lastLogon' || c === 'passwordLastSet' || c === 'created'; };
      var small = function (c) { return c === 'passwordLastSet' || c === 'created' || c === 'location' ? 'hide-sm' : ''; };
      var kpi = function (name, value, key) {
        return '<a class="kpi" href="' + esc(api.hrefWith(kind, new URLSearchParams(key ? { flags: key } : {}))) + '"><div class="k">' + esc(name) + '</div><div class="v' + (key && flagOf[key].risk && value ? ' crit' : '') + '">' + num(value) + '</div></a>';
      };
      var main = api.main();
      main.innerHTML = api.head(M.profileTitle, title, api.metaRight()) + '<p class="lead">' + esc(A.lead) + '</p>' + (A.note ? '<p class="acc-note">' + esc(A.note) + '</p>' : '') +
        '<section class="panel" style="margin-bottom:18px"><div class="kpis flat">' + kpi(L.accTotal, A.total) + '<div class="kpi static"><div class="k">' + esc(L.accEnabled) + '</div><div class="v">' + num(A.enabled) + '</div></div>' +
        tiles.map(function (k) { return kpi(flagOf[k].label, flagOf[k].count, k); }).join('') + '</div></section>' +
        '<div class="filters" role="search"><input type="search" id="a-q" placeholder="' + esc(L.accSearch) + '" aria-label="' + esc(L.accSearch) + '" value="' + esc(state.q) + '">' +
        '<button type="button" class="toggle" id="a-reset">' + esc(L.resetFilters) + '</button></div>' +
        '<div class="export-bar"><span class="lbl">' + esc(L.export) + '</span>' + ADSSExport.formats.map(function (x) {
          return '<button type="button" class="toggle" data-acc-export="' + x + '">' + (x === 'md' ? 'Markdown' : x.toUpperCase()) + '</button>';
        }).join('') + '</div>' +
        '<div class="chips" style="margin-bottom:14px">' + A.flags.map(function (f) {
          return '<button type="button" class="chip" data-flag="' + esc(f.key) + '"' + api.tip(f.label, f.text) + '>' + esc(f.label) + ' <span class="c">' + num(f.count) + '</span></button>';
        }).join('') + '</div><div id="a-info"></div><p class="result-count" id="a-count" aria-live="polite"></p><section class="panel" id="a-list"></section>';

      function flagsOf(row) { return row[flagAt] ? row[flagAt].split(' ') : []; }
      function draw() {
        document.getElementById('a-count').textContent = L.accShown.replace('{0}', num(list.length)).replace('{1}', num(A.total));
        document.getElementById('a-list').innerHTML = !list.length ? '<p class="empty">' + esc(L.accNoMatch) + '</p>' :
          '<table class="data-table acc-table"><thead><tr>' + columns.map(function (c, i) {
            var on = state.sort === i;
            return '<th class="' + small(c) + '"' + (i === flagAt ? '>' + esc(label(c)) : ' aria-sort="' + (on ? (state.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="link-btn" style="color:inherit" data-acc-sort="' + i + '">' +
              esc(label(c)) + (on ? (state.dir > 0 ? ' ↑' : ' ↓') : '') + '</button>') + '</th>';
          }).join('') + '</tr></thead><tbody>' + list.slice(0, state.shown).map(function (r) {
            return '<tr>' + columns.map(function (c, i) {
              if (i === flagAt) { return '<td>' + flagsOf(r).map(function (k) { return '<span class="mark' + (flagOf[k].risk ? ' risk' : '') + '">' + esc(flagOf[k].label) + '</span>'; }).join('') + '</td>'; }
              return '<td class="' + (i === 0 ? 't' : isDate(c) ? 'date' : 's') + ' ' + small(c) + '">' + esc((isDate(c) ? accDate(r[i]) : r[i]) || '–') + '</td>';
            }).join('') + '</tr>';
          }).join('') + '</tbody></table>' + (list.length > state.shown ? '<p style="margin-top:14px"><button type="button" class="toggle" id="a-more">' + esc(L.accMore) + ' (' + num(state.shown) + ' / ' + num(list.length) + ')</button></p>' : '');
      }
      function update(push) {
        var needle = state.q.trim().toLowerCase();
        list = A.list.rows.filter(function (r) {
          var own = flagsOf(r);
          return state.flags.every(function (k) { return own.indexOf(k) >= 0; }) && (!needle || r.slice(0, flagAt).join(' ').toLowerCase().indexOf(needle) >= 0);
        });
        if (state.sort || state.dir < 0) {
          var date = isDate(columns[state.sort]);
          list.sort(function (x, y) {
            var a = x[state.sort], b = y[state.sort];
            return (date ? (a < b ? -1 : a > b ? 1 : 0) : a.localeCompare(b, M.language)) * state.dir;
          });
        }
        state.shown = ACC_PAGE;
        Array.prototype.forEach.call(main.querySelectorAll('[data-flag]'), function (c) { c.setAttribute('aria-pressed', String(state.flags.indexOf(c.getAttribute('data-flag')) >= 0)); });
        document.getElementById('a-info').innerHTML = state.flags.map(function (k) {
          var f = flagOf[k], item = f.checkId && api.getFinding(f.checkId);
          return '<p class="acc-info"><b>' + esc(f.label) + '</b> ' + esc(f.text) + (item ? ' <button type="button" class="link-btn" data-finding="' + esc(f.checkId) + '">' + esc(f.checkId) + ' →</button>' : '') + '</p>';
        }).join('');
        api.setList(state.flags.map(function (k) { return flagOf[k].checkId; }).filter(function (id, i, all) { return id && api.getFinding(id) && all.indexOf(id) === i; }));
        draw();
        if (push) {
          var p = new URLSearchParams();
          if (state.flags.length) { p.set('flags', state.flags.join(',')); }
          if (state.q) { p.set('q', state.q); }
          api.replace(kind, p);
        }
      }
      var qEl = document.getElementById('a-q'), timer;
      qEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { if (qEl.isConnected) { state.q = qEl.value; update(true); } }, 120); });
      document.getElementById('a-reset').addEventListener('click', function () { state.flags = []; state.q = qEl.value = ''; state.sort = 0; state.dir = 1; update(true); });
      Array.prototype.forEach.call(main.querySelectorAll('[data-flag]'), function (c) {
        c.addEventListener('click', function () {
          var k = c.getAttribute('data-flag'), i = state.flags.indexOf(k);
          if (i >= 0) { state.flags.splice(i, 1); } else { state.flags.push(k); }
          update(true);
        });
      });
      /* exports the accounts of the current selection, all pages */
      Array.prototype.forEach.call(main.querySelectorAll('[data-acc-export]'), function (b) {
        b.addEventListener('click', function () {
          var out = ADSSExport.buildTable(b.getAttribute('data-acc-export'), { meta: M, labels: L, exportedAt: new Date().toISOString() }, { id: title, title: title, columns: columns.map(label),
            rows: list.map(function (r) { return r.slice(0, flagAt).concat(flagsOf(r).map(function (k) { return flagOf[k].label; }).join(', ')); }) });
          api.saveFile(api.fileBase() + '-' + title + '.' + out.ext, out.content, out.mime);
        });
      });
      document.getElementById('a-list').addEventListener('click', function (e) {
        var s = e.target.closest('[data-acc-sort]');
        if (s) { var i = Number(s.getAttribute('data-acc-sort')); state.dir = state.sort === i ? -state.dir : 1; state.sort = i; update(false); return; }
        if (e.target.id === 'a-more') { state.shown += ACC_PAGE; draw(); }
      });
      update(false);
    };
  }

  // ------------------------------------------------------------ hooks

  return {
    icons: { users: '<circle cx="10" cy="7" r="3.5"/><path d="M3.5 17c.6-3.4 3-5 6.5-5s5.9 1.6 6.5 5"/>', computers: '<path d="M3 4h14v9H3zM7 17h6M10 13v4"/>', paths: '<circle cx="4" cy="15" r="2"/><circle cx="16" cy="5" r="2"/><path d="M5.5 13.5L9 10h2l3.5-3.5"/>' },
    nav: function () {
      return (ACC ? api.navItem('users', 'users', L.navUsers, num(ACC.users.total)) + api.navItem('computers', 'computers', L.navComputers, num(ACC.computers.total)) : '') + (AD.pathCheck ? api.navItem('paths', 'paths', L.navPaths, '') : '');
    },
    views: { paths: viewPaths, users: viewAccounts('users', L.navUsers, ['inactive', 'passwordNotRequired', 'passwordNeverExpires', 'disabled']),
      computers: viewAccounts('computers', L.navComputers, ['inactive', 'passwordNotRequired', 'unsupportedSystem', 'disabled']) },
    overview: viewStart,
    titles: { paths: L.navPaths, users: L.navUsers, computers: L.navComputers },
    planKpi: function () {
      return AD.pathCheck ? '<a class="kpi" href="#/paths"><div class="k">' + esc(L.navPaths) + '</div><div class="v' + (PATHS.length ? ' crit' : '') + '">' + PATHS.length + '</div></a>' : '';
    },
    /* the first affected objects under the summary of a finding */
    rowDetail: function (f) {
      var details = (f.details || []).slice(0, 3).map(esc).join('<br>');
      var more = (f.details || []).length + (f.moreDetails || 0) - 3;
      return '<p class="desc">' + esc(f.summary) + '</p>' + (details ? '<p class="desc mono" style="font-size:12px">' + details + (more > 0 ? '<br>… +' + more : '') + '</p>' : '');
    },
    rowFacts: function (f) { return f.affected ? '<span>' + esc(cnt(f.affected, 'nObjects')) + '</span>' : ''; },
    column: { key: 'objects', label: L.objects, cls: 'num hide-sm', cell: function (f) { return f.affected ? num(f.affected) : '–'; }, sort: function (f) { return -(f.affected || 0); } },
    hay: function (f) { return (f.category || '') + ' ' + (f.details || []).join(' '); },
    drawerScore: function (f) { return f.cvss > 0 ? '<span class="pill">CVSS ' + Number(f.cvss).toFixed(1) + '</span>' : ''; },
    drawerFacts: function (f) { return f.affected ? '<span class="pill">' + esc(cnt(f.affected, 'nObjects')) + '</span>' : ''; },
    drawerBody: function (f) {
      var passed = f.status === 'pass';
      var html = '<div class="k">' + esc(L.description) + '</div><p>' + esc(f.summary || '—') + '</p>';
      var objects = objectTable(f);
      if (objects.rows.length) {
        html += '<div class="k">' + esc(L.affectedObjects) + ' (' + num(objects.rows.length + objects.more) + ')<button type="button" class="toggle" id="dr-copy">' + esc(L.copy) + '</button>' +
          exportMenu('data-obj-export') + '</div>';
        html += '<div class="obj-table" id="dr-objs"><table class="data-table"><thead><tr>' + objects.columns.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
            objects.rows.map(function (r) { return '<tr>' + objects.columns.map(function (c, k) { return '<td>' + esc(r[k]) + '</td>'; }).join('') + '</tr>'; }).join('') + '</tbody></table></div>' +
            (objects.more > 0 ? '<p class="obj-more">… ' + esc(cnt(objects.more, 'moreInJson')) + '</p>' : '') +
          (nameCount(f) ? '<p style="margin-top:8px"><button type="button" class="link-btn" data-dr-tab="objects">' + esc(L.showNames.replace('{0}', num(nameCount(f)))) + ' →</button></p>' : '');
      }
      if (f.id === PATH_ID && PATHS.length) {
        html += '<div class="k">' + esc(L.navPaths) + ' (' + PATHS.length + ')</div>' + PATHS.slice(0, 5).map(pathRow).join('') +
          '<p style="margin-top:8px"><a class="link-btn" href="#/paths">' + esc(L.showAll) + ' →</a></p>';
      }
      if (f.riskHtml) { html += '<div class="k">' + esc(passed ? L.riskIfDeviates : L.risk) + '</div><div class="md">' + f.riskHtml + '</div>'; }
      if (f.collectionNoteHtml) { html += '<div class="k">' + esc(L.collectionNote) + '</div><div class="md">' + f.collectionNoteHtml + '</div>'; }
      if (f.remediationHtml) { html += '<div class="k">' + esc(L.recommendation) + '</div><div class="rec md">' + f.remediationHtml + '</div>'; }
      if (f.mitigationHtml) { html += '<div class="k">' + esc(passed ? L.mitigationIfDeviates : L.mitigation) + '</div><div class="md">' + f.mitigationHtml + '</div>'; }
      if (f.references.length || f.mitre.length) {
        html += '<div class="k">' + esc(L.references) + '</div><div class="refs">' + f.references.map(esc).join('<br>') +
          (f.mitre.length ? (f.references.length ? '<br>' : '') + 'MITRE ATT&amp;CK: ' + esc(f.mitre.join(', ')) : '') + '</div>';
      }
      if (f.tracking) {
        var t = f.tracking;
        html += '<div class="k">' + esc(L.tracking) + '</div><p class="mono">' + ['status', 'owner', 'due', 'ticket'].filter(function (k) { return t[k]; }).map(function (k) { return esc(t[k]); }).join(' · ') +
          (t.note ? '<br>' + esc(t.note) : '') + '</p>';
      }
      return withTabs(f, html);
    },
    drawerClick: function (t, f, e) {
      if (t.hasAttribute('data-obj-export')) {
        if (f) { exportObjects(t.getAttribute('data-obj-export'), f, objectTable(f)); }
        var menu = t.closest('details');
        if (menu) { menu.open = false; }
        return;
      }
      if (t.hasAttribute('data-names-export')) {
        exportObjects(t.getAttribute('data-names-export'), f, namesTable());
        t.closest('details').open = false;
        return;
      }
      if (t.hasAttribute('data-dr-tab')) { showTab(t.getAttribute('data-dr-tab')); return; }
      if (t.id === 'dr-names-more') { namesShown += NAMES_PAGE; drawNames(); return; }
      if (t.id === 'dr-names-copy') { copyTable(t, namesTable(), 'dr-names'); return; }
      if (t.id === 'dr-copy') { copyTable(t, objectTable(f), 'dr-objs'); return; }
      if (t.tagName === 'A' && t.getAttribute('href') === '#/paths') { e.preventDefault(); api.go('paths'); }
    }
  };
});
