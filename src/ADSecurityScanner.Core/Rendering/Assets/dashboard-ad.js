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

  function pathHref(p) { var q = new URLSearchParams(); q.set('from', p.entry); return api.hrefWith('paths', q); }
  /* the steps of a path from the entry to the object that gives control of the domain */
  function chain(p) {
    return '<span class="chain"><span class="node' + (p.kind === 'broad' ? ' broad' : '') + '">' + esc(p.entry) + '</span>' + p.steps.map(function (s, i) {
      return '<span class="rel">' + esc(s.relation) + '</span><span class="node' + (i === p.steps.length - 1 ? ' t0' : '') + '">' + esc(s.to) + '</span>';
    }).join('') + '</span>';
  }

  /* the area of the path check has one finding per path; here the way to the graph and the other queries */
  var PATH_AREA = D.areas.filter(function (a) { return a.itemIds.some(function (id) { return id.split('.')[0] === PATH_ID; }); })[0];
  function areaPaths(a) {
    if (a !== PATH_AREA || !GRAPH) { return ''; }
    return '<section class="panel" style="margin-top:18px"><a class="link-btn" href="#/paths">' + esc(L.pathsOpen) + ' →</a><div class="sub-head">' + esc(L.gQueries) + '</div>' + queryLinks() + '</section>';
  }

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
      '<p style="margin-top:14px">' + (PATH_AREA ? '<a class="link-btn" href="#/area/' + encodeURIComponent(PATH_AREA.id) + '">' + esc(PATH_AREA.code + ' · ' + PATH_AREA.title) + ' →</a>' : '') + '</p>';
    main.innerHTML = html;
    GRAPH.mount(document.getElementById('path-explorer'), params);
    api.setList([]);
  }

  // ------------------------------------------------------------ start page: what to do first, attack paths, areas

  function panel(cls, title, sub, link, body) {
    return '<section class="panel ' + cls + '"><div class="panel-head"><div><h3>' + esc(title) + '</h3>' + (sub ? '<div class="sub">' + esc(sub) + '</div>' : '') + '</div>' +
      (link ? '<a class="link-btn" href="' + esc(link) + '">' + esc(L.showAll) + ' →</a>' : '') + '</div>' + body + '</section>';
  }
  function kpi(label, value, crit, href) {
    var inner = '<div class="k">' + esc(label) + '</div><div class="v' + (crit ? ' crit' : '') + '">' + esc(value) + '</div>';
    return href ? '<a class="kpi" href="' + esc(href) + '">' + inner + '</a>' : '<div class="kpi static">' + inner + '</div>';
  }

  /* the first work packages in the order of the plan */
  function firstPackages() {
    var list = [];
    D.plan.phases.forEach(function (ph) { ph.packages.forEach(function (p) { list.push({ p: p, when: ph.when }); }); });
    if (!list.length) { return '<p class="empty">' + esc(L.noPlan) + '</p>'; }
    return '<ol class="todo">' + list.slice(0, 5).map(function (x) {
      var p = x.p;
      return '<li><a href="#/plan"><span class="no' + (/^1\b/.test(p.no) ? ' now' : '') + '">' + esc(p.no) + '</span><span class="what"><b>' + esc(p.title) + '</b><span>' +
        [x.when, cnt(p.fail, 'nFindings'), p.effort].filter(Boolean).map(esc).join(' · ') + '</span></span></a></li>';
    }).join('') + '</ol>';
  }

  /* the titles of the queries; the drawing is on the page of the paths */
  function queryLinks() {
    if (!GRAPH) { return '<p class="empty">' + esc(L.pathsAdvancedOnly || '–') + '</p>'; }
    return '<ul class="query-links">' + GRAPH.queries.map(function (q) {
      return '<li><a href="#/paths?q=' + q.id + '" title="' + esc(q.hint) + '">' + esc(q.label) + '</a></li>';
    }).join('') + '</ul>';
  }

  /* the audit areas in the order of their numbers: index, grade and the open findings by severity */
  function areaRanking() {
    var by = {};
    // the entries of the area itself: a check can also count in a second area
    D.areas.forEach(function (a) {
      var c = by[a.id] = {};
      a.itemIds.map(api.getFinding).filter(function (f) { return f && api.isOpen(f); }).forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
    });
    var max = Math.max.apply(null, D.areas.map(function (a) { return a.fail; }).concat([1]));
    return '<div class="rank rank-head"><span>' + esc(L.area) + '</span><span>' + esc(L.areaScore) + '</span><span>' + esc(L.openBySeverity) + '</span><span></span></div>' +
      D.areas.map(function (a) {
        var c = by[a.id] || {};
        return '<button type="button" class="rank" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.title + ': ' + L.areaScore + ' ' + api.areaScore(a) + ', ' + cnt(a.fail, 'nFindings')) + '">' +
          '<span class="lbl"><b>' + esc(a.code) + '</b>' + esc(a.short) + '</span><span class="idx"><span class="bar"><i style="width:' + (a.index || 0) + '%"></i></span><span>' + esc(api.areaScore(a)) + '</span></span>' +
          '<span class="stack">' + api.SEV.filter(function (s) { return c[s]; }).map(function (s) {
            return '<i style="width:' + (100 * c[s] / max).toFixed(2) + '%;background:var(--sev-' + s + ')"' + api.tip(a.title, api.sevLabel(s) + ': ' + c[s]) + '></i>';
          }).join('') + '</span><span class="val">' + num(a.fail) + '</span></button>';
      }).join('');
  }

  function viewStart() {
    var top = D.items.filter(api.isOpen).slice(0, 8);
    api.main().innerHTML = api.head(M.profileTitle, L.managementSummary, api.metaRight()) + '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="hero"><div class="donut-wrap">' + api.donut(api.P.index, api.P.grade, 190) + '<div class="cap">' + esc(L.overallIndex) + '</div></div>' +
      '<div><p class="summary-text">' + esc(D.summary) + '</p><div class="kpis">' + D.kpis.map(function (k) { return kpi(k.label, num(k.value), k.crit, k.href); }).join('') + '</div></div></div></section>' +
      panel('span-7', L.startFirst, L.startFirstSub, '#/plan', firstPackages()) +
      panel('sky span-5', L.openBySeverity, cnt(api.P.fail, 'nFindings'), api.itemsHref({ status: 'fail' }), '<div class="chart">' + api.severityBars() + '</div><div class="sub-head">' + esc(L.statusSplit) + '</div>' +
        '<table class="data-table">' + D.statusShown.map(function (k) {
          return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ status: k })) + '"><td><span class="status-chip">' + api.sq(k, true) + esc(api.SL[k]) + '</span></td><td class="num">' + num(api.P[k] || 0) + '</td></tr>';
        }).join('') + '</table>') +
      panel('span-12', L.navPaths, L.startPathsSub, '', queryLinks()) +
      panel('span-12', L.areas, L.startAreasSub, '#/areas', areaRanking()) +
      panel('span-12', L.topItems, L.topItemsSub, api.itemsHref({ status: 'fail' }), api.itemTable(top, false)) + '</div>';
    api.setList(top.map(function (f) { return f.id; }));
  }

  // ------------------------------------------------------------ privileged groups and their members

  /* the value that is the safe one: shown green, the other one red */
  var SAFE = { enabled: true, active: true, passwordNeverExpires: false, lockedOut: false, smartCardRequired: true, serviceAccount: false, cannotBeDelegated: true, protectedUser: true, privileged: false, noPreAuthentication: false, reversibleEncryption: false,
    suppliesSubject: false, exportableKey: false, noSecurityExtension: false, logon: null, approval: null };   // null: neither value is good or bad

  /* the text of a value */
  function cellText(type, v) { return v == null || v === '' ? '–' : type === 'flag' ? (v ? L.yes : L.no) : type === 'date' ? accDate(v) : type === 'num' ? num(v) : Array.isArray(v) ? v.join(', ') || '–' : String(v); }
  function flagClass(key, v) { return v == null || SAFE[key] === null ? '' : v === SAFE[key] ? ' good' : ' bad'; }

  /* a table with search, sort and export. column: { key, type: name, num, int (a number without separators), date, flag or text }; link(row): the address behind the first cell, if it has one */
  function grid(el, id, title, columns, rows, link, none) {
    var state = { q: '', sort: 0, dir: 1, shown: 200 }, list = rows;
    function text(c, v) { return cellText(c.type, v); }
    el.innerHTML = '<div class="filters" role="search"><input type="search" placeholder="' + esc(L.pgSearch) + '" aria-label="' + esc(L.pgSearch) + '"></div>' +
      '<div class="export-bar"><span class="lbl">' + esc(L.export) + '</span>' + ADSSExport.formats.map(function (x) {
        return '<button type="button" class="toggle" data-grid-export="' + x + '">' + (x === 'md' ? 'Markdown' : x.toUpperCase()) + '</button>';
      }).join('') + '</div><p class="result-count" aria-live="polite"></p><section class="panel grid-scroll"></section>';
    function draw() {
      el.querySelector('.result-count').textContent = L.pgShown.replace('{0}', num(list.length)).replace('{1}', num(rows.length));
      el.querySelector('.grid-scroll').innerHTML = !list.length ? '<p class="empty">' + esc(rows.length ? L.accNoMatch : none || L.pgNone) + '</p>' :
        '<table class="data-table pg-table"><thead><tr>' + columns.map(function (c, i) {
          var on = state.sort === i;
          return '<th class="' + c.type + '" aria-sort="' + (on ? (state.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="link-btn" style="color:inherit" data-grid-sort="' + i + '"' +
            ' title="' + esc(L['pgt_' + c.key] || '') + '"' + '>' + esc(c.label || L['pg_' + c.key]) + (on ? (state.dir > 0 ? ' ↑' : ' ↓') : '') + '</button></th>';
        }).join('') + '</tr></thead><tbody>' + list.slice(0, state.shown).map(function (r) {
          return '<tr>' + columns.map(function (c, i) {
            var v = text(c, r[i]), to = i === 0 && link(r);
            return '<td data-label="' + esc(c.label || L['pg_' + c.key]) + '" class="' + c.type + (c.type === 'flag' ? flagClass(c.key, r[i]) : c.key === 'minimalKeySize' && shortKey(r[i]) ? ' bad' : '') + '">' + (to ? '<a href="' + esc(to) + '">' + esc(v) + '</a>' : esc(v)) + '</td>';
          }).join('') + '</tr>';
        }).join('') + '</tbody></table>' + (list.length > state.shown ? '<p style="margin-top:14px"><button type="button" class="toggle" data-grid-more>' + esc(L.accMore) + ' (' + num(state.shown) + ' / ' + num(list.length) + ')</button></p>' : '');
    }
    function update() {
      var needle = state.q.trim().toLowerCase(), at = state.sort, kind = columns[at].type;
      list = rows.filter(function (r) { return !needle || columns.some(function (c, i) { return c.type !== 'flag' && text(c, r[i]).toLowerCase().indexOf(needle) >= 0; }); });
      list = list.slice().sort(function (x, y) {
        var a = x[at], b = y[at];
        return (kind === 'name' || kind === 'text' ? String(a || '').localeCompare(String(b || ''), M.language) : kind === 'date' ? ((a || '') < (b || '') ? -1 : (a || '') > (b || '') ? 1 : 0) : Number(a) - Number(b)) * state.dir;
      });
      draw();
    }
    el.addEventListener('input', function (e) { if (e.target.type === 'search') { state.q = e.target.value; state.shown = 200; update(); } });
    el.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b) { return; }
      if (b.hasAttribute('data-grid-more')) { state.shown += 200; draw(); return; }
      var format = b.getAttribute('data-grid-export'), sort = b.getAttribute('data-grid-sort');
      if (format) {
        var out = ADSSExport.buildTable(format, { meta: M, labels: L, exportedAt: new Date().toISOString() }, { id: '', title: title, columns: columns.map(function (c) { return c.label || L['pg_' + c.key]; }),
          rows: list.map(function (r) { return columns.map(function (c, i) { return text(c, r[i]); }); }), omitted: 0 });
        api.saveFile(id.replace(/[^A-Za-z0-9._-]+/g, '_') + '.' + out.ext, out.content, out.mime);
      } else if (sort != null) {
        state.dir = state.sort === Number(sort) ? -state.dir : columns[sort].type === 'name' || columns[sort].type === 'text' ? 1 : -1;
        state.sort = Number(sort);
        update();
        el.querySelector('[data-grid-sort="' + sort + '"]').focus();
      }
    });
    update();
  }

  /* every user of the groups once */
  function allMembers(groups) {
    var seen = {};
    groups.forEach(function (g) { g.rows.forEach(function (r) { seen['$' + String(r[0]).toLowerCase()] = r; }); });
    return Object.keys(seen).map(function (k) { return seen[k]; });
  }

  /* a window over the page; path and params: its address while it is open */
  function openWindow(title, body, path, params) {
    // the browser keeps the focus inside, closes with Esc and gives the focus back
    var box = document.createElement('dialog');
    box.className = 'pg-dialog';
    box.setAttribute('aria-labelledby', 'pg-title');
    box.innerHTML = '<header><h2 id="pg-title">' + esc(title) + '</h2><button type="button" class="pg-close" aria-label="' + esc(L.close) + '">×</button></header><div class="pg-body">' + body + '</div>';
    api.main().appendChild(box);
    box.addEventListener('click', function (e) { if (e.target === box || e.target.closest('.pg-close')) { box.close(); } });
    box.addEventListener('close', function () { box.remove(); api.replace(path, new URLSearchParams()); });
    box.showModal();
    api.replace(path, params);
    return box;
  }

  /* the rule of AD-1003: RSA below 3000 bits; 256, 384 and 521 are sizes of elliptic curves */
  function shortKey(bits) { return bits > 0 && bits < 3000 && [256, 384, 521].indexOf(bits) < 0; }

  /* all attributes of an object as the content of a window */
  function factList(o) {
    return '<dl class="pg-facts">' + Object.keys(o).filter(function (k) { return k !== 'name'; }).map(function (k) {
      var v = o[k], type = SAFE[k] !== undefined ? 'flag' : k === 'created' || k === 'lastLogon' || k === 'passwordLastSet' ? 'date' : 'text';
      return '<div><dt>' + esc(L['pg_' + k]) + '</dt><dd class="' + type + (type === 'flag' ? flagClass(k, v) : k === 'minimalKeySize' && shortKey(v) ? ' bad' : '') + '">' + (Array.isArray(v) ? v.map(esc).join('<br>') || '–' : esc(cellText(type, v))) + '</dd></div>';
    }).join('') + '</dl>';
  }

  /* facts about the domain and its services: one tab per subject; a tab without data is grey and cannot be opened */
  function viewDomain(params) {
    var I = D.domainInformation;
    if (!I) { api.go('overview'); return; }
    var open = I.tabs.filter(function (t) { return t.available; });
    var t = open.filter(function (x) { return x.id === params.get('tab'); })[0] || open[0];
    var table = function (x) {
      return '<h3 class="di-title">' + esc(x.title) + '</h3><div class="grid-scroll"><table class="data-table"><thead><tr>' + x.columns.map(function (c) { return '<th scope="col">' + esc(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
        x.rows.map(function (r) { return '<tr>' + r.map(function (c) { return '<td>' + esc(c) + '</td>'; }).join('') + '</tr>'; }).join('') + '</tbody></table></div>';
    };
    api.main().innerHTML = api.head(M.profileTitle, L.navDomain, api.metaRight()) + '<p class="lead">' + esc(I.lead) + '</p><nav class="di-tabs" aria-label="' + esc(L.navDomain) + '">' +
      I.tabs.map(function (x) {
        return x.available ? '<a href="#/domain?tab=' + encodeURIComponent(x.id) + '"' + (x === t ? ' aria-current="page"' : '') + '>' + esc(x.title) + '</a>'
          : '<span class="off" aria-disabled="true" title="' + esc(x.title + ': ' + x.note) + '">' + esc(x.title) + '<span class="sr"> (' + esc(x.note) + ')</span></span>';
      }).join('') + '</nav>' +
      (t ? '<section class="panel"><div class="panel-head"><h2>' + esc(t.title) + '</h2></div>' + (t.facts.length ? '<dl class="pg-facts">' + t.facts.map(function (f) { return '<div><dt>' + esc(f.label) + '</dt><dd>' + esc(f.value) + '</dd></div>'; }).join('') + '</dl>' : '') +
        t.tables.map(table).join('') + '</section>' : '');
  }

  /* the active certificate templates at the end of the area AD CS */
  function areaTemplates(a, el) {
    var C = D.certificateTemplates, path = 'area/' + a.id;
    if (!C || a.code !== 'PG10') { return; }
    var address = function (name) { var q = new URLSearchParams(); q.set('template', name); return q; };
    var open = function (name) {
      var t = C.templates.filter(function (x) { return x.name === name; })[0];
      if (t) { openWindow(t.name, factList(t), path, address(name)); }
    };
    var fields = ['name', 'purposes', 'logon', 'enrollees', 'suppliesSubject', 'approval', 'exportableKey', 'minimalKeySize', 'validityDays', 'publishedOn'];
    el.innerHTML = '<div class="subhead">' + esc(L.ctTitle) + ' (' + C.templates.length + ')</div><p class="lead">' + esc(C.lead) + '</p>' + (C.note ? '<p class="acc-note">' + esc(C.note) + '</p>' : '') + '<div id="ct-grid"></div>';
    grid(document.getElementById('ct-grid'), L.ctTitle, L.ctTitle, fields.map(function (c) {
      return { key: c, label: c === 'name' ? L.pg_template : '', type: c === 'name' ? 'name' : SAFE[c] !== undefined ? 'flag' : c === 'minimalKeySize' || c === 'validityDays' ? 'int' : 'text' };
    }), C.templates.map(function (t) { return fields.map(function (c) { return t[c]; }); }), function (r) { return api.hrefWith(path, address(r[0])); }, L.ctNone);
    el.addEventListener('click', function (e) {
      var link = e.target.closest('td.name a');
      if (link && !e.ctrlKey && !e.metaKey && !e.shiftKey) { e.preventDefault(); open(link.textContent); }
    });
    var wanted = new URLSearchParams(location.hash.split('?')[1] || '').get('template');
    if (wanted) { open(wanted); }
  }

  /* the privileged groups and the service accounts; a click on a name opens a window: the members of the group (?group=, * for all groups) or the attributes of the account (?account=) */
  function viewPrivileged(params) {
    var G = ACC && ACC.groups, main = api.main();
    if (!G) { api.go('overview'); return; }
    var all = allMembers(G.groups), at = {};
    G.columns.forEach(function (c, i) { at[c] = i; });
    var S = ACC.services;
    var address = function (key, name) { var q = new URLSearchParams(); if (name) { q.set(key, name); } return q; };
    var hrefOf = function (name) { return api.hrefWith('privileged', address('group', name)); };
    api.setList([]);

    function open(name) {
      var group = G.groups.filter(function (g) { return g.name === name; })[0] || (name === '*' ? { name: L.pgAll, rows: all, nested: [], computers: [], external: 0 } : null);
      if (!group) { return; }
      var facts = [[L.pgNested, group.nested.join(', ')], [L.pgComputers, group.computers.join(', ')], [L.pgExternal, group.external ? num(group.external) : '']].filter(function (f) { return f[1]; });
      var box = openWindow(group.name, facts.map(function (f) { return '<p class="acc-info"><b>' + esc(f[0]) + ':</b> ' + esc(f[1]) + '</p>'; }).join('') + '<div class="pg-members"></div>', 'privileged', address('group', name));
      grid(box.querySelector('.pg-members'), group.name, group.name, G.columns.map(function (c) {
        return { key: c, type: c === 'name' ? 'name' : c === 'distinguishedName' ? 'text' : SAFE[c] === undefined ? 'date' : 'flag' };
      }), group.rows, function () { return ''; });
    }

    function openAccount(name) {
      var a = S && S.accounts.filter(function (x) { return x.name === name; })[0];
      if (!a) { return; }
      openWindow(a.name, factList(a), 'privileged', address('account', name));
    }

    var count = function (rows, test) { return rows.filter(test).length; };
    var is = function (key, value) { return function (r) { return r[at[key]] === value; }; };
    main.innerHTML = api.head(M.profileTitle, L.navPrivileged, api.metaRight()) + '<h2 class="pg-heading">' + esc(L.pgBuiltIn) + '</h2><p class="lead">' + esc(G.lead) + '</p>' + (G.note ? '<p class="acc-note">' + esc(G.note) + '</p>' : '') +
      '<div id="pg-page"><div id="pg-grid"></div><p style="margin-top:14px"><a class="link-btn" href="' + esc(hrefOf('*')) + '">' + esc(L.pgAll) + ' (' + num(all.length) + ') →</a></p>' +
      (S ? '<h2 class="pg-heading">' + esc(L.pgServices) + '</h2><p class="lead">' + esc(S.lead) + '</p>' + (S.note ? '<p class="acc-note">' + esc(S.note) + '</p>' : '') + '<div id="pg-services"></div>' : '') + '</div>';
    grid(document.getElementById('pg-grid'), L.pgBuiltIn, L.pgBuiltIn,
      [{ key: 'group', type: 'name', label: L.pgGroup }].concat(['total', 'nEnabled', 'nDisabled', 'nInactive', 'passwordNeverExpires', 'smartCardRequired', 'serviceAccount', 'nDelegable', 'external', 'nProtected'].map(function (k) { return { key: k, type: 'num' }; })),
      G.groups.map(function (g) {
        var r = g.rows;
        return [g.name, r.length, count(r, is('enabled', true)), count(r, is('enabled', false)), count(r, function (m) { return m[at.enabled] && !m[at.active]; }), count(r, is('passwordNeverExpires', true)),
          count(r, is('smartCardRequired', true)), count(r, is('serviceAccount', true)), count(r, is('cannotBeDelegated', false)), g.external, count(r, is('protectedUser', true)),
          r.length + g.nested.length + g.computers.length + g.external];
      }), function (r) { return r[11] ? hrefOf(r[0]) : ''; });
    if (S) {
      var fields = ['name', 'type', 'recognizedBy', 'enabled', 'active', 'privileged', 'passwordNeverExpires', 'passwordLastSet', 'lastLogon', 'encryption', 'delegation'];
      grid(document.getElementById('pg-services'), L.pgServices, L.pgServices, fields.map(function (c) {
        return { key: c, type: c === 'name' ? 'name' : SAFE[c] !== undefined ? 'flag' : c === 'passwordLastSet' || c === 'lastLogon' ? 'date' : 'text' };
      }), S.accounts.map(function (a) { return fields.map(function (c) { return a[c]; }); }), function (r) { return api.hrefWith('privileged', address('account', r[0])); }, L.pgNoServices);
    }
    document.getElementById('pg-page').addEventListener('click', function (e) {
      var a = e.target.closest('a[href*="privileged?"]');
      if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey) { e.preventDefault(); openFrom(new URLSearchParams(a.getAttribute('href').split('?')[1])); }
    });
    function openFrom(q) { if (q.get('group')) { open(q.get('group')); } else if (q.get('account')) { openAccount(q.get('account')); } }
    openFrom(params);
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
      var small = function (c) { return c === 'created' || c === 'location' ? 'hide-sm' : ''; };
      var kpi = function (name, value, key) {
        return '<a class="kpi" href="' + esc(api.hrefWith(kind, new URLSearchParams(key ? { flags: key } : {}))) + '"><div class="k">' + esc(name) + '</div><div class="v' + (key && flagOf[key].risk && value ? ' crit' : '') + '">' + num(value) + '</div></a>';
      };
      var main = api.main();
      main.innerHTML = api.head(M.profileTitle, title, api.metaRight()) + '<p class="lead">' + esc(A.lead) + '</p>' + (A.note ? '<p class="acc-note">' + esc(A.note) + '</p>' : '') +
        '<section class="panel" style="margin-bottom:18px"><div class="kpis flat">' + kpi(L.accTotal, A.total) + (flagOf.enabled ? '' : '<div class="kpi static"><div class="k">' + esc(L.accEnabled) + '</div><div class="v">' + num(A.enabled) + '</div></div>') +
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
    icons: { domain: '<path d="M10 2.500l6 3.500v8l-6 3.500-6-3.500V6z"/><path d="M4 6l6 3.500L16 6M10 9.500v8"/>', privileged: '<path d="M10 2.5l6 2.3v4.4c0 4-2.5 6.8-6 8.3-3.5-1.500-6-4.300-6-8.300V4.800z"/><path d="M7.500 10l1.800 1.800 3.400-3.600"/>', users: '<circle cx="10" cy="7" r="3.5"/><path d="M3.5 17c.6-3.4 3-5 6.5-5s5.9 1.6 6.5 5"/>', computers: '<path d="M3 4h14v9H3zM7 17h6M10 13v4"/>', paths: '<circle cx="4" cy="15" r="2"/><circle cx="16" cy="5" r="2"/><path d="M5.5 13.5L9 10h2l3.5-3.5"/>' },
    navEnd: function () { return D.domainInformation ? api.navItem('domain', 'domain', L.navDomain) : ''; },
    nav: function () {
      return (ACC ? api.navItem('users', 'users', L.navUsers, num(ACC.users.total)) + api.navItem('computers', 'computers', L.navComputers, num(ACC.computers.total)) : '') +
        (ACC && ACC.groups ? api.navItem('privileged', 'privileged', L.navPrivileged, num(allMembers(ACC.groups.groups).length)) : '') + (AD.pathCheck ? api.navItem('paths', 'paths', L.navPaths, '') : '');
    },
    views: { domain: viewDomain, paths: viewPaths, privileged: viewPrivileged, users: viewAccounts('users', L.navUsers, ['enabled', 'disabled', 'active', 'inactive', 'accessDenied', 'lockedOut', 'passwordNeverExpires', 'sidHistory', 'badPrimaryGroup', 'passwordNotRequired', 'desEnabled', 'unconstrainedDelegation', 'unconstrainedDelegationDisabled', 'reversibleEncryption']),
      computers: viewAccounts('computers', L.navComputers, ['enabled', 'disabled', 'active', 'inactive', 'accessDenied', 'sidHistory', 'badPrimaryGroup', 'unconstrainedDelegation', 'unconstrainedDelegationDisabled', 'reversibleEncryption']) },
    overview: viewStart,
    areaExtra: areaPaths,
    areaEnd: areaTemplates,
    titles: { domain: L.navDomain, paths: L.navPaths, privileged: L.navPrivileged, users: L.navUsers, computers: L.navComputers },
    planKpi: function () {
      return AD.pathCheck ? '<a class="kpi" href="#/paths"><div class="k">' + esc(L.navPaths) + '</div><div class="v' + (PATHS.length ? ' crit' : '') + '">' + PATHS.length + '</div></a>' : '';
    },
    /* the first affected objects under the summary of a finding */
    rowDetail: function (f) {
      if (f.path != null) { return '<p class="desc">' + esc(f.summary) + '</p>' + chain(PATHS[f.path]); }
      var details = (f.details || []).slice(0, 3).map(esc).join('<br>');
      var more = (f.details || []).length + (f.moreDetails || 0) - 3;
      return '<p class="desc">' + esc(f.summary) + '</p>' + (details ? '<p class="desc mono" style="font-size:12px">' + details + (more > 0 ? '<br>… +' + more : '') + '</p>' : '');
    },
    rowFacts: function (f) { return f.path != null ? '<span>' + esc(cnt(PATHS[f.path].length, 'steps')) + '</span>' : f.affected ? '<span>' + esc(cnt(f.affected, 'nObjects')) + '</span>' : ''; },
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
      if (f.path != null) {
        html += '<div class="k">' + esc(L.pathOne) + '</div><p>' + chain(PATHS[f.path]) + '</p><p style="margin-top:8px"><a class="link-btn" href="' + esc(pathHref(PATHS[f.path])) + '">' + esc(L.pathOpen) + ' →</a></p>';
      }
      if (f.riskHtml) { html += '<div class="k">' + esc(passed ? L.riskIfDeviates : L.risk) + '</div><div class="md">' + f.riskHtml + '</div>'; }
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
      if (f.collectionNoteHtml) { html += '<div class="k">' + esc(L.collectionNote) + '</div><div class="md">' + f.collectionNoteHtml + '</div>'; }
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
