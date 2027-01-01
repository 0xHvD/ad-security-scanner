/* Security Scanner dashboard, attack path explorer of the ad-security-scanner: the control graph as an interactive drawing with ready-made queries.
   Plain SVG without a library. dashboard-ad.js calls it for the page "Attack paths". */
function ADSSGraph(api, AD) {
  'use strict';

  var L = api.L, esc = api.esc, num = api.num, cnt = api.cnt, G = AD.graph, N = G.nodes, E = G.edges;
  var MAX_DRAWN = 250;   // objects drawn at once
  var COL = 210, ROW = 64, R = 19, PER_COLUMN = 14;
  var ICON = {
    user: '<circle cy="-4" r="4.2"/><path d="M-8 9c.8-5 3.8-7 8-7s7.2 2 8 7z"/>',
    group: '<circle cx="-4" cy="-4" r="3.6"/><circle cx="5" cy="-3" r="3"/><path d="M-11 8c.6-4.4 3-6.2 7-6.2s6.4 1.8 7 6.2zM4.5 8h6.5c-.3-3.6-2-5.3-5-5.5 0 0-1.5 0-2.200.4 1 1.3 1.5 3 .7 5.1z"/>',
    computer: '<path d="M-9-8H9V4H-9zM-5 6H5V8.5H-5z"/>',
    object: '<path d="M-9-7h6l2 2.5h10V8H-9z"/>',
    policy: '<path d="M-6-9h8l4 4V9H-6z"/>',
    broad: '<circle r="3.5"/><circle cx="-7" cy="-5" r="2.5"/><circle cx="7" cy="-5" r="2.5"/><circle cx="-7" cy="6" r="2.5"/><circle cx="7" cy="6" r="2.5"/>',
    principal: '<circle cy="7" r="2"/><path d="M-5-3a5 5 0 1 1 7 4.5c-.7.4-.9.8-.9 1.8h-2.4c0-2.200.8-3.2 2.2-4A2.5 2.5 0 1 0-2.5-3z"/>',
    tier0: '<path d="M-10 7L-11-6l6 4.5L0-9l5 7.5L11-6 10 7z"/>'
  };

  var out = N.map(function () { return []; }), inn = N.map(function () { return []; });
  E.forEach(function (e, i) { out[e.s].push(i); inn[e.t].push(i); });
  function has(n, flag) { return N[n].f.indexOf(flag) >= 0; }
  function shape(n) { return has(n, 'policy') ? 'policy' : ICON[N[n].k] ? N[n].k : 'principal'; }
  function described(n) { return N[n].n + ' (' + kindOf(n) + ')' + (N[n].g ? ': ' + N[n].g : ''); }
  function kindOf(n) { return L['gk' + api.cap(shape(n))]; }
  function all(test) { return N.map(function (x, i) { return i; }).filter(test); }
  function uniq(list) { return list.filter(function (x, i) { return list.indexOf(x) === i; }); }
  function sources(edges) { return uniq(edges.map(function (i) { return E[i].s; })); }
  function edgesWhere(test) { return E.map(function (e, i) { return i; }).filter(function (i) { return test(E[i]); }); }
  var byName = {};
  N.forEach(function (x, i) { var k = x.n.toLowerCase(); if (!(k in byName) || shape(byName[k]) === 'object') { byName[k] = i; } });
  /* the objects that give control of the domain: Domain Admins, the domain root, a domain controller ... */
  var TARGETS = all(function (n) { return N[n].g; });
  function find(name) { var i = byName[String(name || '').trim().toLowerCase()]; return i === undefined ? -1 : i; }

  /* steps from every object to the nearest target, walked backwards; -1 without a way */
  function distances(targets) {
    var d = N.map(function () { return -1; }), queue = targets.slice(), at = 0;
    targets.forEach(function (n) { d[n] = 0; });
    while (at < queue.length) {
      var n = queue[at++];
      inn[n].forEach(function (i) { var s = E[i].s; if (d[s] < 0) { d[s] = d[n] + 1; queue.push(s); } });
    }
    return d;
  }
  var toT0 = distances(TARGETS);   // steps to domain takeover
  function nextEdges(n, d) { return d[n] <= 0 ? [] : out[n].filter(function (i) { return d[E[i].t] === d[n] - 1; }); }

  // ------------------------------------------------------------ results: { nodes, edges, starts, targets }

  /* every shortest path from the starts to the targets; first: the edges a path has to begin with */
  function pathsTo(starts, targets, d, first) {
    var nodes = {}, edges = {}, queue = [];
    function visit(n) { if (!nodes[n]) { nodes[n] = true; queue.push(n); } }
    starts.forEach(function (n) {
      if (!first) { visit(n); return; }
      nodes[n] = true;
      first.forEach(function (i) { if (E[i].s === n) { edges[i] = true; visit(E[i].t); } });
    });
    while (queue.length) {
      nextEdges(queue.shift(), d).forEach(function (i) { edges[i] = true; visit(E[i].t); });
    }
    return { nodes: Object.keys(nodes).map(Number), edges: Object.keys(edges).map(Number), starts: starts, targets: targets };
  }
  function ofStarts(starts) { return pathsTo(starts, TARGETS, toT0); }
  function ofEdges(edges) { return pathsTo(sources(edges), TARGETS, toT0, edges); }
  /* who belongs to the groups that control the domain, through nested groups too */
  function members() {
    var edges = {}, seen = {}, queue = [];
    TARGETS.forEach(function (n) { if (shape(n) === 'group') { queue.push(n); seen[n] = true; } });
    for (var at = 0; at < queue.length; at++) {
      inn[queue[at]].forEach(function (i) { if (E[i].k === 'memberOf') { edges[i] = true; if (!seen[E[i].s]) { seen[E[i].s] = true; queue.push(E[i].s); } } });
    }
    return ofEdges(Object.keys(edges).map(Number).filter(function (i) { return shape(E[i].s) !== 'group'; }));
  }

  var QUERIES = [
    ['paths', function () { return ofStarts(uniq(AD.attackPaths.map(function (p) { return find(p.entry); }).filter(function (n) { return n >= 0; }))); }],
    ['broad', function () { return ofStarts(all(function (n) { return N[n].k === 'broad' && toT0[n] > 0; })); }],
    ['members', members],
    ['dcsync', function () { return ofEdges(edgesWhere(function (e) { return e.l === 'DCSync'; })); }],
    ['kerberoast', function () { return ofStarts(all(function (n) { return has(n, 'kerberoastable'); })); }],
    ['asrep', function () { return ofStarts(all(function (n) { return has(n, 'asrep'); })); }],
    ['unconstrained', function () { return ofEdges(edgesWhere(function (e) { return e.k === 'delegation' && has(e.s, 'unconstrained'); })); }],
    ['constrained', function () { return ofEdges(edgesWhere(function (e) { return e.k === 'delegation' && has(e.s, 'constrained'); })); }],
    ['control', function () { return ofEdges(edgesWhere(function (e) { return e.k === 'control' && (toT0[e.t] === 0 || N[e.t].k === 'object' && toT0[e.t] > 0) && !has(e.t, 'policy'); })); }],
    ['policies', function () { return ofEdges(edgesWhere(function (e) { return e.k === 'control' && has(e.t, 'policy'); })); }]
  ].map(function (q) { return { id: q[0], label: L['q' + api.cap(q[0])], hint: L['q' + api.cap(q[0]) + 'Hint'], result: q[1]() }; });
  function query(id) { return QUERIES.filter(function (q) { return q.id === id; })[0]; }

  // ------------------------------------------------------------ the drawing

  var root, svg, scene, panel, state;

  function shorten(s, max) { return s.length <= max ? s : s.slice(0, Math.ceil(max / 2)) + '…' + s.slice(s.length - Math.floor(max / 2) + 1); }

  /* columns by the distance to the targets, these on the right; a long column is folded */
  function layout() {
    var ids = Object.keys(state.pos).map(Number), depth = {}, queue = [], at = 0;
    state.targets.forEach(function (n) { if (state.pos[n]) { depth[n] = 0; queue.push(n); } });
    function walk() {
      while (at < queue.length) {
        var n = queue[at++];
        inn[n].forEach(function (i) { var s = E[i].s; if (state.edges[i] && depth[s] === undefined) { depth[s] = depth[n] + 1; queue.push(s); } });
      }
    }
    walk();
    ids.forEach(function (n) {   // what does not lead to the target stands next to what it is connected with
      if (depth[n] !== undefined) { return; }
      var near = inn[n].filter(function (i) { return state.edges[i] && depth[E[i].s] !== undefined; })[0];
      if (near !== undefined) { depth[n] = Math.max(0, depth[E[near].s] - 1); queue.push(n); walk(); }
    });
    var last = Math.max.apply(null, [0].concat(Object.keys(depth).map(function (n) { return depth[n]; })));
    ids.forEach(function (n) { if (depth[n] === undefined) { depth[n] = last + 1; } });
    var x = 0, box = svg.getBoundingClientRect();
    for (var d = 0; d <= last + 1; d++) {
      var column = ids.filter(function (n) { return depth[n] === d; });
      column.forEach(function (n) {
        var ys = out[n].filter(function (i) { return state.edges[i] && depth[E[i].t] < d; }).map(function (i) { return state.pos[E[i].t].y; });
        state.pos[n].want = ys.length ? ys.reduce(function (a, b) { return a + b; }, 0) / ys.length : 0;
      });
      column.sort(function (a, b) { return state.pos[a].want - state.pos[b].want || (N[a].n < N[b].n ? -1 : 1); });
      var folds = Math.ceil(column.length / PER_COLUMN), rows = Math.ceil(column.length / Math.max(folds, 1));
      column.forEach(function (n, i) {
        state.pos[n].x = x - Math.floor(i / rows) * COL * 0.7;
        state.pos[n].y = (i % rows - (Math.min(rows, column.length) - 1) / 2) * ROW + (Math.floor(i / rows) % 2) * ROW / 2;
      });
      if (column.length) { x -= COL + (folds - 1) * COL * 0.7; }
    }
    // wide columns when there is room, so that the drawing fills the stage
    var ys = ids.map(function (n) { return state.pos[n].y; }), height = Math.max.apply(null, ys) - Math.min.apply(null, ys) + 190, width = -x - COL;
    var stretch = width > 0 && box.height ? Math.max(1, Math.min(2, (height * box.width / box.height - 190) / width)) : 1;
    ids.forEach(function (n) { state.pos[n].x *= stretch; });
  }

  function lineOf(i) {
    var a = state.pos[E[i].s], b = state.pos[E[i].t], dx = b.x - a.x, dy = b.y - a.y, len = Math.sqrt(dx * dx + dy * dy) || 1, r = R + 5;
    return { x1: a.x + dx / len * R, y1: a.y + dy / len * R, x2: b.x - dx / len * r, y2: b.y - dy / len * r, mx: (a.x + b.x) / 2, my: (a.y + b.y) / 2 };
  }
  /* a selected object lights up every path that leads through it */
  function litBy(n) {
    if (n < 0) { return null; }
    var lit = { nodes: {}, edges: {} };
    [[inn, 's'], [out, 't']].forEach(function (way) {
      var seen = {}, queue = [n];
      seen[n] = true;
      for (var at = 0; at < queue.length; at++) {
        lit.nodes[queue[at]] = true;
        way[0][queue[at]].forEach(function (i) { var next = E[i][way[1]]; if (state.edges[i]) { lit.edges[i] = true; if (!seen[next]) { seen[next] = true; queue.push(next); } } });
      }
    });
    return lit;
  }

  function paint() {
    var lit = litBy(state.selected), ids = Object.keys(state.pos).map(Number), edges = Object.keys(state.edges).map(Number), labels = edges.length <= 60;
    scene.innerHTML = edges.map(function (i) {
      var p = lineOf(i), on = !lit || lit.edges[i];
      return '<g class="bh-edge ' + E[i].k + (on ? '' : ' off') + '" data-edge="' + i + '"><title>' + esc(N[E[i].s].n + ' → ' + N[E[i].t].n + ': ' + E[i].r) + '</title>' +
        '<line x1="' + p.x1 + '" y1="' + p.y1 + '" x2="' + p.x2 + '" y2="' + p.y2 + '" marker-end="url(#bh-arrow)"/>' +
        (on && (lit || labels) ? '<text x="' + p.mx + '" y="' + (p.my - 5) + '">' + esc(E[i].l) + '</text>' : '') + '</g>';
    }).join('') + ids.map(function (n) {
      var p = state.pos[n], on = !lit || lit.nodes[n], start = state.starts.indexOf(n) >= 0;
      return '<g class="bh-node ' + shape(n) + (N[n].g ? ' target' : '') + (on ? '' : ' off') + (start ? ' start' : '') + (n === state.selected ? ' sel' : '') + '" data-node="' + n + '" transform="translate(' + p.x + ' ' + p.y + ')" tabindex="0" role="button" aria-label="' +
        esc(described(n)) + '"><title>' + esc(described(n)) + '</title><circle class="ring" r="' + (R + 4) + '"/><circle class="disc" r="' + R + '"/><g class="icon">' + ICON[shape(n)] + '</g>' +
        (N[n].g ? '<circle class="badge" cx="15" cy="-15" r="10"/><g class="icon" transform="translate(15 -15) scale(.55)">' + ICON.tier0 + '</g>' : '') +
        '<text class="name" y="' + (R + 15) + '">' + esc(shorten(N[n].n, 26)) + '</text></g>';
    }).join('');
  }
  function place() { scene.setAttribute('transform', 'translate(' + state.view.x + ' ' + state.view.y + ') scale(' + state.view.k + ')'); }
  /* the part of the stage that the details of an object do not cover */
  function room() {
    var box = svg.getBoundingClientRect(), side = panel.hidden ? null : panel.getBoundingClientRect();
    return !side ? box : side.width < box.width * 0.8 ? { width: box.width - side.width, height: box.height } : { width: box.width, height: box.height - side.height };
  }
  /* near: only the paths of the selected object */
  function fit(near) {
    var lit = near === true ? litBy(state.selected) : null, ids = Object.keys(lit ? lit.nodes : state.pos), box = room();
    state.moved = false;
    if (!ids.length || !box.width) { return; }
    var xs = ids.map(function (n) { return state.pos[n].x; }), ys = ids.map(function (n) { return state.pos[n].y; });
    var x0 = Math.min.apply(null, xs) - 95, x1 = Math.max.apply(null, xs) + 95, y0 = Math.min.apply(null, ys) - 78, y1 = Math.max.apply(null, ys) + 88;   // room for the title and the buttons
    var k = Math.min(1.2, box.width / (x1 - x0), box.height / (y1 - y0));
    state.view = { k: k, x: (box.width - (x0 + x1) * k) / 2, y: (box.height - (y0 + y1) * k) / 2 };
    place();
  }
  function zoom(factor, cx, cy) {
    var v = state.view, box = svg.getBoundingClientRect(), k = Math.max(0.1, Math.min(4, v.k * factor));
    if (cx === undefined) { cx = box.width / 2; cy = box.height / 2; }
    state.moved = true;
    v.x = cx - (cx - v.x) * k / v.k; v.y = cy - (cy - v.y) * k / v.k; v.k = k;
    place();
  }

  function show(result, title, hint) {
    var keep = result.nodes;
    if (keep.length > MAX_DRAWN) {
      keep = keep.slice().sort(function (a, b) { return (toT0[a] < 0 ? 1e6 : toT0[a]) - (toT0[b] < 0 ? 1e6 : toT0[b]); }).slice(0, MAX_DRAWN);
    }
    state = { pos: {}, edges: {}, starts: result.starts, targets: result.targets, selected: -1, view: { x: 0, y: 0, k: 1 } };
    keep.forEach(function (n) { state.pos[n] = { x: 0, y: 0 }; });
    result.edges.forEach(function (i) { if (state.pos[E[i].s] && state.pos[E[i].t]) { state.edges[i] = true; } });
    layout(); paint(); fit(); details();
    root.querySelector('.bh-title').innerHTML = '<b>' + esc(title) + '</b><span>' + esc(hint) + '</span>';
    root.querySelector('.bh-none').hidden = result.nodes.length > 0;
    root.querySelector('.bh-count').textContent = cnt(keep.length, 'nObjects') + ' · ' + cnt(Object.keys(state.edges).length, 'gRelations') +
      (keep.length < result.nodes.length ? ' · ' + L.gNotDrawn.replace('{0}', num(result.nodes.length - keep.length)) : '') + (G.omitted ? ' · ' + L.gOmitted.replace('{0}', num(G.omitted)) : '');
  }
  // ------------------------------------------------------------ details of an object, expanding

  function relations(title, edges, end) {
    if (!edges.length) { return ''; }
    return '<div class="k">' + esc(title) + ' (' + num(edges.length) + ')</div><ul>' + edges.slice(0, 40).map(function (i) {
      return '<li><button type="button" data-pick="' + E[i][end] + '" title="' + esc(E[i].r) + '">' + esc(N[E[i][end]].n) + '</button><span>' + esc(E[i].l) + '</span></li>';
    }).join('') + (edges.length > 40 ? '<li><span>… ' + num(edges.length - 40) + '</span></li>' : '') + '</ul>';
  }
  function details() {
    var n = state.selected;
    panel.hidden = n < 0;
    if (n < 0) { panel.innerHTML = ''; return; }
    var flags = N[n].f.filter(function (f) { return L['gf' + api.cap(f)] && !(f === 'tier0' && N[n].g); }).map(function (f) { return '<span class="tag">' + esc(L['gf' + api.cap(f)]) + '</span>'; }).join('');
    function act(name, label) { return '<button type="button" class="toggle" data-act="' + name + '">' + esc(label) + '</button>'; }
    panel.innerHTML = '<button type="button" class="bh-close" data-act="close" aria-label="' + esc(L.clearSelection) + '">×</button><h4>' + esc(N[n].n) + '</h4>' +
      '<p class="mono">' + esc(kindOf(n)) + (N[n].g ? '' : ' · ' + esc(toT0[n] > 0 ? L.gToTier0.replace('{0}', cnt(toT0[n], 'steps')) : L.gNoWay)) + '</p>' + (N[n].g ? '<p class="takeover"><b>' + esc(api.cap(L.gkTier0)) + '</b><br>' + esc(N[n].g) + '</p>' : '') + (flags ? '<p class="tags">' + flags + '</p>' : '') +
      '<div class="acts">' + (toT0[n] > 0 ? act('path', L.gPathToTier0) : '') + (inn[n].length ? act('in', L.gExpandIn) : '') + (out[n].length ? act('out', L.gExpandOut) : '') +
      act('from', L.gAsStart) + act('to', L.gAsTarget) + (state.pos[n] ? act('hide', L.gHide) : '') + '</div>' + relations(L.gOut, out[n], 't') + relations(L.gIn, inn[n], 's');
  }
  function select(n) {
    if (n >= 0 && !state.pos[n]) { expand([n]); }
    state.selected = n;
    paint(); details(); remember();
    if (!state.moved) { fit(true); }
  }
  /* adds objects next to what is already drawn, with every relation between them */
  function expand(ids) {
    var free = MAX_DRAWN - Object.keys(state.pos).length;
    ids.filter(function (n) { return !state.pos[n]; }).slice(0, Math.max(free, 1)).forEach(function (n) { state.pos[n] = { x: 0, y: 0 }; });
    ids.forEach(function (n) {
      out[n].concat(inn[n]).forEach(function (i) { if (state.pos[E[i].s] && state.pos[E[i].t]) { state.edges[i] = true; } });
    });
    layout(); paint(); fit();
  }

  // ------------------------------------------------------------ actions

  var current = {};
  function remember() {
    var p = new URLSearchParams();
    if (current.from) { p.set('from', current.from); if (current.to) { p.set('to', current.to); } } else if (current.q !== 'paths') { p.set('q', current.q); }
    if (state.selected >= 0) { p.set('node', N[state.selected].n); }
    api.replace('paths', p);
  }
  function run(id) {
    var q = query(id) || QUERIES[0];
    current = { q: q.id };
    mark();
    show(q.result, q.label, q.hint);
  }
  function mark() {
    Array.prototype.forEach.call(root.querySelectorAll('[data-q]'), function (b) { b.setAttribute('aria-pressed', String(b.getAttribute('data-q') === current.q)); });
  }
  function field(name) { return root.querySelector('[name=' + name + ']'); }
  function between(fromName, toName) {
    var from = find(fromName), to = toName ? find(toName) : -2, note = root.querySelector('.bh-note');
    note.textContent = from < 0 || to === -1 ? L.gUnknown.replace('{0}', from < 0 ? fromName : toName) : '';
    if (from < 0 || to === -1) { return false; }
    var targets = to < 0 ? TARGETS : [to], d = to < 0 ? toT0 : distances(targets), end = to < 0 ? '' : N[to].n, found = d[from] >= 0;
    current = { from: N[from].n, to: end };
    field('from').value = N[from].n; field('to').value = end;
    mark();
    var result = pathsTo([from], targets, d);
    if (!found) { result.nodes = uniq([from].concat(to < 0 ? [] : to)); note.textContent = L.gNoPathBetween; }
    show(result, end ? N[from].n + ' → ' + end : N[from].n + ': ' + L.gPathToTier0, found ? cnt(d[from], 'steps') : L.gNoWay);
    return true;
  }
  function exportSvg() {
    var ids = Object.keys(state.pos);
    if (!ids.length) { return; }
    var xs = ids.map(function (n) { return state.pos[n].x; }), ys = ids.map(function (n) { return state.pos[n].y; });
    var x = Math.min.apply(null, xs) - 100, y = Math.min.apply(null, ys) - 50, w = Math.max.apply(null, xs) + 100 - x, h = Math.max.apply(null, ys) + 60 - y;
    var css = '', vars = getComputedStyle(document.documentElement);
    Array.prototype.forEach.call(document.styleSheets, function (sheet) {
      Array.prototype.forEach.call(sheet.cssRules, function (rule) { if (rule.selectorText && /^\.bh-(edge|node)|^#bh-/.test(rule.selectorText)) { css += rule.cssText + '\n'; } });
    });
    css = css.replace(/var\((--[\w-]+)\)/g, function (m, v) { return vars.getPropertyValue(v).trim(); });
    api.saveFile(api.fileBase() + '-graph.svg', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="' + [x, y, w, h].join(' ') + '" width="' + w + '" height="' + h + '"><style>' + esc(css) + '</style>' +
      svg.querySelector('defs').outerHTML + '<rect x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" fill="#fff"/>' + new XMLSerializer().serializeToString(scene).replace(/ transform="translate\([^"]*scale[^"]*"/, '') + '</svg>', 'image/svg+xml');
  }

  function act(name) {
    var n = state.selected;
    if (name === 'plus') { zoom(1.3); } else if (name === 'minus') { zoom(1 / 1.3); } else if (name === 'fit') { fit(); }
    else if (name === 'layout') { layout(); paint(); fit(); }
    else if (name === 'svg') { exportSvg(); }
    else if (name === 'full') { if (document.fullscreenElement) { document.exitFullscreen(); } else { root.querySelector('.bh-stage').requestFullscreen(); } }
    else if (name === 'close') { select(-1); }
    else if (name === 'path') { between(N[n].n, ''); select(n); }
    else if (name === 'in') { expand(inn[n].map(function (i) { return E[i].s; })); }
    else if (name === 'out') { expand(out[n].map(function (i) { return E[i].t; })); }
    else if (name === 'from' || name === 'to') { field(name).value = N[n].n; field(name === 'from' ? 'to' : 'from').focus(); }
    else if (name === 'hide') {
      delete state.pos[n];
      Object.keys(state.edges).forEach(function (i) { if (E[i].s === n || E[i].t === n) { delete state.edges[i]; } });
      select(-1);
    }
  }

  function pointers() {
    var down = {}, moved = false, grabbed = -1;
    function at(e) { var b = svg.getBoundingClientRect(); return { x: e.clientX - b.left, y: e.clientY - b.top }; }
    svg.addEventListener('pointerdown', function (e) {
      var g = e.target.closest('[data-node]');
      down[e.pointerId] = at(e); moved = false;
      grabbed = g ? Number(g.getAttribute('data-node')) : -1;
      svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener('pointermove', function (e) {
      var before = down[e.pointerId], now = at(e), ids = Object.keys(down);
      if (!before) { return; }
      var dx = now.x - before.x, dy = now.y - before.y;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 4) { return; }
      moved = true;
      if (ids.length === 2) {   // two fingers: zoom
        var other = down[ids.filter(function (i) { return Number(i) !== e.pointerId; })[0]];
        zoom(Math.hypot(now.x - other.x, now.y - other.y) / (Math.hypot(before.x - other.x, before.y - other.y) || 1), (now.x + other.x) / 2, (now.y + other.y) / 2);
      } else if (grabbed >= 0) {
        state.pos[grabbed].x += dx / state.view.k; state.pos[grabbed].y += dy / state.view.k;
        paint();
      } else { state.view.x += dx; state.view.y += dy; state.moved = true; place(); }
      down[e.pointerId] = now;
    });
    function up(e) {
      if (!down[e.pointerId]) { return; }
      delete down[e.pointerId];
      if (e.type === 'pointerup' && !moved) { select(grabbed === state.selected ? -1 : grabbed); svg.focus({ preventScroll: true }); }
    }
    svg.addEventListener('pointerup', up);
    svg.addEventListener('pointercancel', up);
    // the page scrolls over the graph until it has been clicked
    svg.addEventListener('wheel', function (e) {
      if (!e.ctrlKey && !e.metaKey && !svg.contains(document.activeElement) && !document.fullscreenElement) { return; }
      e.preventDefault();
      var p = at(e);
      zoom(Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.002)), p.x, p.y);
    }, { passive: false });
    svg.addEventListener('keydown', function (e) {
      var g = e.target.closest('[data-node]');
      if (g && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        var n = Number(g.getAttribute('data-node'));
        select(n);
        var again = scene.querySelector('[data-node="' + n + '"]');
        if (again) { again.focus({ preventScroll: true }); }
      } else if (e.key === '+' || e.key === '-') { zoom(e.key === '+' ? 1.3 : 1 / 1.3); } else if (e.key === '0') { fit(); }
    });
  }

  return {
    queries: QUERIES,
    /* draws the explorer into the element; the address decides what it shows first. */
    mount: function (el, params) {
      root = el;
      function tool(name, text, label) { return '<button type="button" class="toggle" data-act="' + name + '" title="' + esc(label) + '" aria-label="' + esc(label) + '">' + esc(text) + '</button>'; }
      var kinds = uniq(N.map(function (x, i) { return shape(i); })).concat(TARGETS.length ? 'tier0' : []);
      root.innerHTML = '<div class="bh"><div class="bh-side"><div class="k">' + esc(L.gQueries) + '</div>' + QUERIES.map(function (q, i) {
        var n = q.result.starts.length;
        return '<button type="button" data-q="' + q.id + '" title="' + esc(q.hint) + '"><i>' + (i + 1) + '</i><span>' + esc(q.label) + '</span><b class="' + (n && q.id !== 'members' ? 'crit' : '') + '">' + num(n) + '</b></button>';
      }).join('') + '</div><div class="bh-main"><form class="bh-find"><input type="search" name="from" list="bh-names" placeholder="' + esc(L.gFrom) + '" aria-label="' + esc(L.gFrom) + '" autocomplete="off"><span aria-hidden="true">→</span>' +
        '<input type="search" name="to" list="bh-names" placeholder="' + esc(L.gTo) + '" aria-label="' + esc(L.gTo) + '" autocomplete="off"><button type="submit" class="toggle">' + esc(L.gFindPath) + '</button>' +
        '<datalist id="bh-names">' + N.slice(0, 2000).map(function (x) { return '<option value="' + esc(x.n) + '">'; }).join('') + '</datalist></form><p class="bh-note" role="status"></p>' +
        '<div class="bh-stage"><div class="bh-title"></div><svg class="bh-svg" tabindex="0" role="group" aria-label="' + esc(L.navPaths) + '"><defs><marker id="bh-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8z"/></marker></defs><g></g></svg>' +
        '<p class="bh-none" hidden>' + esc(L.gNothing) + '</p><aside class="bh-panel" hidden></aside><div class="bh-tools">' +
        tool('plus', '+', L.gZoomIn) + tool('minus', '−', L.gZoomOut) + tool('fit', L.gFit, L.gFitHint) + tool('layout', L.gLayout, L.gLayoutHint) + tool('full', L.gFull, L.gFull) + tool('svg', 'SVG', L.gSvg) + '</div></div>' +
        '<div class="bh-foot"><span class="bh-count" role="status"></span><span class="bh-legend">' + ['user', 'group', 'computer', 'object', 'policy', 'broad', 'principal', 'tier0'].filter(function (k) { return kinds.indexOf(k) >= 0; }).map(function (k) {
          return '<span><svg viewBox="-20 -20 40 40" aria-hidden="true"><g class="bh-node ' + k + '"><circle class="disc" r="' + R + '"/><g class="icon">' + ICON[k] + '</g></g></svg>' + esc(L['gk' + api.cap(k)]) + '</span>';
        }).join('') + '</span></div><p class="muted">' + esc(L.gHelp) + '</p></div></div>';
      svg = root.querySelector('.bh-svg'); scene = svg.querySelector('g'); panel = root.querySelector('.bh-panel');
      if (!document.fullscreenEnabled) { root.querySelector('[data-act=full]').hidden = true; }
      root.querySelector('.bh-stage').addEventListener('fullscreenchange', function () { fit(true); });
      root.addEventListener('click', function (e) {
        var b = e.target.closest('button');
        if (!b) { return; }
        if (b.hasAttribute('data-q')) { run(b.getAttribute('data-q')); remember(); }
        else if (b.hasAttribute('data-act')) { act(b.getAttribute('data-act')); }
        else if (b.hasAttribute('data-pick')) {
          select(Number(b.getAttribute('data-pick')));
        }
      });
      root.querySelector('form').addEventListener('submit', function (e) { e.preventDefault(); if (between(field('from').value, field('to').value)) { remember(); } });
      pointers();
      if (!params.get('from') || !between(params.get('from'), params.get('to'))) { run(params.get('q') || (params.get('kind') === 'broad' ? 'broad' : 'paths')); }
      var node = find(params.get('node'));
      if (node >= 0) { state.selected = node; if (!state.pos[node]) { expand([node]); } paint(); details(); fit(true); }
    }
  };
}
