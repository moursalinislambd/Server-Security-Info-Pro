/* Server & Security Info - admin dashboard (vanilla JS; remote data is only ever inserted as text) */
(function () {
    'use strict';

    var C = window.SSINFO;
    if (!C) { return; }
    var I = C.i18n;
    var S = C.data;
    var wrap = document.getElementById('ssi-wrap');
    if (!wrap) { return; }

    var scanning = false;
    var autoTimer = null;
    var pinging = false;
    var filter = 'all';
    var term = '';

    /* ---------- helpers ---------- */
    function $(sel, root) { return (root || document).querySelector(sel); }
    function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) { e.className = cls; }
        if (text !== undefined && text !== null) { e.textContent = text; }
        return e;
    }
    function svg(tag, attrs) {
        var e = document.createElementNS('http://www.w3.org/2000/svg', tag);
        Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
        return e;
    }
    function titled(node, text) {
        var t = svg('title', {});
        t.textContent = text;
        node.appendChild(t);
        return node;
    }
    function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
    function fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString() : '-'; }
    function ago(ts) {
        if (!ts) { return I.never; }
        var d = Math.max(0, Math.floor(Date.now() / 1000) - ts);
        if (d < 60) { return I.just_now; }
        if (d < 3600) { return Math.floor(d / 60) + ' ' + I.min_ago; }
        if (d < 86400) { return Math.floor(d / 3600) + ' ' + I.hr_ago; }
        return Math.floor(d / 86400) + ' ' + I.day_ago;
    }
    function level(score) {
        if (score === null || score === undefined) { return 'unknown'; }
        return score >= 85 ? 'good' : (score >= 60 ? 'warn' : 'bad');
    }
    function icon(name) {
        var s = el('span', 'dashicons dashicons-' + name);
        s.setAttribute('aria-hidden', 'true');
        return s;
    }

    function post(op, data) {
        var fd = new FormData();
        fd.append('action', 'ssinfo');
        fd.append('nonce', C.nonce);
        fd.append('op', op);
        Object.keys(data || {}).forEach(function (k) {
            var v = data[k];
            if (Array.isArray(v)) {
                v.forEach(function (x) { fd.append(k + '[]', x); });
            } else {
                fd.append(k, v);
            }
        });
        return fetch(C.ajax, { method: 'POST', credentials: 'same-origin', body: fd })
            .then(function (r) { return r.json(); })
            .then(function (j) {
                if (!j || !j.success) {
                    throw new Error((j && j.data && j.data.message) ? j.data.message : I.error);
                }
                return j.data;
            });
    }

    var toastTimer = null;
    function toast(msg, type) {
        var t = $('#ssi-toast');
        t.textContent = msg;
        t.className = 'ssi-toast show ' + (type || 'ok');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { t.className = 'ssi-toast'; }, 5000);
    }

    /* ---------- tabs ---------- */
    function showTab(name) {
        var found = false;
        $$('.ssi-tab', wrap).forEach(function (t) {
            var on = t.getAttribute('data-tab') === name;
            t.classList.toggle('active', on);
            if (on) { found = true; }
        });
        if (!found) {
            if (name !== 'overview') { showTab('overview'); }
            return;
        }
        $$('.ssi-nav button', wrap).forEach(function (b) {
            b.classList.toggle('active', b.getAttribute('data-tab') === name);
        });
        if (history.replaceState) { history.replaceState(null, '', '#' + name); }
    }
    $$('.ssi-nav button', wrap).forEach(function (b) {
        b.addEventListener('click', function () { showTab(b.getAttribute('data-tab')); });
    });
    $$('[data-goto]', wrap).forEach(function (b) {
        b.addEventListener('click', function () { showTab(b.getAttribute('data-goto')); });
    });

    /* ---------- charts ---------- */
    function niceMax(v) {
        if (v <= 100) { return 100; }
        var p = Math.pow(10, Math.floor(Math.log(v) / Math.LN10));
        return Math.ceil(v / p) * p;
    }

    function areaChart(box, series) {
        clear(box);
        if (!series || series.length < 2) {
            box.appendChild(el('p', 'ssi-empty', I.no_data));
            return;
        }
        var W = 640, H = 170, L = 52, R = 10, T = 10, B = 22;
        var max = 0;
        series.forEach(function (d) { if (d.ms > max) { max = d.ms; } });
        max = niceMax(max || 1);
        var iw = W - L - R, ih = H - T - B;
        var pts = series.map(function (d, i) {
            return [L + i * (iw / (series.length - 1)), T + ih - (d.ms / max) * ih];
        });
        var s = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, 'class': 'ssi-chart-svg', role: 'img', 'aria-label': I.kpi_resp });
        [0, 0.5, 1].forEach(function (f) {
            var y = T + ih - f * ih;
            s.appendChild(svg('line', { x1: L, y1: y, x2: W - R, y2: y, 'class': 'ssi-grid-line' }));
            var lb = svg('text', { x: L - 6, y: y + 4, 'text-anchor': 'end', 'class': 'ssi-axis' });
            lb.textContent = Math.round(max * f) + ' ' + I.ms_unit;
            s.appendChild(lb);
        });
        var line = pts.map(function (p) { return p[0].toFixed(1) + ',' + p[1].toFixed(1); }).join(' ');
        s.appendChild(svg('polygon', { points: L + ',' + (T + ih) + ' ' + line + ' ' + (W - R) + ',' + (T + ih), 'class': 'ssi-area' }));
        s.appendChild(svg('polyline', { points: line, fill: 'none', 'class': 'ssi-line' }));
        series.forEach(function (d, i) {
            var c = svg('circle', { cx: pts[i][0], cy: pts[i][1], r: d.up ? 2.5 : 4.5, 'class': d.up ? 'ssi-pt' : 'ssi-pt-down' });
            titled(c, fmtTime(d.t) + ' · ' + d.ms + ' ' + I.ms_unit + ' · HTTP ' + d.c);
            s.appendChild(c);
        });
        var t0 = svg('text', { x: L, y: H - 5, 'text-anchor': 'start', 'class': 'ssi-axis' });
        t0.textContent = fmtTime(series[0].t);
        var t1 = svg('text', { x: W - R, y: H - 5, 'text-anchor': 'end', 'class': 'ssi-axis' });
        t1.textContent = fmtTime(series[series.length - 1].t);
        s.appendChild(t0);
        s.appendChild(t1);
        box.appendChild(s);
    }

    function strip(box, series) {
        clear(box);
        var data = (series || []).slice(-48);
        data.forEach(function (d) {
            var b = el('span', 'ssi-blk ' + (d.up ? 'up' : 'down'));
            b.setAttribute('title', fmtTime(d.t) + ' · ' + d.ms + ' ' + I.ms_unit + ' · HTTP ' + d.c);
            box.appendChild(b);
        });
    }

    function sparkline(box, hist) {
        clear(box);
        if (!hist || hist.length < 2) {
            box.appendChild(el('p', 'ssi-note', I.no_history));
            return;
        }
        var data = hist.slice(-30);
        var W = 240, H = 46, pad = 4;
        var pts = data.map(function (d, i) {
            return [pad + i * ((W - 2 * pad) / (data.length - 1)), pad + (H - 2 * pad) * (1 - d[1] / 100)];
        });
        var s = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, 'class': 'ssi-spark-svg', preserveAspectRatio: 'none' });
        var line = pts.map(function (p) { return p[0].toFixed(1) + ',' + p[1].toFixed(1); }).join(' ');
        s.appendChild(svg('polygon', { points: pad + ',' + (H - pad) + ' ' + line + ' ' + (W - pad) + ',' + (H - pad), 'class': 'ssi-area' }));
        s.appendChild(svg('polyline', { points: line, fill: 'none', 'class': 'ssi-line' }));
        var last = pts[pts.length - 1];
        var dot = svg('circle', { cx: last[0], cy: last[1], r: 3.5, 'class': 'ssi-pt' });
        titled(dot, data[data.length - 1][1] + ' / 100');
        s.appendChild(dot);
        box.appendChild(el('div', 'ssi-trend-label', I.trend));
        box.appendChild(s);
    }

    function donut(box, counts) {
        clear(box);
        var order = ['bad', 'warn', 'good', 'unknown'];
        var total = 0;
        order.forEach(function (k) { total += (counts[k] || 0); });
        var r = 40, circ = 2 * Math.PI * r;
        var s = svg('svg', { viewBox: '0 0 110 110', 'class': 'ssi-donut-svg', role: 'img' });
        s.appendChild(svg('circle', { cx: 55, cy: 55, r: r, 'class': 'ssi-ring-bg', 'stroke-width': 14, fill: 'none' }));
        var off = 0;
        if (total > 0) {
            order.forEach(function (k) {
                var n = counts[k] || 0;
                if (!n) { return; }
                var len = (n / total) * circ;
                var seg = svg('circle', { cx: 55, cy: 55, r: r, fill: 'none', 'stroke-width': 14, 'class': 'ssi-seg-' + k, transform: 'rotate(-90 55 55)' });
                seg.setAttribute('stroke-dasharray', len + ' ' + (circ - len));
                seg.setAttribute('stroke-dashoffset', -off);
                titled(seg, (I['st_' + k] || k) + ': ' + n);
                s.appendChild(seg);
                off += len;
            });
        }
        var tx = svg('text', { x: 55, y: 60, 'text-anchor': 'middle', 'class': 'ssi-donut-num' });
        tx.textContent = total;
        s.appendChild(tx);
        box.appendChild(s);
        var names = { bad: I.kpi_problems, warn: I.kpi_warnings, good: I.st_good, unknown: I.st_unknown };
        var lg = el('ul', 'ssi-legend');
        order.forEach(function (k) {
            var li = el('li');
            li.appendChild(el('i', 'ssi-key ssi-key-' + k));
            li.appendChild(el('span', '', names[k]));
            li.appendChild(el('b', '', String(counts[k] || 0)));
            lg.appendChild(li);
        });
        box.appendChild(lg);
    }

    function groupBars(box) {
        clear(box);
        box.appendChild(el('h3', 'ssi-mini-h', I.by_group));
        var any = false;
        Object.keys(S.groups).forEach(function (g) {
            var n = { bad: 0, warn: 0, good: 0, unknown: 0 };
            S.checks.forEach(function (c) {
                if (c.group === g && !c.ignored && n[c.status] !== undefined) { n[c.status]++; }
            });
            var tot = n.bad + n.warn + n.good + n.unknown;
            if (!tot) { return; }
            any = true;
            var row = el('div', 'ssi-gb');
            row.appendChild(el('span', 'ssi-gb-label', S.groups[g]));
            var bar = el('div', 'ssi-gb-bar');
            ['bad', 'warn', 'good', 'unknown'].forEach(function (k) {
                if (n[k]) {
                    var seg = el('i', 'ssi-gb-' + k);
                    seg.style.width = (n[k] / tot * 100) + '%';
                    seg.setAttribute('title', (I['st_' + k] || k) + ': ' + n[k]);
                    bar.appendChild(seg);
                }
            });
            row.appendChild(bar);
            box.appendChild(row);
        });
        if (!any) { box.appendChild(el('p', 'ssi-empty', I.no_scan)); }
    }

    /* ---------- overview ---------- */
    function renderScore() {
        var box = $('#ssi-score');
        clear(box);
        var sc = S.summary.score;
        var lv = level(sc);
        var r = 54, circ = 2 * Math.PI * r;
        var s = svg('svg', { viewBox: '0 0 130 130', 'class': 'ssi-ring ssi-' + lv, role: 'img', 'aria-label': I.score + ': ' + (sc === null ? '?' : sc) });
        s.appendChild(svg('circle', { cx: 65, cy: 65, r: r, 'class': 'ssi-ring-bg' }));
        var arc = svg('circle', { cx: 65, cy: 65, r: r, 'class': 'ssi-ring-fg', transform: 'rotate(-90 65 65)' });
        arc.setAttribute('stroke-dasharray', circ);
        arc.setAttribute('stroke-dashoffset', circ * (1 - (sc === null ? 0 : sc) / 100));
        s.appendChild(arc);
        var tx = svg('text', { x: 65, y: 74, 'text-anchor': 'middle', 'class': 'ssi-ring-text' });
        tx.textContent = sc === null ? '?' : sc;
        s.appendChild(tx);
        var sm = svg('text', { x: 65, y: 92, 'text-anchor': 'middle', 'class': 'ssi-ring-sub' });
        sm.textContent = '/ 100';
        s.appendChild(sm);
        box.appendChild(s);

        var lbl = $('#ssi-score-label');
        lbl.className = 'ssi-score-label ssi-' + lv;
        lbl.textContent = lv === 'good' ? I.score_good : (lv === 'warn' ? I.score_warn : (lv === 'bad' ? I.score_bad : I.score_none));
        $('#ssi-last-scan').textContent = I.last_scan + ': ' + (S.summary.time ? ago(S.summary.time) : I.never);
        sparkline($('#ssi-trend'), C.history);

        var bar = document.getElementById('wp-admin-bar-ssinfo');
        if (bar) {
            var dot = $('span', bar);
            if (dot) { dot.style.color = ({ good: '#16a34a', warn: '#d97706', bad: '#dc2626', unknown: '#94a3b8' })[lv]; }
        }
    }

    function tile(ic, label, value, sub, tone) {
        var t = el('div', 'ssi-kpi ssi-tone-' + (tone || 'neutral'));
        var i = el('div', 'ssi-kpi-icon');
        i.appendChild(icon(ic));
        t.appendChild(i);
        var b = el('div', 'ssi-kpi-body');
        b.appendChild(el('span', 'ssi-kpi-label', label));
        b.appendChild(el('strong', 'ssi-kpi-value', value));
        b.appendChild(el('span', 'ssi-kpi-sub', sub || ''));
        t.appendChild(b);
        return t;
    }

    function checkStatus(id) {
        var st = 'unknown';
        S.checks.forEach(function (c) { if (c.id === id) { st = c.status; } });
        return st;
    }

    function renderKpis() {
        var box = $('#ssi-kpis');
        clear(box);
        var st = C.stats, k = C.kpi, cn = S.summary.counts || {};
        var upTone = st.up_pct === null ? 'neutral' : (st.up_pct >= 99.9 ? 'good' : (st.up_pct >= 99 ? 'warn' : 'bad'));
        box.appendChild(tile('chart-area', I.kpi_uptime, st.up_pct === null ? '-' : st.up_pct + '%', st.samples ? st.samples + ' ' + I.checks_word : I.no_data, upTone));
        var avg = st.avg_ms;
        box.appendChild(tile('performance', I.kpi_resp, avg === null ? '-' : avg + ' ' + I.ms_unit, st.last ? 'HTTP ' + st.last.c : '', avg === null ? 'neutral' : (avg < 800 ? 'good' : (avg < 2000 ? 'warn' : 'bad'))));
        var bad = cn.bad || 0, warn = cn.warn || 0;
        var scanned = S.summary.score !== null;
        box.appendChild(tile('dismiss', I.kpi_problems, scanned ? String(bad) : '-', scanned ? (bad ? I.open_issues : I.all_good) : I.score_none, !scanned ? 'neutral' : (bad ? 'bad' : 'good')));
        box.appendChild(tile('warning', I.kpi_warnings, scanned ? String(warn) : '-', scanned ? (warn ? I.to_review : I.all_good) : I.score_none, !scanned ? 'neutral' : (warn ? 'warn' : 'good')));
        var upd = k.upd_known ? (k.upd_core + k.upd_plug + k.upd_theme) : null;
        box.appendChild(tile('update', I.kpi_updates, upd === null ? '-' : String(upd), upd === null ? I.unknown_w : (I.core_w + ' ' + k.upd_core + ' · ' + I.plugins_w + ' ' + k.upd_plug + ' · ' + I.themes_w + ' ' + k.upd_theme), upd === null ? 'neutral' : (upd ? 'warn' : 'good')));
        var dp = k.disk_pct;
        box.appendChild(tile('hammer', I.kpi_disk, dp === null ? '-' : dp + '%', dp === null ? '' : k.disk_free + ' ' + I.free_w, dp === null ? 'neutral' : (dp < 5 ? 'bad' : (dp < 15 ? 'warn' : 'good'))));
        box.appendChild(tile('database', I.kpi_db, k.db_size || '-', k.db_tables ? k.db_tables + ' ' + I.tables_w : '', 'neutral'));
        var ps = checkStatus('php_version');
        box.appendChild(tile('editor-code', I.kpi_php, k.php, 'WordPress ' + k.wp, ps === 'good' ? 'good' : (ps === 'warn' ? 'warn' : (ps === 'bad' ? 'bad' : 'neutral'))));
    }

    function statusIcon(st) {
        var m = { good: '✔', warn: '!', bad: '✖', unknown: '?', info: 'i' };
        var e = el('span', 'ssi-dot ssi-' + st, m[st] || '?');
        e.setAttribute('title', I['st_' + st] || st);
        return e;
    }

    function renderTop() {
        var box = $('#ssi-top');
        clear(box);
        var list = S.checks.filter(function (c) { return !c.ignored && (c.status === 'bad' || c.status === 'warn'); });
        list.sort(function (a, b) {
            var o = { bad: 0, warn: 1 };
            return (o[a.status] - o[b.status]) || ((b.weight || 0) - (a.weight || 0));
        });
        if (!list.length) {
            box.appendChild(el('p', 'ssi-empty', S.summary.score === null ? I.no_scan : I.no_issues));
            return;
        }
        list.slice(0, 7).forEach(function (c) {
            var row = el('div', 'ssi-top-row');
            row.appendChild(statusIcon(c.status));
            var t = el('div', 'ssi-top-text');
            t.appendChild(el('strong', '', c.title));
            if (c.detail) { t.appendChild(el('span', '', c.detail)); }
            row.appendChild(t);
            var b = el('button', 'ssi-btn ssi-btn-small', I.view);
            b.type = 'button';
            b.addEventListener('click', function () {
                showTab('security');
                var target = document.getElementById('ssi-chk-' + c.id);
                if (target) {
                    target.classList.add('open');
                    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
                }
            });
            row.appendChild(b);
            box.appendChild(row);
        });
    }

    function renderRecent() {
        var box = $('#ssi-recent');
        clear(box);
        if (!C.activity || !C.activity.length) {
            box.appendChild(el('p', 'ssi-empty', I.activity_empty));
            return;
        }
        C.activity.forEach(function (a) {
            var row = el('div', 'ssi-tl');
            row.appendChild(el('span', 'ssi-tone ssi-tone-' + a.tone));
            var t = el('div', 'ssi-tl-text');
            t.appendChild(el('span', '', a.text));
            t.appendChild(el('small', '', ago(a.t) + (a.user ? ' · ' + a.user : '')));
            row.appendChild(t);
            box.appendChild(row);
        });
    }

    /* ---------- security checks ---------- */
    function renderChecks() {
        var box = $('#ssi-checks');
        clear(box);
        var any = false;
        Object.keys(S.groups).forEach(function (g) {
            var items = S.checks.filter(function (c) {
                if (c.group !== g) { return false; }
                if (term && (c.title + ' ' + c.detail).toLowerCase().indexOf(term) === -1) { return false; }
                if (filter === 'all') { return true; }
                if (filter === 'ignored') { return c.ignored; }
                return c.status === filter && !c.ignored;
            });
            if (!items.length) { return; }
            any = true;
            var sec = el('section', 'ssi-group');
            sec.appendChild(el('h3', '', S.groups[g]));
            items.forEach(function (c) { sec.appendChild(checkRow(c)); });
            box.appendChild(sec);
        });
        if (!any) {
            box.appendChild(el('p', 'ssi-empty', S.summary.score === null ? I.no_scan : I.nothing_here));
        }
    }

    function checkRow(c) {
        var row = el('div', 'ssi-check ssi-' + c.status + (c.ignored ? ' ssi-ignored' : ''));
        row.id = 'ssi-chk-' + c.id;
        var head = el('button', 'ssi-check-head');
        head.type = 'button';
        head.appendChild(statusIcon(c.status));
        var tt = el('span', 'ssi-check-title');
        tt.appendChild(el('strong', '', c.title));
        if (c.detail) { tt.appendChild(el('span', '', c.detail)); }
        head.appendChild(tt);
        if (c.ignored) { head.appendChild(el('span', 'ssi-pill', I.ignored)); }
        head.appendChild(el('span', 'ssi-caret', '▾'));
        head.addEventListener('click', function () { row.classList.toggle('open'); });
        row.appendChild(head);

        var body = el('div', 'ssi-check-body');
        if (c.why) {
            var p1 = el('p');
            p1.appendChild(el('strong', '', I.why + ': '));
            p1.appendChild(document.createTextNode(c.why));
            body.appendChild(p1);
        }
        if (c.how) {
            var p2 = el('p');
            p2.appendChild(el('strong', '', I.how + ': '));
            p2.appendChild(document.createTextNode(c.how));
            body.appendChild(p2);
        }
        var acts = el('div', 'ssi-actions');
        if (c.fix && (c.status === 'bad' || c.status === 'warn' || c.status === 'info') && !parseInt(C.settings[c.fix], 10)) {
            var fb = el('button', 'ssi-btn ssi-btn-primary ssi-btn-small', I.fix_now);
            fb.type = 'button';
            fb.addEventListener('click', function () { doFix(c, fb); });
            acts.appendChild(fb);
            var go = el('button', 'ssi-btn ssi-btn-small', I.open_hardening);
            go.type = 'button';
            go.addEventListener('click', function () { showTab('hardening'); });
            acts.appendChild(go);
        }
        if (c.status === 'bad' || c.status === 'warn' || c.ignored) {
            var ib = el('button', 'ssi-btn ssi-btn-small', c.ignored ? I.unignore : I.ignore);
            ib.type = 'button';
            ib.addEventListener('click', function () {
                post('ignore', { id: c.id, on: c.ignored ? 0 : 1 }).then(function (d) {
                    S = d.data;
                    renderAll();
                }).catch(function (e) { toast(e.message, 'err'); });
            });
            acts.appendChild(ib);
        }
        if (acts.childNodes.length) { body.appendChild(acts); }
        row.appendChild(body);
        return row;
    }

    function doFix(c, btn) {
        if (!window.confirm(I.confirm_fix)) { return; }
        btn.disabled = true;
        btn.textContent = I.working;
        post('toggle', { key: c.fix, value: 1 }).then(function (d) {
            C.settings[c.fix] = 1;
            syncSwitches();
            toast(d.message || I.saved, 'ok');
            return scanGroup(c.group);
        }).catch(function (e) {
            btn.disabled = false;
            btn.textContent = I.fix_now;
            toast(e.message, 'err');
        });
    }

    $$('.ssi-filter button', wrap).forEach(function (b) {
        b.addEventListener('click', function () {
            filter = b.getAttribute('data-filter');
            $$('.ssi-filter button', wrap).forEach(function (x) { x.classList.toggle('active', x === b); });
            renderChecks();
        });
    });
    $('#ssi-search').addEventListener('input', function () {
        term = this.value.toLowerCase().trim();
        renderChecks();
    });

    /* ---------- scanning ---------- */
    function scanGroup(g) {
        return post('scan_group', { group: g }).then(function (d) {
            S = d.data;
            renderAll();
        });
    }

    function runScan() {
        if (scanning) { return; }
        scanning = true;
        var btn = $('#ssi-scan-btn');
        var prog = $('#ssi-progress');
        var barIn = $('#ssi-progress-bar');
        var label = $('#ssi-progress-label');
        btn.disabled = true;
        prog.classList.add('show');
        var keys = Object.keys(S.groups);
        var i = 0;
        function next() {
            if (i >= keys.length) {
                barIn.style.width = '100%';
                scanning = false;
                btn.disabled = false;
                setTimeout(function () { prog.classList.remove('show'); }, 600);
                toast(I.scan_done, 'ok');
                return;
            }
            var g = keys[i];
            label.textContent = I.scanning + ' ' + S.groups[g] + ' (' + (i + 1) + '/' + keys.length + ')';
            barIn.style.width = Math.round((i / keys.length) * 100) + '%';
            scanGroup(g).then(function () { i++; next(); }).catch(function (e) {
                toast(S.groups[g] + ': ' + e.message, 'err');
                i++;
                next();
            });
        }
        next();
    }
    $('#ssi-scan-btn').addEventListener('click', runScan);

    function renderAll() {
        renderScore();
        renderKpis();
        donut($('#ssi-donut'), S.summary.counts || {});
        groupBars($('#ssi-groupbars'));
        renderTop();
        renderRecent();
        renderChecks();
    }

    /* ---------- hardening switches & settings ---------- */
    function syncSwitches() {
        $$('input[data-toggle]', wrap).forEach(function (i) {
            i.checked = !!parseInt(C.settings[i.getAttribute('data-toggle')], 10);
        });
    }
    $$('input[data-toggle]', wrap).forEach(function (inp) {
        inp.addEventListener('change', function () {
            var key = inp.getAttribute('data-toggle');
            var on = inp.checked ? 1 : 0;
            if (on && inp.getAttribute('data-warn') && !window.confirm(inp.getAttribute('data-warn'))) {
                inp.checked = false;
                return;
            }
            inp.disabled = true;
            post('toggle', { key: key, value: on }).then(function (d) {
                C.settings[key] = on;
                toast(d.message || I.saved, 'ok');
                inp.disabled = false;
            }).catch(function (e) {
                inp.checked = !on;
                inp.disabled = false;
                toast(e.message, 'err');
            });
        });
    });

    $$('[data-save]', wrap).forEach(function (btn) {
        btn.addEventListener('click', function () {
            var form = $('#' + btn.getAttribute('data-save'));
            var data = {};
            $$('[data-setting]', form).forEach(function (f) {
                var k = f.getAttribute('data-setting');
                data[k] = (f.type === 'checkbox') ? (f.checked ? 1 : 0) : f.value;
            });
            btn.disabled = true;
            post('save_settings', data).then(function (d) {
                C.settings = d.settings;
                toast(I.saved, 'ok');
                btn.disabled = false;
            }).catch(function (e) { btn.disabled = false; toast(e.message, 'err'); });
        });
    });

    $$('[data-unlock]', wrap).forEach(function (btn) {
        btn.addEventListener('click', function () {
            var ip = btn.getAttribute('data-unlock');
            btn.disabled = true;
            post('unlock', { ip: ip }).then(function () {
                toast(I.unblocked, 'ok');
                var box = $('#ssi-locks');
                if (ip === '') {
                    clear(box);
                } else {
                    var row = btn.closest ? btn.closest('.ssi-lockrow') : null;
                    if (row && row.parentNode) { row.parentNode.removeChild(row); }
                }
                if (!$$('.ssi-lockrow', box).length) {
                    clear(box);
                    box.appendChild(el('p', 'ssi-empty', I.no_locks));
                }
            }).catch(function (e) { btn.disabled = false; toast(e.message, 'err'); });
        });
    });

    /* ---------- monitor ---------- */
    function renderMonitor(st) {
        C.stats = st;
        var last = st.last;
        var down = (st.status === 'down') || (last && !last.up);
        var led = $('#ssi-led');
        led.className = 'ssi-led ' + (last ? (down ? 'down' : 'up') : 'idle');
        $('#ssi-mon-status').textContent = last ? (down ? I.offline : I.online) : I.no_data;
        $('#ssi-mon-code').textContent = last ? String(last.c || 0) : '-';
        $('#ssi-mon-ms').textContent = last ? last.ms + ' ' + I.ms_unit : '-';
        $('#ssi-mon-up').textContent = st.up_pct === null ? '-' : st.up_pct + '%';
        $('#ssi-mon-avg').textContent = st.avg_ms === null ? '-' : st.avg_ms + ' ' + I.ms_unit;
        $('#ssi-mon-time').textContent = last ? fmtTime(last.t) : '-';
        $('#ssi-mon-next').textContent = st.next ? fmtTime(st.next) : '-';

        var warn = $('#ssi-mon-warn');
        warn.textContent = '';
        if (st.cron_off) { warn.textContent = I.cron_off; }
        else if (st.overdue) { warn.textContent = I.cron_overdue; }
        warn.style.display = warn.textContent ? 'block' : 'none';

        areaChart($('#ssi-chart'), st.series);
        areaChart($('#ssi-chart2'), st.series);
        strip($('#ssi-strip'), st.series);
        strip($('#ssi-strip2'), st.series);

        var inc = $('#ssi-incidents');
        clear(inc);
        if (!st.incidents || !st.incidents.length) {
            inc.appendChild(el('p', 'ssi-empty', I.no_incidents));
        } else {
            st.incidents.forEach(function (i) {
                inc.appendChild(el('div', 'ssi-row', fmtTime(i.start) + '  →  ' + fmtTime(i.end) + '  (' + Math.max(1, Math.round(i.dur / 60)) + ' ' + I.minutes + ')'));
            });
        }
        var ub = $('#ssi-urls');
        clear(ub);
        if (!st.urls || !st.urls.length) {
            ub.appendChild(el('p', 'ssi-empty', I.no_urls));
        } else {
            st.urls.forEach(function (u) {
                var l = u.last;
                var row = el('div', 'ssi-row ssi-urlrow');
                row.appendChild(el('span', 'ssi-tone ' + (l ? (l.up ? 'ssi-tone-good' : 'ssi-tone-bad') : '')));
                var box = el('div', 'ssi-tl-text');
                box.appendChild(el('span', '', u.url + (u.kw ? '  [' + u.kw + ']' : '')));
                box.appendChild(el('small', '', l ? ('HTTP ' + l.c + ' · ' + l.ms + ' ' + I.ms_unit + ' · ' + ago(l.t) + (l.kw ? '' : ' · ' + I.kw_missing)) : I.no_data));
                row.appendChild(box);
                ub.appendChild(row);
            });
        }
        var ev = $('#ssi-events');
        clear(ev);
        if (!st.events || !st.events.length) {
            ev.appendChild(el('p', 'ssi-empty', I.no_events));
        } else {
            st.events.forEach(function (e) {
                ev.appendChild(el('div', 'ssi-row', fmtTime(e.t) + '  ·  ' + I.lockout + '  ·  ' + e.ip + (e.user ? '  ·  ' + e.user : '')));
            });
        }
    }

    function ping() {
        if (pinging) { return; }
        pinging = true;
        var b = $('#ssi-ping-btn');
        b.disabled = true;
        post('ping', {}).then(function (d) {
            renderMonitor(d.stats);
            renderKpis();
            pinging = false;
            b.disabled = false;
        }).catch(function (e) { pinging = false; b.disabled = false; toast(e.message, 'err'); });
    }
    $('#ssi-ping-btn').addEventListener('click', ping);

    function setAuto() {
        clearInterval(autoTimer);
        autoTimer = null;
        if ($('#ssi-auto').checked) {
            autoTimer = setInterval(function () {
                var active = $('.ssi-tab[data-tab="monitor"]').classList.contains('active');
                if (!document.hidden && active) { ping(); }
            }, 30000);
        }
    }
    $('#ssi-auto').addEventListener('change', setAuto);

    $('#ssi-alert-test').addEventListener('click', function () {
        var b = this;
        b.disabled = true;
        post('alert_test', {}).then(function (d) {
            b.disabled = false;
            var parts = [];
            Object.keys(d.result).forEach(function (k) { parts.push(k + ': ' + (d.result[k] === true ? 'OK' : d.result[k])); });
            toast(parts.length ? parts.join(' | ') : I.no_channels, parts.length ? 'ok' : 'err');
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });

    /* ---------- tools ---------- */
    $('#ssi-cleanup-btn').addEventListener('click', function () {
        var items = $$('input[name="ssi-clean"]:checked', wrap).map(function (i) { return i.value; });
        if (!items.length) { toast(I.pick_item, 'err'); return; }
        if (!window.confirm(I.confirm_cleanup)) { return; }
        var b = this;
        b.disabled = true;
        post('cleanup', { items: items }).then(function (d) {
            b.disabled = false;
            Object.keys(d.counts).forEach(function (k) {
                var n = $('#ssi-cnt-' + k);
                if (n) { n.textContent = d.counts[k]; }
            });
            var total = 0;
            Object.keys(d.done).forEach(function (k) { total += d.done[k]; });
            toast(I.cleaned + ': ' + total, 'ok');
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });

    function listBlock(title, arr, fmt) {
        var d = el('div', 'ssi-result-block');
        d.appendChild(el('h4', '', title + ' (' + arr.length + ')'));
        if (!arr.length) { d.appendChild(el('p', 'ssi-empty', I.none)); return d; }
        var ul = el('ul', 'ssi-list');
        arr.forEach(function (x) { ul.appendChild(el('li', '', fmt ? fmt(x) : x)); });
        d.appendChild(ul);
        return d;
    }

    $('#ssi-integrity-btn').addEventListener('click', function () {
        var b = this, out = $('#ssi-integrity-out');
        b.disabled = true;
        clear(out);
        out.appendChild(el('p', 'ssi-empty', I.working));
        post('integrity', {}).then(function (d) {
            b.disabled = false;
            clear(out);
            var r = d.result;
            out.appendChild(el('p', 'ssi-note', I.checked_at + ' ' + fmtTime(r.time) + ' · WordPress ' + r.version));
            out.appendChild(listBlock(I.modified_files, r.modified));
            out.appendChild(listBlock(I.missing_files, r.missing));
            out.appendChild(listBlock(I.unknown_files, r.extra));
            if (!r.modified.length && !r.missing.length && !r.extra.length) { out.appendChild(el('p', 'ssi-ok', I.core_clean)); }
        }).catch(function (e) { b.disabled = false; clear(out); toast(e.message, 'err'); });
    });

    $('#ssi-suspicious-btn').addEventListener('click', function () {
        var b = this, out = $('#ssi-suspicious-out');
        b.disabled = true;
        clear(out);
        out.appendChild(el('p', 'ssi-empty', I.working));
        post('suspicious', { days: $('#ssi-days').value }).then(function (d) {
            b.disabled = false;
            clear(out);
            var r = d.result;
            out.appendChild(el('p', 'ssi-note', I.checked_at + ' ' + fmtTime(r.time) + (r.complete ? '' : ' · ' + I.partial)));
            out.appendChild(listBlock(I.flagged_files, r.flagged, function (x) { return x.f + '  [' + x.p + ']  ' + fmtTime(x.t); }));
            out.appendChild(listBlock(I.recent_files + ' (' + r.days + ' ' + I.days + ', ' + r.recent_n + ')', r.recent, function (x) { return x.f + '  ' + fmtTime(x.t); }));
        }).catch(function (e) { b.disabled = false; clear(out); toast(e.message, 'err'); });
    });

    $('#ssi-log-btn').addEventListener('click', function () {
        var b = this;
        b.disabled = true;
        post('logtail', {}).then(function (d) {
            b.disabled = false;
            var out = $('#ssi-log-out');
            if (!d.exists) {
                out.textContent = '';
                $('#ssi-log-meta').textContent = '';
                toast(I.log_empty, 'err');
                return;
            }
            out.textContent = d.lines.length ? d.lines.join('\n') : '-';
            $('#ssi-log-meta').textContent = d.label + ' · ' + d.size + ' · ' + d.lines.length + ' ' + I.log_lines;
            out.scrollTop = out.scrollHeight;
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });
    $('#ssi-log-clear').addEventListener('click', function () {
        if (!window.confirm(I.confirm_logclear)) { return; }
        var b = this;
        b.disabled = true;
        post('logclear', {}).then(function () {
            b.disabled = false;
            $('#ssi-log-out').textContent = '';
            toast(I.log_cleared, 'ok');
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });

    $('#ssi-email-btn').addEventListener('click', function () {
        var b = this;
        b.disabled = true;
        post('email_test', { to: $('#ssi-email-to').value }).then(function (d) {
            b.disabled = false;
            toast(d.ok ? I.email_sent : (I.email_failed + (d.error ? ': ' + d.error : '')), d.ok ? 'ok' : 'err');
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });

    function copyFrom(id) {
        var ta = document.getElementById(id);
        ta.select();
        var done = function () { toast(I.copied, 'ok'); };
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(ta.value).then(done, function () { document.execCommand('copy'); done(); });
        } else {
            document.execCommand('copy');
            done();
        }
    }
    $$('[data-copy]', wrap).forEach(function (b) {
        b.addEventListener('click', function () { copyFrom(b.getAttribute('data-copy')); });
    });

    /* ---------- onboarding & recommended protections ---------- */
    $$('.ssi-apply-safe', wrap).forEach(function (b) {
        b.addEventListener('click', function () {
            if (!window.confirm(I.apply_safe_confirm)) { return; }
            b.disabled = true;
            post('apply_safe', {}).then(function (d) {
                b.disabled = false;
                C.settings = d.settings;
                syncSwitches();
                toast(d.done.length ? I.applied + ': ' + d.done.length : I.nothing_to_apply, 'ok');
                if (d.done.length) { runScan(); }
            }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
        });
    });
    var obScan = $('#ssi-onboard-scan');
    if (obScan) { obScan.addEventListener('click', runScan); }
    var obClose = $('#ssi-onboard-close');
    if (obClose) {
        obClose.addEventListener('click', function () {
            var box = $('#ssi-onboard');
            if (box && box.parentNode) { box.parentNode.removeChild(box); }
            post('onboard_done', {}).catch(function () {});
        });
    }

    /* ---------- file change monitor ---------- */
    function renderChanges(r) {
        var out = $('#ssi-ch-out');
        clear(out);
        out.appendChild(el('p', 'ssi-note', I.checked_at + ' ' + fmtTime(r.t) + (r.complete ? '' : ' · ' + I.partial)));
        var c = r.counts;
        if (!c[0] && !c[1] && !c[2] && !(r.new && r.new.length)) {
            out.appendChild(el('p', 'ssi-ok', I.changes_clean));
        } else {
            if (r.modified.length) { out.appendChild(listBlock(I.mod_code, r.modified)); }
            if (r.added.length) { out.appendChild(listBlock(I.added_files, r.added)); }
            if (r.deleted.length) { out.appendChild(listBlock(I.deleted_files, r.deleted)); }
            if (r['new'] && r['new'].length) { out.appendChild(listBlock(I.new_comp, r['new'])); }
        }
        if (r.updated && r.updated.length) { out.appendChild(listBlock(I.updated_comp, r.updated)); }
    }
    $('#ssi-ch-baseline').addEventListener('click', function () {
        if (!window.confirm(I.confirm_baseline)) { return; }
        var b = this;
        b.disabled = true;
        $('#ssi-ch-meta').textContent = I.working;
        post('changes_baseline', {}).then(function (d) {
            b.disabled = false;
            $('#ssi-ch-meta').textContent = I.baseline_done + ': ' + d.base.n + ' ' + I.files_word + (d.base.complete ? '' : ' · ' + I.partial);
            clear($('#ssi-ch-out'));
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });
    $('#ssi-ch-check').addEventListener('click', function () {
        var b = this;
        b.disabled = true;
        post('changes_check', {}).then(function (d) {
            b.disabled = false;
            renderChanges(d.result);
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });

    /* ---------- report & settings backup ---------- */
    $('#ssi-report-send').addEventListener('click', function () {
        var b = this;
        b.disabled = true;
        post('report_send', {}).then(function () {
            b.disabled = false;
            toast(I.report_sent, 'ok');
        }).catch(function (e) { b.disabled = false; toast(e.message, 'err'); });
    });
    $('#ssi-set-export').addEventListener('click', function () {
        post('settings_export', {}).then(function (d) {
            var ta = $('#ssi-set-json');
            ta.value = d.json;
            ta.select();
            toast(I.export_ready, 'ok');
        }).catch(function (e) { toast(e.message, 'err'); });
    });
    $('#ssi-set-import').addEventListener('click', function () {
        var v = $('#ssi-set-json').value;
        if (!v.trim()) { return; }
        if (!window.confirm(I.confirm_import)) { return; }
        post('settings_import', { json: v }).then(function (d) {
            C.settings = d.settings;
            toast(I.import_ok, 'ok');
            setTimeout(function () { location.reload(); }, 1200);
        }).catch(function (e) { toast(e.message, 'err'); });
    });

    /* ---------- inventory filter ---------- */
    $('#ssi-inv-filter').addEventListener('input', function () {
        var q = this.value.toLowerCase().trim();
        $$('.ssi-filterable tbody tr', wrap).forEach(function (tr) {
            tr.style.display = (!q || tr.textContent.toLowerCase().indexOf(q) !== -1) ? '' : 'none';
        });
    });

    /* ---------- header buttons ---------- */
    $$('[data-lang]', wrap).forEach(function (b) {
        b.addEventListener('click', function () {
            post('lang', { lang: b.getAttribute('data-lang') }).then(function () { location.reload(); })
                .catch(function (e) { toast(e.message, 'err'); });
        });
    });
    $('#ssi-theme-btn').addEventListener('click', function () {
        var cur = wrap.getAttribute('data-theme');
        var dark = (cur === 'dark') || (cur === 'auto' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
        var next = dark ? 'light' : 'dark';
        wrap.setAttribute('data-theme', next);
        post('theme', { theme: next }).catch(function () {});
    });
    $('#ssi-export-btn').addEventListener('click', function () {
        var out = { generated: new Date().toISOString(), site: C.site, plugin_version: C.version, summary: S.summary, checks: S.checks, monitor: C.stats, score_history: C.history };
        var blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'security-report-' + new Date().toISOString().slice(0, 10) + '.json';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    });
    $('#ssi-print-btn').addEventListener('click', function () { window.print(); });

    /* ---------- init ---------- */
    renderAll();
    renderMonitor(C.stats);
    syncSwitches();
    showTab((location.hash || '#overview').replace('#', ''));
    setAuto();
    if (S.summary.score === null) { runScan(); }
})();
