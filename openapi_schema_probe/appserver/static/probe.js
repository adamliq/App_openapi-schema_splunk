/* OpenAPI Schema Probe - dashboard UI.
 * All network work happens server-side in /services/openapi_probe; this file
 * only renders, triggers probes and builds downloads from returned schemas.
 */
require([
    'jquery',
    'splunk.util',
    'splunkjs/mvc/simplexml/ready!'
], function ($, splunkUtil) {
    'use strict';

    var ENDPOINT = splunkUtil.make_url('/splunkd/__raw/services/openapi_probe');
    var CONCURRENCY = 4;

    var state = {
        context: null,
        entries: [],
        results: {},        // id -> result
        schemas: {},        // schema_key -> {body, meta}
        schemaInflight: {}, // schema_key -> promise
        running: 0,
        generation: 0,      // bumped when placeholder values change; stale probe results are dropped
        filter: '',
        params: { stack: '', user: '', owner: 'nobody', app: 'search' }
    };

    var SECTIONS = [
        {
            key: 'public',
            title: 'Public APIs',
            badge: 'PUBLIC',
            blurb: 'The schema is published on the internet. Splunk fetches it <b>anonymously</b>, and no Splunk credentials are ever sent. ' +
                   'Fetches are limited to https hosts on the allow list. Redirects and documentation-page download links are checked against the same list. ' +
                   'For ACS, the probe also checks that <code>admin.splunk.com/{stack}/adminconfig/v2</code> is reachable. A 401 response is expected because no ACS token is sent.'
        },
        {
            key: 'private',
            title: 'Private / authenticated APIs',
            badge: 'PRIVATE',
            blurb: 'Called on <b>this instance\'s own splunkd</b> with <b>your session</b>, so results reflect your role\'s capabilities. ' +
                   'The token never leaves the instance: no proxy is used, redirects are refused, and only <code>/services</code> or <code>/servicesNS</code> paths are allowed. ' +
                   'Where no schema location is known, the app tests reachability only.'
        },
        {
            key: 'untestable',
            title: 'Not testable: no concrete path',
            badge: 'N/A',
            blurb: 'The catalogue gives no concrete REST path or schema for these services. The path is service-specific or defined by an app. Use the custom probe below if you know a path.'
        },
        {
            key: 'internal',
            title: 'Internal / private contracts',
            badge: 'INTERNAL',
            blurb: 'These are internal Splunk service areas and are not meant for customer access. The app does not probe them.'
        }
    ];

    // ------------------------------------------------------------------ utils
    function esc(s) {
        return String(s === undefined || s === null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function api(params) {
        return $.ajax({
            url: ENDPOINT,
            data: $.extend({ output_mode: 'json' }, params),
            dataType: 'json',
            timeout: 120000
        }).then(function (data) { return data; }, function (xhr, textStatus) {
            var msg = textStatus;
            try {
                var j = JSON.parse(xhr.responseText);
                msg = j.error || (j.messages && j.messages[0] && j.messages[0].text) || msg;
            } catch (e) { /* ignore */ }
            if (xhr.status === 403) {
                msg = 'HTTP 403 from the probe endpoint. Your role needs the list_openapi_probe capability.';
            }
            return $.Deferred().reject('Probe service error (HTTP ' + xhr.status + '): ' + msg).promise();
        });
    }

    function paramQuery() {
        var p = {};
        $.each(state.params, function (k, v) { if (v) { p[k] = v; } });
        return p;
    }

    function fmtBytes(n) {
        if (!n && n !== 0) { return ''; }
        if (n < 1024) { return n + ' B'; }
        if (n < 1048576) { return (n / 1024).toFixed(1) + ' KB'; }
        return (n / 1048576).toFixed(2) + ' MB';
    }

    function download(body, filename, format) {
        var type = format === 'yaml' ? 'application/yaml' : 'application/json';
        var text = body;
        if (format === 'json') {
            try { text = JSON.stringify(JSON.parse(body), null, 2); } catch (e) { /* keep raw */ }
        }
        var blob = new Blob([text], { type: type + ';charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = filename || 'openapi.json';
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 1000);
    }

    // --------------------------------------------------------------- layout
    var $root = $('#oasp-root');

    function renderShell() {
        var ctx = state.context || {};
        var srv = ctx.server || {};
        $root.html(
            '<div class="oasp-header">' +
              '<div>' +
                '<h1>OpenAPI Schema Probe</h1>' +
                '<div class="oasp-sub">Tests reachability of Splunk Cloud REST APIs and retrieves their OpenAPI schemas. ' +
                'Catalogue as of <b id="oasp-asof"></b>.</div>' +
              '</div>' +
              '<div class="oasp-ctx">' +
                '<div><span>User</span><b>' + esc(ctx.user || '?') + '</b></div>' +
                '<div><span>Instance</span><b>' + esc(srv.serverName || '?') + '</b></div>' +
                '<div><span>Type</span><b>' + esc(srv.instance_type || srv.product_type || '?') + ' ' + esc(srv.version || '') + '</b></div>' +
                '<div><span>Proxy</span><b>' + (ctx.proxy_configured ? 'configured' : 'none') + '</b></div>' +
              '</div>' +
            '</div>' +
            '<div class="oasp-params">' +
              field('stack', 'Stack', '{stack} for ACS: your Splunk Cloud stack name') +
              field('user', 'User', '{user} for servicesNS paths') +
              field('owner', 'Owner', '{owner} for KV Store paths') +
              field('app', 'App', '{app} for KV Store paths') +
              '<div class="oasp-actions">' +
                '<button class="btn btn-primary" data-run="all">Test all</button>' +
                '<button class="btn" data-run="public">Test public</button>' +
                '<button class="btn" data-run="private">Test private</button>' +
                '<button class="btn" id="oasp-export" title="Download all results as JSON">Export results</button>' +
              '</div>' +
            '</div>' +
            '<div class="oasp-toolbar">' +
              '<input type="search" id="oasp-filter" placeholder="Filter by name, path or status…" />' +
              '<div id="oasp-summary" class="oasp-summary"></div>' +
            '</div>' +
            '<div id="oasp-sections"></div>' +
            renderCustomPanel()
        );
    }

    function field(key, label, help) {
        return '<label class="oasp-field" title="' + esc(help) + '"><span>' + esc(label) + '</span>' +
            '<input type="text" data-param="' + key + '" value="' + esc(state.params[key]) + '" placeholder="' + esc(help) + '"/></label>';
    }

    function renderCustomPanel() {
        return '<div class="oasp-section oasp-custom">' +
            '<h2>Custom probe</h2>' +
            '<p class="oasp-blurb">Try a schema location that is not in the catalogue. <b>Public</b> mode fetches an https URL anonymously, but only from hosts on the allow list (' +
            esc(((state.context || {}).allowed_public_host_suffixes || []).join(', ')) + '). ' +
            '<b>Private</b> mode calls a <code>/services/…</code> or <code>/servicesNS/…</code> path on this instance\'s splunkd with your session. ' +
            'For example: <code>/servicesNS/' + esc(state.params.user || 'admin') + '/dmx/openapi/v1</code></p>' +
            '<div class="oasp-custom-row">' +
              '<select id="oasp-custom-mode"><option value="private">Private (local splunkd)</option><option value="public">Public (anonymous https)</option></select>' +
              '<input type="text" id="oasp-custom-target" placeholder="/servicesNS/{user}/{app}/…/openapi or https://…/openapi.json"/>' +
              '<button class="btn btn-primary" id="oasp-custom-run">Probe</button>' +
            '</div>' +
            '<div id="oasp-custom-result"></div>' +
        '</div>';
    }

    function renderSections() {
        var html = '';
        var f = state.filter.toLowerCase();
        SECTIONS.forEach(function (sec) {
            var rows = state.entries.filter(function (e) {
                if (e.category !== sec.key) { return false; }
                if (!f) { return true; }
                var r = state.results[e.id];
                var hay = [e.id, e.name, e.access, e.namespace_resolved,
                    e.schema && e.schema.resolved, r && r.status, r && r.reason].join(' ').toLowerCase();
                return hay.indexOf(f) !== -1;
            });
            if (!rows.length) { return; }
            var testable = sec.key === 'public' || sec.key === 'private';
            html += '<div class="oasp-section oasp-sec-' + sec.key + '">' +
                '<h2><span class="oasp-zone oasp-zone-' + sec.key + '">' + sec.badge + '</span>' + esc(sec.title) +
                ' <small>(' + rows.length + ')</small>' +
                (testable ? ' <button class="btn btn-small" data-run="' + sec.key + '">Test section</button>' : '') +
                '</h2><p class="oasp-blurb">' + sec.blurb + '</p>' +
                '<table class="table oasp-table"><thead><tr>' +
                '<th>#</th><th>Service</th><th>Access</th><th>REST namespace / probe target</th><th>Schema source</th>' +
                '<th>Result</th><th class="oasp-col-actions">Actions</th>' +
                '</tr></thead><tbody>' +
                rows.map(renderRow).join('') +
                '</tbody></table></div>';
        });
        if (!html) { html = '<div class="oasp-empty">No rows match the filter.</div>'; }
        $('#oasp-sections').html(html);
        renderSummary();
    }

    function schemaCell(e) {
        var s = e.schema;
        if (!s) {
            if (e.category === 'internal') { return '<span class="oasp-muted">Private contract unverified</span>'; }
            if (e.category === 'untestable') {
                return '<span class="oasp-muted">' + (e.namespace === 'Defined by the app' ? 'Depends on app and version' : 'Unverified') + '</span>';
            }
            return '<span class="oasp-muted">Unverified (no known location)</span>';
        }
        var src = s.type === 'public'
            ? '<span class="oasp-src oasp-src-public" title="Fetched anonymously">public</span>'
            : '<span class="oasp-src oasp-src-private" title="Fetched from local splunkd with your session">authenticated</span>';
        var label = esc(s.label || 'schema') + (s.alternative ? ' <em>(alternative contract)</em>' : '');
        var link = s.type === 'public'
            ? '<a href="' + esc(s.resolved) + '" target="_blank" rel="noopener noreferrer">' + label + '</a>'
            : '<code>' + esc(s.resolved) + '</code>';
        return src + ' ' + link + (s.doc_page ? '<div class="oasp-muted">Documentation page. The app finds the download link on the page.</div>' : '');
    }

    function targetCell(e) {
        var parts = ['<code>' + esc(e.namespace_resolved) + '</code>'];
        if (e.endpoint && e.endpoint.resolved !== e.namespace_resolved) {
            parts.push('<div class="oasp-muted">probe: <code>' + esc(e.endpoint.resolved) + '</code></div>');
        }
        if (e.note) { parts.push('<div class="oasp-note">' + esc(e.note) + '</div>'); }
        return parts.join('');
    }

    var STATUS_LABEL = {
        success: 'SUCCESS', fail: 'FAIL', no_schema: 'REACHABLE · NO SCHEMA',
        skipped: 'NOT TESTED', running: 'TESTING…', error: 'ERROR'
    };

    function resultCell(e) {
        var r = state.results[e.id];
        if (!r) {
            if (e.category === 'internal' || e.category === 'untestable') {
                return '<span class="oasp-status oasp-st-skipped">NOT TESTED</span><div class="oasp-reason">' + esc(e.note) + '</div>';
            }
            return '<span class="oasp-muted">Not run yet</span>';
        }
        var html = '<span class="oasp-status oasp-st-' + r.status + '">' + (STATUS_LABEL[r.status] || esc(r.status)) + '</span>';
        if (r.reason) { html += '<div class="oasp-reason">' + esc(r.reason) + '</div>'; }
        if (r.schema_meta) {
            var m = r.schema_meta;
            html += '<div class="oasp-meta">' + esc(m.title || '') + (m.api_version ? ' · ' + (/^v/i.test(m.api_version) ? '' : 'v') + esc(m.api_version) : '') +
                ' · ' + esc((m.format || '').toUpperCase()) + ' · ' + fmtBytes(m.bytes) +
                (m.paths !== null && m.paths !== undefined ? ' · ' + m.paths + ' paths' : '') + '</div>';
        }
        if (r.steps && r.steps.length) {
            html += '<details class="oasp-steps"><summary>Details</summary><ul>' + r.steps.map(function (s) {
                return '<li class="' + (s.ok ? 'ok' : 'bad') + '"><b>' + esc(s.kind) + '</b> [' + esc(s.zone) + '] ' +
                    '<code>' + esc(s.url) + '</code>' +
                    (s.http_status ? ' → HTTP ' + esc(s.http_status) : '') +
                    (s.elapsed_ms ? ' in ' + esc(s.elapsed_ms) + ' ms' : '') +
                    (s.content_type ? ' <span class="oasp-muted">(' + esc(s.content_type) + ')</span>' : '') +
                    '<div>' + esc(s.reason) + '</div></li>';
            }).join('') + '</ul></details>';
        }
        return html;
    }

    function actionsCell(e) {
        if (e.category !== 'public' && e.category !== 'private') { return ''; }
        var r = state.results[e.id];
        var busy = r && r.status === 'running';
        var canDl = r && r.schema_available && e.schema_key && state.schemas[e.schema_key];
        return '<button class="btn btn-small" data-test="' + e.id + '"' + (busy ? ' disabled' : '') + '>Test</button> ' +
            '<button class="btn btn-small btn-primary" data-dl="' + e.id + '"' + (canDl ? '' : ' disabled') +
            ' title="' + (canDl ? 'Download the retrieved schema' : 'Available after the schema is retrieved') + '">' +
            '<i class="icon-download"></i> Schema</button>';
    }

    function renderRow(e) {
        return '<tr data-row="' + e.id + '" class="oasp-row oasp-row-' + e.category + '">' +
            '<td class="oasp-num">' + e.id + '</td>' +
            '<td><b>' + esc(e.name) + '</b></td>' +
            '<td><span class="oasp-access">' + esc(e.access) + '</span></td>' +
            '<td>' + targetCell(e) + '</td>' +
            '<td>' + schemaCell(e) + '</td>' +
            '<td class="oasp-result">' + resultCell(e) + '</td>' +
            '<td class="oasp-col-actions">' + actionsCell(e) + '</td>' +
            '</tr>';
    }

    function rerenderRow(id) {
        var e = entryById(id);
        if (!e) { return; }
        var $tr = $root.find('tr[data-row="' + id + '"]');
        if ($tr.length) { $tr.replaceWith(renderRow(e)); }
        renderSummary();
    }

    function renderSummary() {
        var c = { success: 0, fail: 0, no_schema: 0, running: 0, error: 0 };
        $.each(state.results, function (_, r) { if (c[r.status] !== undefined) { c[r.status]++; } });
        $('#oasp-summary').html(
            '<span class="oasp-status oasp-st-success">' + c.success + ' success</span> ' +
            '<span class="oasp-status oasp-st-no_schema">' + c.no_schema + ' reachable, no schema</span> ' +
            '<span class="oasp-status oasp-st-fail">' + (c.fail + c.error) + ' fail</span>' +
            (c.running ? ' <span class="oasp-status oasp-st-running">' + c.running + ' testing…</span>' : '')
        );
    }

    function entryById(id) {
        for (var i = 0; i < state.entries.length; i++) {
            if (String(state.entries[i].id) === String(id)) { return state.entries[i]; }
        }
        return null;
    }

    // ---------------------------------------------------------------- probes
    // Rows sharing one schema (e.g. 7 DMX rows, 9 ACS rows) download it once per run.
    function probeEntry(e, runCache) {
        var gen = state.generation;
        state.results[e.id] = { status: 'running' };
        rerenderRow(e.id);

        var key = e.schema_key;
        var share = key && runCache && runCache[key];
        var req = $.extend({ action: 'probe', id: e.id }, paramQuery());

        var p;
        if (share) {
            // Schema already being fetched in this run: probe the endpoint only, then merge.
            p = $.when(api($.extend(req, { schema: '0' })), share).then(function (epRes, schemaRes) {
                return mergeShared(e, epRes, schemaRes);
            });
        } else {
            p = api(req);
            if (key && runCache) { runCache[key] = p; }
        }

        return p.then(function (res) {
            if (res.schema_body && key) {
                state.schemas[key] = { body: res.schema_body, meta: res.schema_meta };
            }
            var copy = $.extend({}, res);
            delete copy.schema_body;
            if (gen !== state.generation) { return copy; }  // placeholders changed meanwhile
            state.results[e.id] = copy;
            rerenderRow(e.id);
            return copy;
        }, function (err) {
            if (gen !== state.generation) { return $.Deferred().resolve().promise(); }
            state.results[e.id] = { status: 'error', reason: String(err) };
            rerenderRow(e.id);
            return $.Deferred().resolve().promise();
        });
    }

    function mergeShared(e, epRes, schemaRes) {
        var schemaStep = (schemaRes.steps || []).filter(function (s) { return s.kind === 'schema'; })[0];
        var steps = (epRes.steps || []).concat(schemaStep ? [$.extend({}, schemaStep, { reason: schemaStep.reason + ' (shared with row ' + schemaRes.id + ')' })] : []);
        var out = $.extend({}, epRes, { steps: steps, schema_available: schemaRes.schema_available, schema_meta: schemaRes.schema_meta });
        // Build the reason from the shared schema step only: schemaRes.reason may carry
        // the other row's own endpoint-check note.
        var schemaReason = schemaStep
            ? (schemaRes.schema_available ? 'Schema retrieved. ' : 'Schema not retrieved: ') + schemaStep.reason
            : schemaRes.reason;
        out.status = schemaRes.schema_available ? 'success' : 'fail';
        out.reason = schemaReason;
        if (e.endpoint && schemaRes.schema_available && epRes.steps && epRes.steps[0] && !epRes.steps[0].ok) {
            out.reason = out.reason.replace(/\.?$/, '.') + ' Endpoint check: ' + epRes.steps[0].reason;
        }
        return out;
    }

    function runMany(filterFn) {
        var queue = state.entries.filter(function (e) {
            return (e.category === 'public' || e.category === 'private') && filterFn(e);
        });
        var runCache = {};
        var idx = 0;
        function next() {
            if (idx >= queue.length) { return $.Deferred().resolve().promise(); }
            var e = queue[idx++];
            return probeEntry(e, runCache).then(next);
        }
        var workers = [];
        for (var i = 0; i < Math.min(CONCURRENCY, queue.length); i++) { workers.push(next()); }
        return $.when.apply($, workers);
    }

    function runCustom() {
        var mode = $('#oasp-custom-mode').val();
        var target = $.trim($('#oasp-custom-target').val());
        if (!target) { return; }
        var $out = $('#oasp-custom-result').html('<span class="oasp-status oasp-st-running">TESTING…</span>');
        api({ action: 'custom', mode: mode, target: target }).then(function (res) {
            var html = '<span class="oasp-status oasp-st-' + res.status + '">' + (STATUS_LABEL[res.status] || esc(res.status)) + '</span>' +
                ' <span class="oasp-zone oasp-zone-' + (mode === 'public' ? 'public' : 'private') + '">' + mode.toUpperCase() + '</span>' +
                '<div class="oasp-reason">' + esc(res.reason) + '</div>';
            if (res.schema_available) {
                state.schemas['custom'] = { body: res.schema_body, meta: res.schema_meta };
                html += '<button class="btn btn-primary btn-small" id="oasp-custom-dl"><i class="icon-download"></i> Download schema (' +
                    esc(res.schema_meta.filename) + ', ' + fmtBytes(res.schema_meta.bytes) + ')</button>';
            }
            $out.html(html);
        }, function (err) {
            $out.html('<span class="oasp-status oasp-st-error">ERROR</span><div class="oasp-reason">' + esc(err) + '</div>');
        });
    }

    // ----------------------------------------------------------------- wiring
    function loadCatalogue() {
        return api($.extend({ action: 'catalogue' }, paramQuery())).then(function (res) {
            state.entries = res.entries;
            $('#oasp-asof').text(res.as_of || '');
            renderSections();
        });
    }

    var paramTimer = null;
    $root.on('input', 'input[data-param]', function () {
        state.params[$(this).data('param')] = $.trim($(this).val());
        clearTimeout(paramTimer);
        paramTimer = setTimeout(function () {
            // Placeholder values change resolved URLs: earlier results no longer apply.
            state.generation++;
            state.results = {};
            loadCatalogue().fail(showFatal);
        }, 400);
    });
    $root.on('input', '#oasp-filter', function () {
        state.filter = $(this).val();
        renderSections();
    });
    $root.on('click', 'button[data-run]', function () {
        var which = $(this).data('run');
        runMany(function (e) { return which === 'all' || e.category === which; });
    });
    $root.on('click', 'button[data-test]', function () {
        var e = entryById($(this).data('test'));
        if (e) { probeEntry(e, null); }
    });
    $root.on('click', 'button[data-dl]', function () {
        var e = entryById($(this).data('dl'));
        var s = e && state.schemas[e.schema_key];
        if (s) { download(s.body, s.meta.filename, s.meta.format); }
    });
    $root.on('click', '#oasp-custom-run', runCustom);
    $root.on('keydown', '#oasp-custom-target', function (ev) { if (ev.key === 'Enter') { runCustom(); } });
    $root.on('click', '#oasp-custom-dl', function () {
        var s = state.schemas['custom'];
        if (s) { download(s.body, s.meta.filename, s.meta.format); }
    });
    $root.on('click', '#oasp-export', function () {
        var rows = state.entries.map(function (e) {
            var r = state.results[e.id] || {};
            return { id: e.id, name: e.name, access: e.access, category: e.category,
                namespace: e.namespace_resolved, schema: e.schema ? e.schema.resolved : null,
                status: r.status || (e.category === 'internal' || e.category === 'untestable' ? 'skipped' : 'not_run'),
                reason: r.reason || e.note || null, steps: r.steps || [] };
        });
        download(JSON.stringify({ generated: new Date().toISOString(), params: state.params, results: rows }),
            'openapi-probe-results.json', 'json');
    });

    function showFatal(err) {
        $root.html('<div class="oasp-fatal"><b>Could not reach the probe service.</b><div>' + esc(err) + '</div></div>');
    }

    api({ action: 'context' }).then(function (ctx) {
        state.context = ctx;
        state.params.user = ctx.user || '';
        state.params.stack = ctx.guessed_stack || '';
        renderShell();
        return loadCatalogue();
    }).fail(showFatal);
});
