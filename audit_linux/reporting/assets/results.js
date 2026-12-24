'use strict';
const $ = id => document.getElementById(id);
const {metadata: meta, summary, results, errors} = JSON.parse($('payload').textContent);
const labels = {ssh:'SSH', users:'Users & Groups', filesystem:'Filesystem', firewall:'Firewall', services:'Services'};
const modules = Object.keys(results);
const allRules = modules.flatMap(module => results[module].map(row => ({...row, module,
    issues: errors.evidence.filter(e => e.module === module && e.rule_id === row.id)})));
const compact = matchMedia('(max-width: 930px)');
const pageSize = 8;
let rules = allRules, index = 0, tab = 'info', returnFocus;

function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
}
function button(cls, label, click, accessible) {
    const node = el('button', cls, label);
    node.type = 'button';
    node.onclick = click;
    if (accessible) node.setAttribute('aria-label', accessible);
    return node;
}
function pair(label, value) {
    const row = el('div', 'pair');
    row.append(el('span', '', label), value instanceof Node ? value : el('span', '', String(value)));
    return row;
}
function badge(r) {
    return r.status === 'SUCCESS' ? el('span', 'badge pass', '✓ Success') : el('span', 'badge fail', '× Fail');
}
function state(value) {
    return el('span', 'state ' + value, value);
}
function pct(value) {
    return value == null ? '—' : Number(value.toFixed(1)) + '%';
}
function summaryView() {
    const src = allRules[0]?.source;
    const os = meta.os_name;
    $('sample').hidden = !meta.sample;
    $('host').textContent = meta.hostname + '  /  ' + os;
    $('scope').textContent = (src ? src.document + ' · v' + src.version + '  ·  ' : '') +
        new Date(meta.finished_at).toLocaleString('en-GB', {dateStyle:'medium', timeStyle:'short', timeZone:'UTC'}) + ' UTC';
    if (src && !src.document.toLowerCase().includes(meta.os.toLowerCase() + ' ' + meta.os_version)
        && !(meta.os === 'ubuntu' && meta.os_version === '26.04' && src.document.includes('Ubuntu Linux 26.04'))) {
        $('notice').hidden = false;
        $('notice').textContent = 'Target OS: ' + os + '. The selected benchmark targets a different release. Review applicability before using these findings.';
    }
    $('count').textContent = summary.total;
    $('passed').textContent = summary.success;
    $('failed').textContent = summary.fail;
    $('rate').textContent = pct(summary.success_rate);
    if (summary.total) {
        const p = 100 * summary.success / summary.total;
        $('ring').style.background = p === 100 ? 'var(--ok)' : p === 0 ? 'var(--fail)' :
            'conic-gradient(var(--ok) 0 ' + (p-.24) + '%,white 0 ' + (p+.24) + '%,var(--fail) 0 99.6%,white 0)';
    }
    for (const m of modules) {
        $('module').add(new Option(labels[m], m));
        const stats = summary.modules[m];
        const filterButton = button('mod', undefined, () => {
            $('module').value = $('module').value === m ? '' : m;
            filter();
        }, labels[m] + ', ' + stats.success + ' success, ' + stats.fail + ' fail');
        filterButton.dataset.m = m;
        const bar = el('span', 'bar');
        for (const [cls, num] of [['',stats.success], ['red',stats.fail]]) {
            if (num > 0) {
                const piece = el('i', cls);
                piece.style.flexGrow = num;
                bar.append(piece);
            }
        }
        filterButton.append(el('span','',labels[m]), bar, el('b','',stats.success), el('b','',stats.fail));
        $('mods').append(filterButton);
    }
    $('health').className = summary.pipeline_status;
    $('health').textContent = summary.pipeline_status;
    $('errorCount').textContent = 'Error count  ' + summary.error_count;
    $('moduleCount').textContent = errors.collector.length + errors.parser.length;
    $('evidenceCount').textContent = errors.evidence.length;
}

function actual(c) {
    if (c.actual_state !== 'VALUE') {
        const count = c.item_count === undefined ? '' : ' · ' + c.item_count + ' items';
        return el('span', 'code', c.actual_state + count);
    }
    if (Array.isArray(c.actual) && c.actual.length > 6) {
        const list = el('details');
        list.append(el('summary', '', 'Expand ' + c.actual.length + ' items'), el('pre','',JSON.stringify(c.actual, null, 2)));
        return list;
    }
    return el('code', '', JSON.stringify(c.actual));
}
const operators = {eq:'=', ne:'≠', gt:'>', gte:'≥', lte:'≤', in:'in', contains:'contains',
    unique:'unique', is_empty:'empty', mode_subset_of:'allowed bits', bits_all_set:'required bits',
    is_absolute_path:'absolute path', is_loopback:'loopback'};
function conditionTree(node, dict) {
    if (typeof node !== 'string') {
        const op = Object.hasOwn(node, 'all') ? 'all' : 'any';
        const group = el('div','branch');
        group.append(el('span','logic',op === 'all' ? 'ALL' : 'ANY'));
        node[op].forEach(item => group.append(conditionTree(item, dict)));
        return group;
    }
    const c = dict[node];
    const card = el('div','predicate');
    const title = el('div','spread');
    title.append(el('span','eyebrow',node + (c.quantifier === 'all' ? ' · Every item' : '')),
        c.matched === null ? el('span','match unknown','Unavailable') :
        c.matched ? el('span','match','Matched') : el('span','match mismatch','Unmatched'));
    const expected = (operators[c.operator] || c.operator) + ' ' + JSON.stringify(c.expected);
    card.append(title, el('code','',c.field), pair('Actual', actual(c)), pair('Expected', el('code','',expected)));
    return card;
}
function issueView(e) {
    const box = el('div','issue');
    box.append(el('b','', e.code.replaceAll('_',' ')), el('code','',e.field), el('p','',e.message),
        pair('Received',e.actual), pair('Expected',e.expected_type));
    return box;
}
function ruleInfo(r, box) {
    box.append(el('p','',r.title));
    const health = summary.modules[r.module].pipeline_status;
    if (r.issues.length || health === 'error') {
        const hint = health === 'error' ? 'Collection failed. Check module errors before changing settings.' :
            r.status === 'SUCCESS' ? 'Some evidence is unavailable. Another branch satisfied this rule.' :
            'Some evidence is unavailable. Check diagnostics before changing settings.';
        box.append(button('textLink', 'View diagnostics →', () => select(index, 'diag')), el('p','',hint));
    }
    const rec = el('div','recommendation');
    rec.append(el('div','note-title','Recommendation'), el('p','',r.recommendation));
    if (r.status === 'SUCCESS') {
        const preview = el('details');
        preview.append(el('summary','','View recommendation'), rec);
        box.append(preview);
    } else {
        box.append(rec);
    }
    const tree = el('details','tree');
    tree.open = Object.keys(r.conditions).length <= 3;
    tree.append(el('summary','','Conditions (' + Object.keys(r.conditions).length + ')'),
        conditionTree(r.condition_tree, r.conditions));
    const src = el('div','source');
    const line = el('div','spread');
    line.append(el('b','', '§ ' + r.source.section + (r.source.page ? ' · p. ' + r.source.page : '')),
        el('span','code',r.reference));
    src.append(el('div','eyebrow','Benchmark reference'), el('p','',r.source.document + ' v' + r.source.version), line);
    box.append(tree, src);
}
function diagnostics(r, box) {
    const s = summary.modules[r.module];
    box.append(el('div','eyebrow','Evidence errors · ' + r.issues.length));
    if (s.pipeline_status === 'error') {
        box.append(el('p','notice','This module failed. Evidence checks were skipped. The result cannot confirm a configuration problem.'));
    } else if (!r.issues.length) {
        box.append(el('p','note','No evidence errors for this rule.'));
    } else {
        r.issues.forEach(e => box.append(issueView(e)));
    }
    box.append(button('textLink','Inspect conditions →', () => {
        select(index,'info');
        const tree = $('details').querySelector('.tree');
        tree.open = true;
        tree.scrollIntoView({block:'nearest'});
    }));
    const count = s.error_counts.collector + s.error_counts.parser;
    if (count || s.pipeline_status !== 'success') {
        box.append(el('p','note',labels[r.module] + ' pipeline: ' + s.pipeline_status + '.'),
            button('textLink','Module errors (' + count + ') →', () => showModules(r.module)));
    }
}
function renderDetails() {
    const r = rules[index];
    const box = $('details');
    $('side').scrollTop = 0;
    $('back').disabled = index <= 0;
    $('forward').disabled = index + 1 >= rules.length;
    $('diag').textContent = 'Diagnostics' + (r?.issues.length ? ' (' + r.issues.length + ')' : '');
    for (const id of ['info','diag']) {
        $(id).disabled = !r;
        $(id).setAttribute('aria-pressed', String(id === tab));
    }
    if (!r) {
        box.replaceChildren(el('p','empty','No rule selected.'));
        return;
    }
    const heading = el('div','spread');
    heading.append(el('span','code',r.id + ' · ' + labels[r.module]), badge(r));
    box.replaceChildren(heading, el('h3','',r.name));
    if (tab === 'info') ruleInfo(r,box);
    else diagnostics(r,box);
}
function renderRows() {
    const start = Math.floor(index/pageSize) * pageSize;
    const end = Math.min(start + pageSize, rules.length);
    $('rows').replaceChildren();
    for (let i = start; i < end; i++) {
        const r = rules[i];
        const line = el('div','row' + (i === index ? ' active' : ''));
        line.dataset.i = i;
        const open = () => select(i,'info');
        const result = button('',undefined,open,r.id + ' ' + r.status);
        result.append(badge(r));
        const diag = button('openDiag',undefined,() => select(i,'diag'), r.id + ' diagnostics: ' + r.issues.length + ' evidence errors');
        const failed = summary.modules[r.module].pipeline_status === 'error';
        diag.append(r.issues.length ? el('span','diagCount','!  ' + r.issues.length) :
            failed ? el('span','diagCount','Module') : el('span','','View'), el('span','','›'));
        line.append(button('',r.id,open), button('',r.name,open), result, diag);
        line.onclick = e => { if (!e.target.closest('button')) open(); };
        $('rows').append(line);
    }
    if (!rules.length) $('rows').append(el('p','empty','No matching rules. Reset the filters to show all results.'));
    $('prev').disabled = !start;
    $('next').disabled = end >= rules.length;
    $('save').disabled = !rules.length;
    $('total').textContent = (rules.length ? (start+1) + '–' + end + ' of ' : '') + rules.length +
        (rules.length === 1 ? ' rule' : ' rules');
    document.querySelectorAll('.mod').forEach(node =>
        node.setAttribute('aria-pressed', String(node.dataset.m === $('module').value)));
}
function closeSide() {
    $('side').classList.remove('open');
    $('side').removeAttribute('role');
    $('side').removeAttribute('aria-modal');
    for (const node of document.querySelectorAll('header,main>section:not(.workspace),.listing')) node.inert = false;
    returnFocus?.focus({preventScroll:true});
    returnFocus = null;
}
function select(i, view, open = true) {
    if (Math.floor(i / pageSize) !== Math.floor(index / pageSize)) {
        index = i;
        renderRows();
    } else {
        index = i;
        document.querySelectorAll('#rows .row').forEach(row => row.classList.toggle('active',Number(row.dataset.i) === i));
    }
    tab = view;
    renderDetails();
    if (compact.matches && open && rules.length && !$('side').classList.contains('open')) {
        returnFocus = document.activeElement;
        $('side').classList.add('open');
        $('side').setAttribute('role','dialog');
        $('side').setAttribute('aria-modal','true');
        for (const node of document.querySelectorAll('header,main>section:not(.workspace),.listing')) node.inert = true;
        $('close').focus();
    }
}
function filter() {
    const q = $('q').value.trim().toLowerCase(), m = $('module').value, s = $('status').value;
    rules = allRules.filter(r => (!m || r.module === m) &&
        (!s || (s === 'issues' ? r.issues.length > 0 : s === r.status)) &&
        [r.id,r.name,r.title,r.reference,r.source.section,labels[r.module]].join(' ').toLowerCase().includes(q));
    index = 0;
    tab = 'info';
    renderRows();
    renderDetails();
}
function resetFilters() {
    $('q').value = $('module').value = $('status').value = '';
    filter();
}

function modal(title) {
    $('dialogTitle').textContent = title;
    $('dialogBody').replaceChildren();
    $('modal').showModal();
    $('modal').scrollTop = 0;
    return $('dialogBody');
}
function runDetails() {
    const box = modal('Run details');
    const rows = [
        ['Host',meta.hostname], ['OS',meta.os_name], ['Kernel',meta.kernel], ['Architecture',meta.architecture],
        ['Started',meta.started_at], ['Finished', meta.finished_at], ['Duration', meta.duration_seconds + ' s'],
        ['Modules',modules.map(m => labels[m]).join(', ')], ['Timeout',meta.command_timeout_seconds + ' s per command'],
        ['Batch mode',meta.batch ? 'Yes':'No'], ['Manual review',meta.manual_review ? 'Enabled':'Skipped']
    ];
    if (modules.includes('ssh')) rows.push(['SSH config',meta.custom_ssh_config?'Custom':'System default'],
        ['SSH context',meta.custom_ssh_context?'Specified':'Default']);
    rows.forEach(([label,value]) => box.append(pair(label,value)));
    box.append(el('p','note','Success rate is the percentage of selected rules that passed. It is not a measure of compliance with the entire benchmark.'));
}
function showModules(only) {
    const box = modal('Module errors');
    box.append(el('p','', 'Collector and parser errors describe the pipeline. Evidence errors appear under the affected rules.'));
    for (const m of (only ? [only] : modules)) {
        const heading = el('div','module');
        const stats = summary.modules[m];
        heading.append(el('span','',labels[m]), state(stats.pipeline_status));
        box.append(heading);
        for (const kind of ['collector','parser']) {
            for (const item of errors[kind].filter(x => x.module === m)) {
                const block = el('div','issue');
                block.append(el('div','eyebrow',kind), el('code','',item.message));
                if (kind === 'parser') block.append(pair('Scope',item.scope), pair('Exception',item.exception));
                box.append(block);
            }
        }
        if (!stats.error_counts.collector && !stats.error_counts.parser) box.append(el('p','','No module errors recorded.'));
    }
}
function showEvidence() {
    const view = modal('Evidence errors');
    const affected = allRules.filter(r => r.issues.length);
    if (!affected.length) {
        view.append(el('p','','No evidence errors were recorded. Check module status for skipped checks.'));
        return;
    }
    view.append(el('p','',errors.evidence.length + ' errors across ' + affected.length +
        ' rules. Select a rule to see its diagnostics.'));
    for (const r of affected) {
        const link = button('textLink',r.id + ' · ' + r.name + ' (' + r.issues.length + ') →',() => {
            $('modal').close();
            resetFilters();
            select(allRules.indexOf(r),'diag');
            if (!compact.matches) $('side').scrollIntoView({block:'nearest'});
        });
        view.append(el('div'));
        view.lastChild.append(link);
    }
}
function csvCell(value) {
    let text = String(value ?? '');
    if (/^[\t\r\n]|^\s*[=+@-]/.test(text)) text = "'" + text;
    return '"' + text.replaceAll('"','""') + '"';
}
function exportCSV() {
    const data = [['Module','Rule ID','Rule','Status','Reference','CIS section','Remediation page',
        'Recommendation','Evidence errors','Pipeline status','Condition tree','Conditions']];
    for (const r of rules) {
        data.push([labels[r.module],r.id,r.name,r.status,r.reference,r.source.section,r.source.page,r.recommendation,
            r.issues.length,summary.modules[r.module].pipeline_status,JSON.stringify(r.condition_tree),JSON.stringify(r.conditions)]);
    }
    const blob = new Blob(['\uFEFF' + data.map(row => row.map(csvCell).join(',')).join('\r\n')], {type:'text/csv;charset=utf-8'});
    const link = el('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'linux_audit_' + meta.finished_at.replace(/\D/g,'').slice(0,14) + '.csv';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
$('metadata').onclick = runDetails;
$('pipeline').onclick = $('moduleErrors').onclick = () => showModules();
$('evidenceErrors').onclick = showEvidence;
$('dismiss').onclick = () => $('modal').close();
$('info').onclick = () => select(index,'info');
$('diag').onclick = () => select(index,'diag');
$('back').onclick = () => select(index - 1,tab);
$('forward').onclick = () => select(index + 1,tab);
$('close').onclick = closeSide;
$('prev').onclick = () => select((Math.floor(index/pageSize)-1)*pageSize,'info',false);
$('next').onclick = () => select((Math.floor(index/pageSize)+1)*pageSize,'info',false);
$('reset').onclick = resetFilters;
$('q').oninput = $('module').onchange = $('status').onchange = filter;
$('save').onclick = exportCSV;
document.querySelector('.filters').onsubmit = e => e.preventDefault();
document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !$('modal').open) closeSide();
});
compact.addEventListener('change', closeSide);
summaryView();
filter();
