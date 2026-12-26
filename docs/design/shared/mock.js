// Mockup only: sample data and shared fragments. The hash stands in for server URLs.
// The real product renders this HTML on the server.
const NOW = Date.UTC(2026, 11, 26, 14, 32);
const PH = ['DNS', 'TCP', 'TLS', 'TTFB', 'Download'];
const RANGES = { '24h': [96, 15], '7d': [84, 120], '30d': [60, 720], '90d': [90, 1440] };
const RNAME = { '24h': '24 hours', '7d': '7 days', '30d': '30 days', '90d': '90 days' };
const TABS = { overview: 'Overview', results: 'Results', tls: 'Certificate', dns: 'DNS', domain: 'Domain', incidents: 'Incidents', alerts: 'Alerts' };
const ST = { up: ['●', 'Up'], failing: ['▲', 'Failing'], down: ['✕', 'Down'], paused: ['‖', 'Paused'] };
const VIEWS = { incidents: 'Incidents', log: 'Delivery log', channels: 'Alert channels', members: 'Members' };

const mk = (id, name, method, url, st, code, ph, certDays, o = {}) => ({ id, name, method, url, st, code, ph, certDays, every: 60, expect: '200-299', keyword: '', ws: 'Production', ...o });
const M = [
  mk(1, 'Checkout API', 'POST', 'https://checkout.example.com/v1/health', 'down', 503, [11, 18, 41, 212, 3], 61, { keyword: '"status":"ok"', why: 'Status 503, expected 200-299', since: '14:20', ago: '12 min' }),
  mk(2, 'Payment gateway', 'GET', 'https://pay.example.net/status', 'failing', 0, [14, 22, 47, 9917, 0], 118, { why: 'No response within 10 s', fails: 1, ago: '1 min' }),
  mk(3, 'Image CDN', 'HEAD', 'https://img.example.net/pixel.gif', 'up', 200, [6, 9, 19, 14, 1], 9),
  mk(4, 'Storefront', 'GET', 'https://www.example.com/', 'up', 200, [9, 17, 36, 128, 44], 61, { keyword: 'Add to basket' }),
  mk(5, 'Sign-in', 'GET', 'https://login.example.com/.well-known/openid-configuration', 'up', 200, [12, 19, 38, 71, 4], 61, { keyword: 'authorization_endpoint' }),
  mk(6, 'Search', 'GET', 'https://search.example.com/ping', 'up', 200, [10, 18, 37, 55, 2], 61),
  mk(7, 'Partner feed', 'GET', 'http://feeds.example.org/daily.xml', 'up', 200, [31, 44, 0, 236, 310], null, { every: 300 }),
  mk(8, 'Careers site', 'GET', 'https://careers.example.org/', 'up', 200, [28, 39, 81, 342, 97], 74, { every: 300 }),
  mk(9, 'Documentation', 'GET', 'https://docs.example.com/', 'up', 200, [8, 16, 35, 24, 18], 61),
  mk(10, 'Webhook receiver', 'POST', 'https://hooks.example.net/in', 'up', 202, [13, 21, 44, 89, 1], 118, { expect: '202' }),
  mk(11, 'Status page', 'GET', 'https://status.example.org/', 'up', 200, [26, 37, 78, 63, 22], 74),
  mk(12, 'Invoice rendering', 'GET', 'https://invoices.example.com/render?id=test', 'paused', null, [10, 17, 39, 804, 122], 61),
  mk(13, 'Storefront staging', 'GET', 'https://www.staging.example.com/', 'up', 200, [15, 24, 52, 301, 66], 33, { ws: 'Staging' }),
  mk(14, 'Checkout staging', 'POST', 'https://checkout.staging.example.com/v1/health', 'up', 200, [15, 25, 51, 188, 3], 33, { ws: 'Staging' }),
];
const ORDER = { down: 0, failing: 1, up: 2, paused: 3 };
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const host = m => new URL(m.url).hostname;
const total = m => m.ph.reduce((a, b) => a + b, 0);
const ms = n => n >= 1000 ? (n / 1000).toFixed(1) + ' s' : Math.round(n) + ' ms';
const p2 = n => String(n).padStart(2, '0');
const MON = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
const day = t => { const d = new Date(t); return d.getUTCDate() + ' ' + MON[d.getUTCMonth()]; };
const date = t => day(t) + ' ' + new Date(t).getUTCFullYear();
const hm = t => { const d = new Date(t); return p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()); };
const status = m => `<span class="st ${m.st}"><i aria-hidden="true">${ST[m.st][0]}</i> ${ST[m.st][1]}</span>`;
const latency = m => m.st === 'paused' ? '–' : m.st === 'failing' ? 'Timeout' : ms(total(m));

/* URL state */
const read = () => ({ v: 'all', t: 'overview', r: '24h', ws: 'Production', q: '', m: '', ...Object.fromEntries(new URLSearchParams(location.hash.slice(1))) });
let S = read();
const href = o => '#' + new URLSearchParams(Object.entries({ ...S, ...o }).filter(([, v]) => v !== '')).toString();
const list = (v = S.v) => M.filter(m => m.ws === S.ws && (!ST[v] || m.st === v) && (m.name + m.url).toLowerCase().includes(S.q.toLowerCase())).sort((a, b) => ORDER[a.st] - ORDER[b.st] || a.id - b.id);
const count = v => M.filter(m => m.ws === S.ws && (!ST[v] || m.st === v)).length;
const current = () => list().find(m => m.id == S.m) || list()[0];

/* Trends */
function series(m, r) {
  const [n, step] = RANGES[r]; let x = m.id * 7919 + n * 31;
  const rnd = () => (x = (x * 16807) % 2147483647) / 2147483647;
  const base = m.st === 'failing' ? 260 : total(m), out = [];
  for (let i = 0; i < n; i++) {
    const t = NOW - (n - 1 - i) * step * 6e4;
    const p50 = base * (.9 + .16 * rnd() + .09 * Math.sin(i / n * 12 + m.id)), p95 = p50 * (1.3 + .5 * rnd() ** 2);
    let f = r !== '24h' && rnd() > .975 ? 1 + Math.floor(rnd() * 3) : 0;
    if (i === n - 1) f += m.st === 'down' ? 12 : m.st === 'failing' ? 1 : 0;
    out.push({ t, p50, p95, f });
  }
  return out;
}
const uptime = (m, r) => { const [n, step] = RANGES[r]; const f = series(m, r).reduce((a, b) => a + b.f, 0); const u = 100 * (1 - f / (n * step * 60 / m.every)); return (f ? Math.min(u, 99.99) : 100).toFixed(2) + '%'; };
const median = (m, r, k = 'p50') => { const a = series(m, r).map(d => d[k]).sort((x, y) => x - y); return ms(a[a.length >> 1]); };
const when = (t, r) => r === '24h' ? hm(t) : r === '7d' ? day(t) + ' ' + hm(t) : day(t);

function chart(m, r = S.r, W = 760, H = 220) {
  const d = series(m, r), L = 52, R = 10, T = 26, B = 36, w = W - L - R, h = H - T - B;
  const raw = Math.max(...d.map(p => p.p95)) / 4, e = 10 ** Math.floor(Math.log10(raw)), tick = [1, 2, 2.5, 5, 10].find(k => k * e >= raw) * e, top = tick * 4;
  const X = i => L + (i + .5) * w / d.length, Y = v => T + h - v / top * h, bw = w / d.length;
  const path = k => 'M' + d.map((p, i) => X(i).toFixed(1) + ' ' + Y(p[k]).toFixed(1)).join('L');
  const tickLabel = v => v === 0 ? '0' : top >= 4000 ? v / 1000 + ' s' : +v.toFixed(1) + ' ms';
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(m.name)}, response time over ${RNAME[r]}: median ${median(m, r)}, 95th percentile ${median(m, r, 'p95')}, availability ${uptime(m, r)}">`;
  for (let i = 0; i < 5; i++) s += `<line class="grid" x1="${L}" x2="${W - R}" y1="${Y(i * tick)}" y2="${Y(i * tick)}"/><text x="${L - 7}" y="${Y(i * tick) + 4}" text-anchor="end">${tickLabel(i * tick)}</text>`;
  for (let i = 0; i < 5; i++) { const k = Math.round(i * (d.length - 1) / 4); s += `<text x="${X(k)}" y="${H - 5}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}">${r === '7d' ? day(d[k].t) : when(d[k].t, r)}</text>`; }
  s += `<path class="area" d="${path('p50')}L${X(d.length - 1)} ${T + h}L${X(0)} ${T + h}Z"/><path class="l95" d="${path('p95')}"/><path class="l50" d="${path('p50')}"/>`;
  d.forEach((p, i) => { if (p.f) s += `<rect class="bad" x="${X(i) - Math.max(bw - 2, 3) / 2}" y="${T + h + 5}" width="${Math.max(bw - 2, 3)}" height="7"/>`; });
  d.forEach((p, i) => { s += `<g class="b"><rect x="${X(i) - bw / 2}" y="${T}" width="${bw}" height="${h + 14}"/><line x1="${X(i)}" x2="${X(i)}" y1="${T}" y2="${T + h}"/><text x="${W - R}" y="14" text-anchor="end">${when(p.t, r)}: median ${ms(p.p50)}, p95 ${ms(p.p95)}${p.f ? `, ${p.f} failed` : ''}</text></g>`; });
  return s + '</svg>';
}
const legend = () => `<div class="legend"><span><i class="k50"></i>Median</span><span><i class="k95"></i>95th percentile</span><span><i class="kbad"></i>Failed checks</span></div>`;
const ranges = () => `<nav class="seg" aria-label="Time range">${Object.keys(RANGES).map(r => `<a href="${href({ r })}" ${r === S.r ? 'aria-current="true"' : ''}>${RNAME[r]}</a>`).join('')}</nav>`;
function spark(m) {
  const d = series(m, '24h'), mx = Math.max(...d.map(p => p.p50)) * 1.25;
  return `<svg class="spark" viewBox="0 0 95 40" preserveAspectRatio="none" aria-hidden="true"><path d="M0 40L${d.map((p, i) => i + ' ' + (40 - p.p50 / mx * 40).toFixed(1)).join('L')}L95 40Z"/></svg>`;
}

/* Timing */
function waterfall(m, max = total(m)) {
  let o = 0;
  return `<span class="wf" role="img" aria-label="${PH.map((p, i) => p + ' ' + ms(m.ph[i])).join(', ')}">${m.ph.map((v, i) => { const x = o; o += v; return v ? `<i class="p${i}" title="${PH[i]} ${ms(v)}" style="left:${Math.min(x / max * 100, 100)}%;width:${Math.min(v / max * 100, 100 - Math.min(x / max * 100, 100))}%"></i>` : ''; }).join('')}</span>`;
}
function timing(m) {
  let o = 0; const t = total(m);
  return `<table class="timing"><caption>Latest check, ${hm(NOW)}</caption>${m.ph.map((v, i) => { const x = o; o += v; return `<tr><th scope="row"><i class="sw p${i}"></i>${PH[i]}</th><td class="n">${i === 2 && !v ? 'none' : ms(v)}</td><td class="tr"><span class="wf"><i class="p${i}" style="left:${x / t * 100}%;width:${v / t * 100}%"></i></span></td></tr>`; }).join('')}<tr class="sum"><th scope="row">Total</th><td class="n">${ms(t)}</td><td></td></tr></table>`;
}
const stats = m => `<dl class="stats">${[['Availability', uptime(m, S.r)], ['Median', median(m, S.r)], ['95th percentile', median(m, S.r, 'p95')], ['Certificate', m.certDays ? m.certDays + ' days left' : 'None (HTTP)']].map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;

/* Detail tabs */
const kv = rows => `<table class="kv">${rows.map(([k, v]) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`).join('')}</table>`;
const grid = (head, rows) => `<div class="scroll"><table class="grid"><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
const bad = s => `<span class="st down"><i aria-hidden="true">✕</i> ${s}</span>`, good = s => `<span class="st up"><i aria-hidden="true">●</i> ${s}</span>`, warn = s => `<span class="st failing"><i aria-hidden="true">▲</i> ${s}</span>`;
const pane = {
  overview: m => `<div class="bar">${ranges()}${legend()}</div>${chart(m)}<div class="two">${timing(m)}${stats(m)}</div>`,
  results: m => {
    const s = series(m, '24h').slice(-14).reverse();
    return grid(['Time', 'Result', 'Status', 'Total', ...PH], s.map((p, i) => {
      const isBad = m.st === 'down' && i < 12 || m.st === 'failing' && i < 1, k = i && m.st !== 'failing' ? p.p50 / total(m) : 1;
      const ph = m.st === 'failing' && i ? [14, 22, 47, p.p50 - 85, 2] : m.ph.map(v => v * k);
      return [hm(NOW - i * m.every * 1e3), isBad ? bad(m.st === 'down' ? 'Wrong status' : 'Timeout') : good('Passed'), isBad ? (m.code || '–') : m.st === 'down' || m.st === 'failing' ? 200 : m.code || 200, ms(ph.reduce((a, b) => a + b)), ...ph.map(ms)];
    }));
  },
  tls: m => m.certDays === null ? '<p class="empty">This monitor uses plain HTTP, so there is no certificate. Change the address to https:// to record one.</p>' : kv([
    ['Validity', `${date(NOW - (90 - Math.min(m.certDays, 89)) * 864e5)} to ${date(NOW + m.certDays * 864e5)} ${m.certDays < 14 ? warn(m.certDays + ' days left') : `(${m.certDays} days left)`}`],
    ['Subject', 'CN=' + host(m)], ['Issuer', 'CN=Example Trust TLS CA 3, O=Example Trust, C=CZ'], ['Alternative names', `${host(m)}, ${host(m).split('.').slice(-2).join('.')}`],
    ['Serial', '04:9e:71:c2:0b:5d:a8:33:' + p2(m.id) + ':f1'], ['Protocol', 'TLS 1.3'], ['Cipher', 'TLS_AES_128_GCM_SHA256'],
    ['SHA-256 fingerprint', `9b:41:e0:7c:${p2(m.id)}:2f:88:d6:13:ca:5e:90:b7:04:fd:62:<wbr>38:a1:cc:59:0e:73:46:eb:91:2d:f8:05:6a:b4:17:de`],
    ['Expiry warning', m.certDays < 14 ? 'Sent to #ops-alerts, 21 Dec 2026 14:32. Not repeated for this certificate.' : 'Will be sent 14 days before expiry']]),
  dns: m => kv([['Resolver', '10.0.0.53:53'], ['Snapshot', '26 Dec 2026 14:00, unchanged since 3 Dec 2026'], ['Lookup time', ms(m.ph[0])]]) + grid(['Type', 'Value'], [['A', '192.0.2.' + (10 + m.id)], ['A', '192.0.2.' + (40 + m.id)], ['AAAA', '2001:db8:4::' + (10 + m.id)], ['CNAME', 'edge.example.net'], ['NS', 'ns1.example.net, ns2.example.net']]),
  domain: m => { const d = host(m).split('.').slice(-2).join('.'); return kv([['Domain', d], ['Registrar', 'Example Registrar Ltd'], ['Created', '14 Mar 2011'], ['Updated', '2 Feb 2026'], ['Expires', '14 Mar 2027 (78 days left)'], ['Status', 'client transfer prohibited, client delete prohibited'], ['Nameservers', 'ns1.example.net, ns2.example.net'], ['Source', 'RDAP, cached today at 03:10']]); },
  incidents: m => grid(['Started', 'Duration', 'Cause', 'State'], [...(m.st === 'down' ? [['26 Dec 14:20', '12 min', m.why, bad('Open')]] : []), ['9 Dec 02:14', '6 min', 'Connection refused', good('Recovered')], ['28 Nov 11:40', '3 min', 'Keyword not found', good('Recovered')]]),
  alerts: m => kv([['Opens an incident after', '3 consecutive failures'], ['Channels', '#ops-alerts (Slack), On-call (Telegram)']]) + (m.st === 'down' ? grid(LOGH, LOG.slice(0, 2)) : '<p class="empty">No alerts sent for this monitor in the last 24 hours.</p>'),
};
const LOGH = ['Time', 'Channel', 'Event', 'Attempts', 'Result'];
const LOG = [['14:22', '#ops-alerts (Slack)', 'Checkout API is down', 1, good('Delivered')], ['14:23', 'On-call (Telegram)', 'Checkout API is down', 3, warn('429, retry at 14:34')], ['21 Dec 14:32', '#ops-alerts (Slack)', 'Image CDN certificate expires in 14 days', 1, good('Delivered')], ['9 Dec 02:20', 'On-call (Telegram)', 'Search recovered after 6 min', 2, good('Delivered')], ['9 Dec 02:17', 'Old room (Slack)', 'Search is down', 1, bad('404, channel not found')]];
const view = {
  incidents: () => grid(['Monitor', 'Started', 'Duration', 'Cause', 'State'], [...(S.ws === 'Production' ? [['Checkout API', '26 Dec 14:20', '12 min', 'Status 503, expected 200-299', bad('Open')], ['Search', '9 Dec 02:14', '6 min', 'Connection refused', good('Recovered')], ['Storefront', '28 Nov 11:40', '3 min', 'Keyword not found', good('Recovered')]] : [['Storefront staging', '18 Dec 09:02', '41 min', 'Certificate expired', good('Recovered')]])]),
  log: () => S.ws === 'Production' ? grid(LOGH, LOG) : '<p class="empty">No alerts sent. Add an alert channel to start.</p>',
  channels: () => S.ws === 'Production' ? grid(['Channel', 'Type', 'Used by', 'Last delivery'], [['#ops-alerts', 'Slack', '12 monitors', good('14:22')], ['On-call', 'Telegram', '4 monitors', warn('Retrying')]]) : '<p class="empty">No alert channels yet. Add Slack or Telegram to hear about incidents.</p>',
  members: () => grid(['Name', 'Sign-in', 'Role', 'Last active'], [['Alex Novak', 'OIDC', 'Owner', 'Now'], ['Sam Reyes', 'Local', 'Editor', 'Today 11:05'], ['Kim Lindqvist', 'OIDC', 'Viewer', '22 Dec']]) + `<p><button data-act="Invitation link created. It works once and expires in 72 hours.">Create invitation link</button></p>`,
};
const tabs = (extra = '') => `<nav class="tabs" aria-label="Monitor details">${Object.entries(TABS).map(([t, n]) => `<a href="${href({ t })}" ${t === S.t ? 'aria-current="page"' : ''}>${n}</a>`).join('')}${extra}</nav>`;
const detail = m => pane[S.t](m);
const wsSelect = () => `<label class="ws"><span>Workspace</span> <select data-ws>${['Production', 'Staging'].map(w => `<option ${w === S.ws ? 'selected' : ''}>${w}</option>`).join('')}</select></label>`;
const search = (p = 'Filter by name or address') => `<form class="search" role="search"><input type="search" name="q" value="${esc(S.q)}" placeholder="${p}" aria-label="${p}"></form>`;
const act = m => `<button data-act="Check queued for ${esc(m.name)}">Check now</button><button data-edit="${m.id}">Edit</button><button data-act="${m.st === 'paused' ? 'Resumed' : 'Paused'} ${esc(m.name)}">${m.st === 'paused' ? 'Resume' : 'Pause'}</button>`;
const nothing = () => `<p class="empty">No monitors match. <a href="${href({ q: '', v: 'all', m: '' })}">Show all monitors</a></p>`;

function editor(m) {
  const f = (l, c, h = '') => `<label class="f"><span>${l}</span>${c}${h ? `<small>${h}</small>` : ''}</label>`;
  const inp = (v, a = '') => `<input value="${esc(v)}" ${a}>`;
  return `<form method="dialog"><h2>${m ? 'Edit ' + esc(m.name) : 'Add monitor'}</h2><div class="fields">
  ${f('Name', inp(m?.name ?? '', 'required'))}${f('Address', inp(m?.url ?? 'https://', 'type="url" required'))}
  <div class="row">${f('Method', `<select>${['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map(x => `<option ${m?.method === x ? 'selected' : ''}>${x}</option>`).join('')}</select>`)}${f('Check every (s)', inp(m?.every ?? 60, 'type="number" min="30"'))}${f('Timeout (s)', inp(10, 'type="number" min="1" max="60"'))}</div>
  <div class="row">${f('Expected status', inp(m?.expect ?? '200-299'))}${f('Body contains', inp(m?.keyword ?? '', 'placeholder="Optional"'))}${f('Open incident after', inp(3, 'type="number" min="1"'), 'failures in a row')}</div>
  <fieldset><legend>Headers</legend><div class="row">${inp('Authorization', 'aria-label="Header name"')}<input type="password" aria-label="New value for Authorization" placeholder="Stored. Type to replace."></div><small>Values are encrypted and never shown again.</small></fieldset>
  ${f('Redirects', '<select><option>Follow up to 5</option><option>Do not follow</option></select>', 'Custom headers are not sent to a different site.')}
  </div><div class="end"><button value="cancel" formnovalidate>Cancel</button><button class="go" value="ok">${m ? 'Save changes' : 'Add monitor'}</button></div></form>`;
}

/* Mockup runtime */
function mount(render) {
  const root = document.getElementById('app');
  document.body.insertAdjacentHTML('beforeend', '<dialog id="dlg"></dialog><div id="msg" role="status"></div>');
  const dlg = document.getElementById('dlg'), msg = document.getElementById('msg'); let timer;
  const say = t => { msg.textContent = t + ' (mockup)'; msg.classList.add('on'); clearTimeout(timer); timer = setTimeout(() => msg.classList.remove('on'), 2600); };
  const draw = () => {
    const f = document.activeElement?.getAttribute?.('data-k'), keep = [...root.querySelectorAll('[data-keep]')].map(e => [e.dataset.keep, e.scrollTop]);
    const open = [...root.querySelectorAll('details[data-d][open]')].map(e => e.dataset.d);
    S = read(); if (S.v in VIEWS === false && S.v !== 'all' && !ST[S.v]) S.v = 'all'; if (!TABS[S.t]) S.t = 'overview'; if (!RANGES[S.r]) S.r = '24h';
    root.innerHTML = render();
    keep.forEach(([k, y]) => { const e = root.querySelector(`[data-keep="${k}"]`); if (e) e.scrollTop = y; });
    open.forEach(k => root.querySelector(`details[data-d="${k}"]`)?.setAttribute('open', ''));
    if (f) root.querySelector(`[data-k="${f}"]`)?.focus();
  };
  addEventListener('hashchange', draw);
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-act],[data-edit]'); if (!b) return;
    if (b.dataset.act) say(b.dataset.act);
    else { dlg.innerHTML = editor(M.find(m => m.id == b.dataset.edit)); dlg.returnValue = ''; dlg.showModal(); }
  });
  dlg.addEventListener('close', () => { if (dlg.returnValue === 'ok') say('Monitor saved'); });
  document.addEventListener('change', e => { if (e.target.matches('[data-ws]')) location.hash = href({ ws: e.target.value, m: '', q: '', v: 'all' }); });
  document.addEventListener('submit', e => { if (e.target.matches('.search')) { e.preventDefault(); location.hash = href({ q: e.target.q.value, m: '' }); } });
  draw();
}
