/* ===================== STATISTICS ===================== */
// More numbers about the capture (respecting the filters), two radar charts, a host-by-time heatmap and
// plain-words explanations of the ATT&CK tactics the detections fall under.
const ENC_PROTOS = new Set(['TLS', 'QUIC', 'SSH', 'DoT', 'SMTPS', 'IMAPS', 'POP3S', 'LDAPS', 'WireGuard', 'OpenVPN', 'ISAKMP', 'IPsec', 'ESP', 'RDP']);
function statsOf(cap) {
  const pk = cap.pk, idx = S.idx, n = idx ? idx.length : pk.length;
  const X = { bytes: 0, n: 0, enc: 0, ipBytes: 0, dir: { internal: 0, out: 0, in: 0, transit: 0 }, ipv: { IPv4: 0, IPv6: 0, 'Not IP': 0 }, l4: { TCP: 0, UDP: 0, ICMP: 0, Other: 0 },
    small: 0, dnsQ: new Map(), rcode: new Map(), dnsQs: 0, dnsR: 0, nx: 0, tlsv: new Map(), alpn: new Map(), hello: 0, methods: new Map(), status: new Map(), uas: new Map(), httpN: 0, streams: new Set() };
  const inc = (m, k, v) => m.set(k, (m.get(k) || 0) + (v || 1));
  for (let k = 0; k < n; k++) {
    const r = pk[idx ? idx[k] : k], s = r.s, L = r.len;
    X.n++; X.bytes += L; if (L <= 128) X.small++;
    if (ENC_PROTOS.has(s.proto)) X.enc += L;
    X.ipv[s.ipv === 4 ? 'IPv4' : s.ipv === 6 ? 'IPv6' : 'Not IP'] += L;
    X.l4[s.l4 === 'TCP' ? 'TCP' : s.l4 === 'UDP' ? 'UDP' : s.icmp ? 'ICMP' : 'Other']++;
    if (s.src && s.dst && isIp(s.src) && isIp(s.dst)) {
      X.ipBytes += L; const a = isPrivate(s.src), b = isPrivate(s.dst);
      X.dir[a && b ? 'internal' : a ? 'out' : b ? 'in' : 'transit'] += L;
    }
    if (s.st !== undefined) X.streams.add(s.st);
    if (s.dns) { if (s.dns.qr) { X.dnsR++; inc(X.rcode, DNS_RCODES[s.dns.rcode] || 'Code ' + s.dns.rcode); if (s.dns.rcode === 3) X.nx++; } else { X.dnsQs++; if (s.dns.qs[0]) inc(X.dnsQ, s.dns.qs[0].type); } }
    if (s.tlsHello === 'client') { X.hello++; inc(X.alpn, (s.alpn || 'none').split(',')[0]); }
    if (s.tlsHello === 'server' && s.tlsv) inc(X.tlsv, s.tlsv);
    if (s.http) { if (s.http.resp) { if (s.http.status) inc(X.status, Math.floor(s.http.status / 100) + 'xx'); } else { X.httpN++; inc(X.methods, s.http.method || '?'); if (s.http.ua) inc(X.uas, s.http.ua); } }
  }
  // flows: duration and size, and connection attempts nobody answered
  X.dur = [0, 0, 0, 0, 0, 0]; X.size = [0, 0, 0, 0, 0, 0]; X.tcp = 0; X.dead = 0;
  for (const id of X.streams) {
    const st = cap.streams[id], d = st.t1 - st.t0, b = st.bytes;
    X.dur[d < 0.1 ? 0 : d < 1 ? 1 : d < 10 ? 2 : d < 60 ? 3 : d < 600 ? 4 : 5]++;
    X.size[b < 1024 ? 0 : b < 10240 ? 1 : b < 102400 ? 2 : b < 1048576 ? 3 : b < 10485760 ? 4 : 5]++;
    if (st.l4 === 'TCP' && st.syn) { X.tcp++; if (!st.ba) X.dead++; }
  }
  return X;
}

// one radar: axes [{label, v (0..1), tip, k}], drawn as a single filled polygon over solid hairline rings
function radarSvg(axes, o) {
  const W = o.w, H = o.h, cx = W / 2, cy = H / 2 + 4, R = Math.min(W / 2 - 92, H / 2 - 34), N = axes.length;
  const pt = (i, f) => { const a = -Math.PI / 2 + i * 2 * Math.PI / N; return [cx + Math.cos(a) * R * f, cy + Math.sin(a) * R * f]; };
  let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${esc(o.label)}">`;
  for (const f of [0.25, 0.5, 0.75, 1]) s += `<polygon points="${axes.map((_, i) => pt(i, f).join(',')).join(' ')}" fill="none" stroke="var(--grid)" stroke-width="1"/>`;
  axes.forEach((a, i) => { const [x, y] = pt(i, 1); s += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--grid)"/>`; });
  // ring values sit between the first two axes so they never collide with an axis label
  if (o.rings) o.rings.forEach((t, k) => { const a = -Math.PI / 2 + Math.PI / N, f = (k + 1) / o.rings.length; s += `<text x="${cx + Math.cos(a) * R * f + 3}" y="${cy + Math.sin(a) * R * f + 3}" class="rdr-ring">${t}</text>`; });
  const poly = axes.map((a, i) => pt(i, Math.max(0.015, Math.min(1, a.v))).join(',')).join(' ');
  s += `<polygon points="${poly}" fill="${o.color}" fill-opacity=".16" stroke="${o.color}" stroke-width="2" stroke-linejoin="round"/>`;
  axes.forEach((a, i) => {
    const [x, y] = pt(i, Math.max(0.015, Math.min(1, a.v))), [lx, ly] = pt(i, 1.12);
    const anchor = Math.abs(lx - cx) < 8 ? 'middle' : lx > cx ? 'start' : 'end';
    if (a.v > 0) s += `<circle cx="${x}" cy="${y}" r="4.5" fill="${a.dot || o.color}" stroke="var(--panel)" stroke-width="2"/>`;
    s += `<g class="rdr-ax" data-i="${i}"><text x="${lx}" y="${ly + 4}" text-anchor="${anchor}" class="${a.v > 0 ? 'on' : ''}">${esc(a.label)}</text>${a.val !== undefined ? `<text x="${lx}" y="${ly + 18}" text-anchor="${anchor}" class="rdr-v">${esc(a.val)}</text>` : ''}<circle cx="${pt(i, Math.max(0.015, Math.min(1, a.v)))[0]}" cy="${pt(i, Math.max(0.015, Math.min(1, a.v)))[1]}" r="14" fill="transparent"/></g>`;
  });
  return s + '</svg>';
}
function wireRadar(el, axes) {
  $$('.rdr-ax', el).forEach(g => { const a = axes[+g.dataset.i]; g.onmousemove = e => tip(`<div class="tt-h">${esc(a.label)}</div>${a.tip}`, e); g.onmouseleave = untip; if (a.k) { g.style.cursor = 'pointer'; g.onclick = a.go; } });
}

function renderStats() {
  const el = $('#view-stats'), cap = S.cap, A = S.A, X = statsOf(cap), D = cap.threats;
  const pct = (a, b) => b ? a / b * 100 : 0, p1 = v => (v >= 10 || v === 0 ? v.toFixed(0) : v.toFixed(1)) + '%';
  const kpi = (l, v, s) => `<div class="kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  const ext = X.dir.out + X.dir.in;
  // ---- traffic profile: every axis is a real percentage ----
  const prof = [
    { label: 'Encrypted', v: pct(X.enc, X.bytes) / 100, tip: `<div class="tt-r"><span>Bytes in TLS, QUIC, SSH and other encrypted protocols</span><b>${p1(pct(X.enc, X.bytes))}</b></div>` },
    { label: 'Internet', v: pct(ext, X.ipBytes) / 100, tip: `<div class="tt-r"><span>Bytes to or from public addresses</span><b>${p1(pct(ext, X.ipBytes))}</b></div>` },
    { label: 'Uploading', v: pct(X.dir.out, ext) / 100, tip: `<div class="tt-r"><span>Share of internet bytes sent out (high values can mean exfiltration or backups)</span><b>${p1(pct(X.dir.out, ext))}</b></div>` },
    { label: 'UDP', v: pct(X.l4.UDP, X.n) / 100, tip: `<div class="tt-r"><span>Packets over UDP (DNS, QUIC, VoIP, games)</span><b>${p1(pct(X.l4.UDP, X.n))}</b></div>` },
    { label: 'Small packets', v: pct(X.small, X.n) / 100, tip: `<div class="tt-r"><span>Packets of 128 bytes or less; scans and floods push this up</span><b>${p1(pct(X.small, X.n))}</b></div>` },
    { label: 'Unanswered', v: pct(X.dead, X.tcp) / 100, tip: `<div class="tt-r"><span>TCP connection attempts that got no reply; scans and dead servers push this up</span><b>${p1(pct(X.dead, X.tcp))} of ${fmtNum(X.tcp)}</b></div>` },
    { label: 'Failed lookups', v: pct(X.nx, X.dnsR) / 100, tip: `<div class="tt-r"><span>DNS answers saying the name does not exist; malware trying generated domains pushes this up</span><b>${p1(pct(X.nx, X.dnsR))} of ${fmtNum(X.dnsR)}</b></div>` },
  ].map(a => ({ ...a, val: p1(a.v * 100) }));
  // ---- tactics: detections per ATT&CK tactic, dot coloured by the worst severity ----
  const per = STAGES.map(st => { const ds = D.filter(d => d.stage === st.k); const worst = ds.reduce((m, d) => Math.max(m, SEV_RANK[d.sev]), 0); return { st, ds, worst }; });
  const maxN = Math.max(1, ...per.map(p => p.ds.length)), ringStep = Math.max(1, Math.ceil(maxN / 4)), ringMax = ringStep * 4;
  const sevOfRank = r => Object.keys(SEV_RANK).find(k => SEV_RANK[k] === r);
  const tac = per.map(p => ({ label: p.st.name, k: p.st.k, v: p.ds.length / ringMax, val: p.ds.length ? String(p.ds.length) : '', dot: p.worst ? `var(${SEV_VAR[sevOfRank(p.worst)]})` : null,
    tip: `<div class="tt-r"><span>${esc(TACTIC_HELP[p.st.k])}</span></div><div class="tt-r"><span>Detections</span><b>${p.ds.length}${p.worst ? ', worst ' + SEV_LABEL[sevOfRank(p.worst)].toLowerCase() : ''}</b></div>${p.ds.length ? '<div class="hint" style="margin-top:4px">Click to see them in Threats</div>' : ''}`,
    go: p.ds.length ? () => { S.stage = p.st.k; S.sevF = null; S.dirty.threats = 1; go('threats'); } : null }));
  const seen = per.filter(p => p.ds.length);
  const sevCount = ['critical', 'high', 'medium', 'low'].map(k => [k, D.filter(d => d.sev === k).length]);
  const top = (m, k) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, k);
  const bars = (rows, tot, opt = {}) => { const max = Math.max(1, ...rows.map(r => r[1])); return rows.map(([nm, v, c]) => barRow({ name: nm, segs: [{ v, c: c || 'var(--s1)' }], max, value: opt.bytes ? fmtBytes(v) : fmtNum(v), sub: tot ? p1(pct(v, tot)) : '', extra: opt.mono ? { mono: 1 } : null })).join('') || `<div class="empty">${opt.empty || 'None in this view'}</div>`; };
  el.innerHTML = `<div class="kpis">
    ${kpi('Encrypted traffic', p1(pct(X.enc, X.bytes)), fmtBytes(X.enc) + ' of ' + fmtBytes(X.bytes))}
    ${kpi('Internet traffic', p1(pct(ext, X.ipBytes)), fmtBytes(X.dir.out) + ' out, ' + fmtBytes(X.dir.in) + ' in')}
    ${kpi('Avg packet', Math.round(X.bytes / Math.max(1, X.n)) + '<small>B</small>', p1(pct(X.small, X.n)) + ' are 128 B or less')}
    ${kpi('DNS queries', fmtNum(X.dnsQs), X.nx ? fmtNum(X.nx) + ' answered "no such name"' : 'no failed lookups')}
    ${kpi('TLS handshakes', fmtNum(X.hello), X.tlsv.size ? 'mostly ' + top(X.tlsv, 1)[0][0] : 'no server hellos seen')}
    ${kpi('Unanswered connections', fmtNum(X.dead), 'of ' + fmtNum(X.tcp) + ' TCP attempts')}
  </div>
  <div class="grid" style="margin-top:16px">
    <div class="card c6"><div class="card-h"><h3>Attack tactics</h3><span class="sub">detections per MITRE ATT&amp;CK tactic, for the whole capture</span></div><div class="card-b"><div class="chart rdr" id="rdrTac"></div>
      <div class="legend rdr-leg">${['critical', 'high', 'medium', 'low'].map(k => `<span class="lg" style="cursor:default"><i style="background:var(${SEV_VAR[k]})"></i>Worst: ${SEV_LABEL[k].toLowerCase()}</span>`).join('')}</div></div></div>
    <div class="card c6"><div class="card-h"><h3>What the tactics mean here</h3><span class="sub">${seen.length} of ${STAGES.length} tactics seen</span></div><div class="card-b"><div class="scroll tacx">${seen.length ? seen.map(p => `<button class="tacrow" data-st="${p.st.k}"><div class="tac-h"><span class="sev ${sevOfRank(p.worst)}">${SEV_LABEL[sevOfRank(p.worst)]}</span><b>${esc(p.st.name)}</b><span class="hint">${p.st.ta} · ${p.ds.length} detection${p.ds.length > 1 ? 's' : ''}</span></div><p>${esc(TACTIC_HELP[p.st.k])}</p><p class="tac-seen">${[...new Map(p.ds.map(d => [d.tech, d])).values()].slice(0, 4).map(d => `<span class="mono">${esc(d.tech)}</span> ${esc(d.techName)}`).join('<br>')}</p></button>`).join('') : '<div class="empty">No detections, so no attack tactics to explain.</div>'}</div></div></div>
    <div class="card c6"><div class="card-h"><h3>Traffic profile</h3><span class="sub">each axis is a percentage, 0 at the centre and 100 at the edge</span></div><div class="card-b"><div class="chart rdr" id="rdrProf"></div></div></div>
    <div class="card c6"><div class="card-h"><h3>Where the bytes went</h3><span class="sub">by address type</span></div><div class="card-b"><div class="bars">${bars([['Inside the network', X.dir.internal], ['Out to the internet', X.dir.out], ['In from the internet', X.dir.in], ['Between outside addresses', X.dir.transit]].filter(r => r[1] || r[0] !== 'Between outside addresses'), X.ipBytes, { bytes: 1 })}</div>
      <h4 class="subh">IP version</h4><div class="bars">${bars(Object.entries(X.ipv).filter(r => r[1]), X.bytes, { bytes: 1 })}</div>
      <h4 class="subh">Transport</h4><div class="bars">${bars(Object.entries(X.l4).filter(r => r[1]), X.n)}</div></div></div>
    <div class="card c12"><div class="card-h"><h3>Host activity over time</h3><span class="sub" id="hmsub"></span><span class="sp"></span><span class="hint">Darker means more data. Click a host to filter by it.</span></div><div class="card-b"><div class="chart" id="heat"></div></div></div>
    <div class="card c4"><div class="card-h"><h3>Detections by severity</h3></div><div class="card-b"><div class="bars">${D.length ? bars(sevCount.filter(r => r[1]).map(([k, v]) => [SEV_LABEL[k], v, `var(${SEV_VAR[k]})`]), D.length) : '<div class="empty">No detections</div>'}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>Connection length</h3><span class="sub">${fmtNum(X.streams.size)} flows</span></div><div class="card-b"><div class="bars">${bars(['under 0.1 s', '0.1 – 1 s', '1 – 10 s', '10 s – 1 min', '1 – 10 min', 'over 10 min'].map((l, i) => [l, X.dur[i]]), X.streams.size)}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>Connection size</h3><span class="sub">bytes per flow</span></div><div class="card-b"><div class="bars">${bars(['under 1 KB', '1 – 10 KB', '10 – 100 KB', '100 KB – 1 MB', '1 – 10 MB', 'over 10 MB'].map((l, i) => [l, X.size[i]]), X.streams.size)}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>DNS record types</h3><span class="sub">queries</span></div><div class="card-b"><div class="bars">${bars(top(X.dnsQ, 8), X.dnsQs, { empty: 'No DNS queries' })}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>DNS answers</h3><span class="sub">response codes</span></div><div class="card-b"><div class="bars">${bars(top(X.rcode, 6).map(([k, v]) => [k, v, k === 'No such name' ? 'var(--high)' : null]), X.dnsR, { empty: 'No DNS answers' })}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>TLS versions</h3><span class="sub">server hellos</span></div><div class="card-b"><div class="bars">${bars(top(X.tlsv, 6).map(([k, v]) => [k, v, /1\.[01]|SSL/.test(k) ? 'var(--high)' : null]), [...X.tlsv.values()].reduce((a, b) => a + b, 0), { empty: 'No TLS server hellos' })}</div>
      <h4 class="subh">Application protocol (ALPN)</h4><div class="bars">${bars(top(X.alpn, 5), X.hello, { empty: 'No TLS client hellos' })}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>HTTP methods</h3><span class="sub">${fmtNum(X.httpN)} requests in clear text</span></div><div class="card-b"><div class="bars">${bars(top(X.methods, 8), X.httpN, { empty: 'No clear-text HTTP' })}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>HTTP responses</h3><span class="sub">status class</span></div><div class="card-b"><div class="bars">${bars([...X.status.entries()].sort().map(([k, v]) => [k, v, k === '4xx' ? 'var(--high)' : k === '5xx' ? 'var(--crit)' : null]), [...X.status.values()].reduce((a, b) => a + b, 0), { empty: 'No HTTP responses' })}</div></div></div>
    <div class="card c4"><div class="card-h"><h3>HTTP clients</h3><span class="sub">User-Agent</span></div><div class="card-b"><div class="bars">${bars(top(X.uas, 6).map(([k, v]) => [k.length > 60 ? k.slice(0, 60) + '…' : k, v, SCRIPT_UA.test(k) || TOOL_UA.test(k) ? 'var(--high)' : null]), X.httpN, { mono: 1, empty: 'No User-Agents' })}</div></div></div>
  </div>`;
  const rt = $('#rdrTac'), rp = $('#rdrProf'), w = Math.max(360, Math.min(560, rt.clientWidth || 520));
  rt.innerHTML = radarSvg(tac, { w, h: 340, color: D.length ? 'var(--crit)' : 'var(--s0)', label: 'Detections per ATT&CK tactic', rings: [ringStep, ringStep * 2, ringStep * 3, ringMax].map(String) });
  rp.innerHTML = radarSvg(prof, { w, h: 340, color: 'var(--s1)', label: 'Traffic profile', rings: ['25%', '50%', '75%', '100%'] });
  wireRadar(rt, tac); wireRadar(rp, prof);
  $$('.tacrow', el).forEach(b => b.onclick = () => { S.stage = b.dataset.st; S.sevF = null; S.dirty.threats = 1; go('threats'); });
  drawHeat();
}

function drawHeat() {
  const el = $('#heat'); if (!el) return;
  const cap = S.cap, pk = cap.pk, idx = S.idx, n = idx ? idx.length : pk.length;
  const hosts = [...S.A.hosts.values()].filter(h => isIp(h.ip)).sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx)).slice(0, 12);
  if (!hosts.length) { el.innerHTML = '<div class="empty">No IP traffic</div>'; return; }
  const W = el.clientWidth || 1000, lw = 150, cols = Math.max(20, Math.min(60, Math.floor((W - lw - 10) / 16))), rh = 22, H = hosts.length * rh + 26;
  const span = Math.max(S.A.t1 - S.A.t0, 1e-6), t0 = S.A.t0, cw = (W - lw - 10) / cols;
  const row = new Map(hosts.map((h, i) => [h.ip, i])), M = hosts.map(() => new Float64Array(cols));
  for (let k = 0; k < n; k++) { const r = pk[idx ? idx[k] : k], s = r.s; const c = Math.min(cols - 1, Math.floor((r.t - t0) / span * cols)); if (row.has(s.src)) M[row.get(s.src)][c] += r.len; if (s.dst !== s.src && row.has(s.dst)) M[row.get(s.dst)][c] += r.len; }
  let max = 0; M.forEach(m => m.forEach(v => { if (v > max) max = v; }));
  $('#hmsub').textContent = 'Top ' + hosts.length + ' hosts, ' + fmtDur(span / cols) + ' per column';
  let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}">`;
  hosts.forEach((h, i) => {
    s += `<text x="${lw - 10}" y="${i * rh + rh / 2 + 4}" text-anchor="end" class="mono hm-h" data-host="${esc(h.ip)}" style="cursor:pointer">${esc(h.ip)}</text>`;
    for (let c = 0; c < cols; c++) { const v = M[i][c]; const a = v ? 0.12 + 0.88 * Math.sqrt(v / max) : 0; s += `<rect x="${lw + c * cw + 1}" y="${i * rh + 1}" width="${Math.max(1, cw - 2)}" height="${rh - 2}" rx="3" fill="${v ? 'var(--s1)' : 'var(--dot)'}" fill-opacity="${v ? a.toFixed(3) : 0.35}" data-c="${i}:${c}"/>`; }
  });
  const xs = niceStep(span, Math.max(3, Math.floor((W - lw) / 120)));
  for (let t = 0; t <= span + 1e-9; t += xs) s += `<text x="${lw + t / span * (W - lw - 10)}" y="${H - 6}" text-anchor="middle">${fmtRel(t + t0 - cap.t0, cap.dur)}</text>`;
  el.innerHTML = s + '</svg>';
  $$('rect[data-c]', el).forEach(r => { r.onmousemove = e => { const [i, c] = r.dataset.c.split(':').map(Number); tip(`<div class="tt-h mono">${esc(hosts[i].ip)}</div><div class="tt-r"><span>+${fmtRel(c * span / cols + t0 - cap.t0, cap.dur)} – ${fmtRel((c + 1) * span / cols + t0 - cap.t0, cap.dur)}</span><b>${fmtBytes(M[i][c])}</b></div>${hostRole(hosts[i].ip) ? `<div class="tt-r"><span>Role in attack</span><b>${esc(hostRole(hosts[i].ip))}</b></div>` : ''}`, e); }; r.onmouseleave = untip; });
  $$('[data-host]', el).forEach(t => t.onclick = () => setChip('host', { v: t.dataset.host }));
}
