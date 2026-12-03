// Engine tests: run with `node --test tests/` (Node 20+). No dependencies.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const root = fileURLToPath(new URL('..', import.meta.url));
const src = ['core', 'analysis', 'artifacts'].map(f => readFileSync(root + 'src/' + f + '.js', 'utf8')).join('\n');
const ctx = { performance, setTimeout, atob, console, Blob, Response, DecompressionStream, crypto, TextEncoder, TextDecoder };
vm.createContext(ctx);
vm.runInContext(src + '\nthis.E = { loadCapture, extractArtifacts, dissect, Tree, captureFormat };', ctx);
const { E } = ctx;

const sample = new Uint8Array(readFileSync(root + 'samples/attack_scenario.pcap'));
const capP = E.loadCapture(sample, 'attack_scenario.pcap');

test('parses the sample capture', async () => {
  const cap = await capP;
  assert.equal(cap.fmt, 'pcap');
  assert.equal(cap.pk.length, 4916);
  assert.ok(cap.streams.length > 1000);
  const protos = new Set(cap.pk.map(r => r.s.proto));
  for (const p of ['TLS', 'HTTP', 'DNS', 'SSH', 'FTP', 'SMTP', 'ARP', 'DHCP', 'NTP', 'QUIC', 'SNMP']) assert.ok(protos.has(p), 'missing ' + p);
});

test('detects every stage of the scripted intrusion', async () => {
  const cap = await capP;
  const types = new Set(cap.threats.map(d => d.type));
  for (const t of ['portscan', 'bruteforce', 'web-sqli', 'web-lfi', 'web-cmdi', 'web-log4j', 'download', 'shell', 'beacon', 'sweep', 'lateral', 'dnstunnel', 'exfil', 'arpspoof', 'synflood', 'cleartext'])
    assert.ok(types.has(t), 'missing detection ' + t);
  const stages = cap.flow.stages.filter(s => s.n).map(s => s.k);
  assert.equal(stages.length, 9);
  const role = id => cap.flow.lanes.find(l => l.id === id)?.role;
  assert.equal(role('203.0.113.66'), 'Attacker');
  assert.equal(role('10.0.0.20'), 'Compromised host');
  assert.equal(role('198.51.100.23'), 'C2 server');
});

test('recovers files, credentials and indicators', async () => {
  const cap = await capP;
  const A = await E.extractArtifacts(cap);
  const byName = n => A.files.find(f => f.name === n);
  assert.equal(byName('invoice_viewer_setup.exe')?.kind, 'exe');
  assert.equal(byName('kworker.jpg')?.flags[0]?.sev, 'critical');
  assert.equal(byName('team-offsite.jpg')?.kind, 'image');
  assert.equal(byName('customers_export.csv')?.via, 'FTP RETR');
  assert.equal(byName('invoice_88213.pdf')?.via, 'Email attachment');
  const sales = byName('sales.html');
  assert.equal(sales?.encoding, 'gzip');
  assert.match(new TextDecoder().decode(sales.data.subarray(0, 40)), /^<html>/, 'gzip-encoded page decoded');
  const creds = A.creds.map(c => c.proto + ':' + c.pw);
  for (const c of ['FTP:Backup#2026', 'HTTP Basic:S3cret!2026', 'HTTP form:Summer2026!', 'SMTP:Summer2026!', 'SNMP v2c community:corp-private', "Secret in cleartext:Pr0duct10n!DB"])
    assert.ok(creds.includes(c), 'missing credential ' + c);
  assert.ok(A.iocs.domains.some(d => d.v === 'exfil-tunnel.net' && d.bad));
  assert.ok(A.inv.find(h => h.ip === '10.0.0.15').names.includes('ALICE-LAPTOP'));
});

test('reads pcapng with a nanosecond interface', () => {
  // SHB + IDB (tsresol 9) + one EPB carrying a broadcast ARP request
  const arp = [255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2];
  const pad = a => { while (a.length % 4) a.push(0); return a; };
  const u32 = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
  const block = (type, body) => { body = pad(body); const len = body.length + 12; return [...u32(type), ...u32(len), ...body, ...u32(len)]; };
  const shb = block(0x0a0d0d0a, [...u32(0x1a2b3c4d), 1, 0, 0, 0, ...u32(0xffffffff), ...u32(0xffffffff)]);
  const idb = block(1, [1, 0, 0, 0, ...u32(65535), 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
  const ts = 1762909200n * 1000000000n + 123456789n;
  const epb = block(6, [...u32(0), ...u32(Number(ts >> 32n)), ...u32(Number(ts & 0xffffffffn)), ...u32(arp.length), ...u32(arp.length), ...arp]);
  const buf = new Uint8Array([...shb, ...idb, ...epb]);
  assert.equal(E.captureFormat(buf), 'pcapng');
  return E.loadCapture(buf, 't.pcapng').then(cap => {
    assert.equal(cap.pk.length, 1);
    assert.equal(cap.pk[0].s.proto, 'ARP');
    assert.equal(cap.pk[0].s.info, 'Who has 10.0.0.2? Tell 10.0.0.1');
    assert.ok(Math.abs(cap.pk[0].t - 1762909200.123456789) < 1e-6);
  });
});

test('rejects files that are not captures', async () => {
  await assert.rejects(E.loadCapture(new TextEncoder().encode('hello, this is not a pcap file at all'), 'x.txt'), /Not a pcap/);
});

const artexP = E.loadCapture(new Uint8Array(readFileSync(root + 'samples/artex_ai_attack.pcap')), 'artex_ai_attack.pcap');

test('calls the ARTEX-style sample an AI-driven attack, with evidence for each sign', async () => {
  const cap = await artexP;
  const ai = cap.threats.find(d => d.type === 'ai' && d.src === '203.0.113.45');
  assert.ok(ai, 'no AI verdict for the attacker');
  assert.ok(ai.ai.sure);
  const signs = new Set(ai.signs.map(g => g.key));
  for (const k of ['map', 'replay', 'loop']) assert.ok(signs.has(k), 'missing sign ' + k);
  for (const g of ai.signs) assert.ok(g.ev.length > 0, 'sign without packets: ' + g.key);
  const types = new Set(cap.threats.map(d => d.type));
  for (const t of ['webshell', 'imds', 'ldaprecon', 'kerberoast', 'lateral', 'exfil', 'llmcalls', 'aitool']) assert.ok(types.has(t), 'missing detection ' + t);
  const tool = cap.threats.find(d => d.type === 'aitool');
  assert.ok(tool.details.some(([k]) => k.startsWith('Chat-style preamble')));
  const role = id => cap.flow.lanes.find(l => l.id === id)?.role;
  assert.equal(role('203.0.113.45'), 'AI-driven attacker');
  assert.equal(role('104.18.2.115'), 'AI model API');
});

test('does not call the classic scripted intrusion AI-driven', async () => {
  const cap = await capP;
  assert.equal(cap.threats.filter(d => d.type === 'ai' || d.type === 'aitool').length, 0);
});

// Worms: each synthetic capture shows the first infection, the exploit, and the infected host attacking others
const worm = async f => E.loadCapture(new Uint8Array(readFileSync(root + 'samples/worms/' + f)), f);
const roleOf = (cap, id) => cap.flow.lanes.find(l => l.id === id)?.role;
for (const [file, exploit, spreaders] of [
  ['smb_eternalblue_worm.pcap', 'eternalblue', ['10.0.0.10', '10.0.0.20']],
  ['conficker_ms08067.pcap', 'ms08067', ['10.10.0.15', '10.10.0.31']],
  ['blaster_dcom.pcap', 'dcomrpc', ['10.20.0.8', '10.20.0.40']],
  ['slammer_udp1434.pcap', 'slammer', ['192.168.5.33']],
  ['codered_http.pcap', 'codered', ['10.30.0.80']],
  ['mirai_telnet.pcap', 'iotbot', ['192.168.1.23']],
  ['wannacry_killswitch_scan.pcap', 'killswitch', ['192.168.1.105']],
]) {
  test('worm: ' + file, async () => {
    const cap = await worm(file);
    const types = new Set(cap.threats.map(d => d.type));
    assert.ok(types.has(exploit), 'missing exploit detection ' + exploit);
    const spread = cap.threats.filter(d => d.type === 'worm').map(d => d.src);
    for (const h of spreaders) { assert.ok(spread.includes(h), h + ' not flagged as spreading'); assert.equal(roleOf(cap, h), 'Worm-infected host'); }
    assert.ok(cap.threats.filter(d => d.type === 'worm').every(d => d.sev === 'critical'));
    assert.match(cap.flow.story, /A worm spread/);
  });
}

test('worm: EternalBlue details, DoublePulsar, patched host, no SMB brute force', async () => {
  const cap = await worm('smb_eternalblue_worm.pcap');
  const eb = cap.threats.filter(d => d.type === 'eternalblue');
  assert.equal(eb.length, 5);
  assert.equal(eb.filter(d => d.sev === 'critical').length, 4, 'four exploits succeeded');
  assert.ok(cap.threats.some(d => d.type === 'doublepulsar' && /load code on 10\.0\.0\.11/.test(d.title)));
  assert.equal(roleOf(cap, '10.0.0.21'), 'Victim', 'the patched host is not compromised');
  assert.equal(roleOf(cap, '10.0.0.11'), 'Compromised host');
  assert.ok(!cap.threats.some(d => d.type === 'bruteforce'), 'exploit sessions are not password guessing');
  const second = cap.threats.find(d => d.type === 'worm' && d.src === '10.0.0.20');
  assert.equal(second.worm.from, '10.0.0.10');
  assert.deepEqual([...second.worm.vics].sort(), ['10.0.0.12', '10.0.0.22']);
});

test('worm: WannaCry with no exploit in the capture is still flagged', async () => {
  const cap = await worm('wannacry_killswitch_scan.pcap');
  const ws = cap.threats.find(d => d.type === 'wormscan');
  assert.ok(ws && ws.dport === 445 && ws.count >= 200 && ws.sev === 'critical');
  const w = cap.threats.find(d => d.type === 'worm');
  assert.match(w.title, /WannaCry/);
  assert.equal(w.sev, 'critical');
});

const mal = async f => E.loadCapture(new Uint8Array(readFileSync(root + 'samples/malware/' + f)), f);
test('HTTP flood: HULK', async () => {
  const cap = await mal('http_flood_hulk.pcap');
  const d = cap.threats.find(x => x.type === 'httpflood');
  assert.ok(d && /HULK/.test(d.title) && d.count === 60 && d.stage === 'impact');
  assert.equal(roleOf(cap, '203.0.113.77'), 'Attacker');
});
test('RAT: XWorm command channel', async () => {
  const cap = await mal('rat_xworm_style.pcap');
  const d = cap.threats.find(x => x.type === 'xworm');
  assert.ok(d && d.sev === 'critical' && d.dport === 7000 && /update-node\.example\.test/.test(d.title));
  assert.equal(roleOf(cap, '10.50.0.23'), 'Compromised host');
  assert.equal(roleOf(cap, '198.51.100.60'), 'C2 server');
});
test('Stealer: EtherHiding, public-IP check and the C2', async () => {
  const cap = await mal('stealer_etherhiding.pcap');
  const types = new Set(cap.threats.map(x => x.type));
  for (const t of ['etherhiding', 'iplookup', 'c2conn']) assert.ok(types.has(t), 'missing ' + t);
  assert.ok(cap.threats.find(x => x.type === 'c2conn').title.includes('panel-77.example.test'));
  assert.equal(roleOf(cap, '198.51.100.88'), 'C2 server');
  assert.equal(roleOf(cap, '10.60.0.42'), 'Compromised host');
  const v = cap.threats.find(x => x.type === 'stealer');
  assert.ok(v && !v.sure && v.title.startsWith('Likely info-stealer'), 'EtherHiding plus its C2 is a likely stealer');
});

const stl = async f => E.loadCapture(new Uint8Array(readFileSync(root + 'samples/stealers/' + f)), f);
test('Stealer: Vidar/StealC check-in, decryption DLLs and the stolen zip', async () => {
  const cap = await stl('stealer_http_vidar_style.pcap');
  const by = t => cap.threats.filter(x => x.type === t);
  assert.equal(by('stealercheckin').length, 1);
  assert.equal(by('stealerdll')[0].count, 7);
  const loot = by('stealerloot')[0];
  assert.ok(loot && loot.sev === 'critical');
  for (const n of ['Passwords.txt', 'Cookies/Google Chrome_Default.txt', 'Wallets/MetaMask/000003.log']) assert.ok(loot.details.find(d => d[0] === 'Stolen files')[1].includes(n), 'missing ' + n);
  assert.equal(by('download').length, 0, 'the DLL downloads are folded into one detection');
  const v = by('stealer')[0];
  assert.ok(v.sure && v.stealer === 'StealC');
  const ks = new Set(v.chain.map(c => c.k));
  for (const k of ['cred', 'c2', 'exfil', 'disc']) assert.ok(ks.has(k), 'chain misses ' + k);
  assert.ok(v.chain.some(c => c.tech === 'T1539'), 'cookie theft');
  assert.equal(roleOf(cap, '198.51.100.140'), 'C2 server');
  assert.equal(roleOf(cap, '10.60.0.31'), 'Compromised host');
});
test('Stealer: Agent Tesla over email and FTP, RedLine over WCF', async () => {
  const mail = await stl('stealer_smtp_agenttesla.pcap');
  const m = mail.threats.find(x => x.type === 'stealermail');
  assert.ok(m && m.details.find(d => d[0] === 'Subject')[1] === 'PW_jsmith/DESKTOP-4FQ2K');
  assert.ok(mail.threats.some(x => x.type === 'stealer' && x.sure));
  const ftp = await stl('stealer_ftp_agenttesla.pcap');
  assert.ok(ftp.threats.some(x => x.type === 'stealerftp' && x.title.includes('PW_jsmith-DESKTOP-4FQ2K')));
  assert.ok(ftp.threats.some(x => x.type === 'stealer' && x.sure && x.chain.some(c => c.k === 'cred')));
  const rl = await stl('stealer_redline_wcf.pcap');
  const r = rl.threats.find(x => x.type === 'redline');
  assert.ok(r && r.sev === 'critical' && r.stealer === 'RedLine Stealer');
  assert.equal(roleOf(rl, '198.51.100.92'), 'C2 server');
  assert.ok(rl.threats.some(x => x.type === 'stealer' && x.sure), 'a confirmed RedLine channel is an infection');
});

test('worm: the ordinary samples raise no worm detections', async () => {
  const WT = new Set(['worm', 'eternalblue', 'doublepulsar', 'ms08067', 'dcomrpc', 'slammer', 'codered', 'nimda', 'iotbot', 'miraiscan', 'tftpexe', 'wormscan', 'killswitch', 'httpflood', 'xworm', 'rathb', 'etherhiding', 'c2conn', 'iplookup', 'stealer', 'stealercheckin', 'stealerloot', 'stealerdll', 'stealermail', 'stealerftp', 'stealerweb', 'redline']);
  for (const f of ['attack_scenario.pcap', 'artex_ai_attack.pcap']) {
    const cap = await E.loadCapture(new Uint8Array(readFileSync(root + 'samples/' + f)), f);
    assert.ok(!cap.threats.some(d => WT.has(d.type)), f);
  }
});
