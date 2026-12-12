#!/usr/bin/env node
/**
 * wifi-scan.js — zero-dependency Wi-Fi network scanner & channel analyzer.
 *
 * Scans nearby networks (SSID, BSSID, signal, channel, width, band, PHY, security),
 * shows your current connection, scores channels for congestion/interference,
 * and flags weak security (open / WEP / legacy WPA).
 *
 * Platforms: Windows (netsh), macOS (system_profiler), Linux (nmcli/iw).
 * No npm install required. No network or telemetry access — read-only.
 *
 * Usage:
 *   node wifi-scan.js [options]
 *
 * Options:
 *   --band <2.4|5|6>     only show networks on this band
 *   --min <n>            minimum signal (dBm if negative, else percent), e.g. --min -70 or --min 50
 *   --group <ssid|bssid> group per network (SSID) or per access point (BSSID). default: ssid
 *   --sort <signal|name|channel>   default: signal
 *   --all                 include hidden / very weak networks (default hides < -90 dBm)
 *   --json                machine-readable output (includes LAN scan)
 *   --watch [sec]         live rescan every N seconds (default 5). Ctrl+C to quit
 *   --no-color            disable ANSI colors
 *   -h, --help            show this help
 */

'use strict';

const { execFileSync, execFile } = require('child_process');
const { promisify } = require('util');
const os = require('os');
const execFileP = promisify(execFile);
const OUI = require('./oui-data.js');

const BAND_ALIAS = { '2': '2.4', '2.4': '2.4', '5': '5', '5.0': '5', '6': '6', '6.0': '6' };
function normBand(b) {
  if (b == null) return null;
  return BAND_ALIAS[String(b).toLowerCase().replace('ghz', '').trim()] || String(b);
}

// ---------------------------------------------------------------------------
// CLI args
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
const opt = {
  band: null,
  min: null,
  group: 'ssid',
  sort: 'signal',
  all: false,
  json: false,
  devices: false,
  watch: null,
  color: !args.includes('--no-color') && process.stdout.isTTY === true,
};

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '-h' || a === '--help') {
    console.log(require('fs').readFileSync(__filename, 'utf8').split('\n').slice(0, 28).join('\n'));
    process.exit(0);
  } else if (a === '--band') opt.band = normBand(args[++i]);
  else if (a === '--min') opt.min = parseFloat(args[++i]);
  else if (a === '--group') opt.group = args[++i];
  else if (a === '--sort') opt.sort = args[++i];
  else if (a === '--all') opt.all = true;
  else if (a === '--json') opt.json = true;
  else if (a === '--devices' || a === '-d') opt.devices = true;
  else if (a === '--watch' || a === '-w') {
    const nxt = args[i + 1];
    opt.watch = nxt != null && !isNaN(parseFloat(nxt)) ? parseFloat(args[++i]) : 5;
  }
  else if (a === '--no-color') opt.color = false;
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

const C = {
  reset: '\x1b[0m', dim: '\x1b[2m', bold: '\x1b[1m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', magenta: '\x1b[35m', blue: '\x1b[34m',
  cyanbold: '\x1b[1;36m', greenbold: '\x1b[1;32m',
};
const paint = (s, c) => (opt.color ? `${C[c]}${s}${C.reset}` : s);
const dim = (s) => (opt.color ? `${C.dim}${s}${C.reset}` : s);

function run(cmd, cmdArgs, opts = {}) {
  try {
    return execFileSync(cmd, cmdArgs, {
      encoding: 'utf8',
      timeout: 30000,
      stdio: ['ignore', 'pipe', 'pipe'],
      ...opts,
    });
  } catch (e) {
    return e.stdout ? String(e.stdout) : null;
  }
}

const pctToDbm = (p) => Math.round(-100 + (p / 100) * 60); // rough inverse of dbmToPct
const dbmToPct = (d) => {
  if (d == null || isNaN(d)) return null;
  const p = Math.round(((d + 100) / 60) * 100);
  return Math.max(0, Math.min(100, p));
};
const bars = (pct) => (pct == null ? 0 : pct >= 75 ? 4 : pct >= 50 ? 3 : pct >= 25 ? 2 : 1);
const barStr = (pct) => '▂▄▆█'.slice(0, Math.max(1, bars(pct))) + '░'.repeat(Math.max(0, 4 - bars(pct)));

const stripAnsi = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');
// padEnd that ignores ANSI escape sequences when measuring length
const pad = (s, w) => {
  const plain = stripAnsi(s);
  return plain.length >= w ? s : s + ' '.repeat(w - plain.length);
};
const clip = (s, w) => (stripAnsi(s).length > w ? stripAnsi(s).slice(0, w - 1) + '…' : s);

const sigColor = (pct) => (pct == null ? 'dim' : pct >= 75 ? 'green' : pct >= 50 ? 'yellow' : 'red');
const secColor = (sec) => {
  const s = (sec || '').toLowerCase();
  if (/wpa2|wpa3|owe|wpa2\/wpa3/.test(s)) return 'green';
  if (/wpa \(legacy\)|wep|open/.test(s)) return 'red';
  return 'dim';
};
const section = (icon, title, extra = '') =>
  `${paint(icon + ' ' + title, 'cyanbold')} ${dim(extra)}`;

function bandOf(channel, phy, explicit) {
  if (explicit) return normBand(explicit);
  if (phy && /be|11be/i.test(phy) && (!channel || channel > 14)) return '6';
  if (channel == null) return null;
  if (channel <= 14) return '2.4';
  if (channel <= 177) return '5';
  return '6';
}

function classifySecurity(auth, cipher, enc, securityRaw) {
  const s = `${auth || ''} ${cipher || ''} ${enc || ''} ${securityRaw || ''}`.toLowerCase();
  if (/wpa3|sae|owe|dpp/.test(s) && !/wpa2/.test(s)) return 'WPA3';
  if (/wpa3|sae/.test(s) && /wpa2/.test(s)) return 'WPA2/WPA3 (transition)';
  if (/wpa2|wpa-psk|psk2|wpa personal|wpa2 personal|wpa2 enterprise/.test(s)) return 'WPA2';
  if (/wpa|802\.1x|eap/.test(s) && !/wpa2|wpa3/.test(s)) return 'WPA (legacy)';
  if (/wep/.test(s)) return 'WEP';
  if (/open|none|no security|unsecured|öppen|ouvert|offen|abierto|aperto/.test(s)) return 'Open';
  if (/owe/.test(s)) return 'OWE (open, encrypted)';
  if (s.trim()) return securityRaw || auth || cipher || 'Unknown';
  return 'Unknown';
}

// ---------------------------------------------------------------------------
// Platform collectors — each returns { current, networks:[...] } normalized
// ---------------------------------------------------------------------------

function collectWindows() {
  const nets = [];
  const cur = { current: null, networks: nets };

  // --- current connection: netsh wlan show interfaces ---
  // Labels are localized, so classify key:value lines by value shape and by a
  // multilingual keyword table. Field order in netsh output is stable.
  const ifOut = run('netsh', ['wlan', 'show', 'interfaces']);
  if (ifOut) {
    const lines = ifOut.split(/\r?\n/);
    const pairs = [];
    for (const line of lines) {
      const m = line.match(/^\s*([^:]+?)\s*:\s*(.*)$/);
      if (m) pairs.push([m[1].trim(), m[2].trim()]);
      else if (line.trim() && !pairs.length) pairs.push(['__raw__', line.trim()]);
    }
    // Heuristic mapping: SSID is a bare text line; BSSID is a MAC; signal has %;
    // channel is a bare number; radio type contains 802.11; auth/cipher are the
    // two lines before Connection mode / after Radio type.
    let radioIdx = -1;
    pairs.forEach((p, i) => { if (/802\.11/.test(p[1])) radioIdx = i; });
    const afterRadio = pairs.slice(radioIdx + 1);
    const authCipher = afterRadio.filter(p => !/802\.11|%|^\d+$|Mbps|Mb\/s|packet|GHz/.test(p[1]));

    const get = (re) => { const p = pairs.find(x => re.test(x[0])); return p ? p[1] : null; };
    const ssidLine = pairs.find(p => /ssid/i.test(p[0]) && p[1] && !/bssid/i.test(p[0]));
    const ssid = ssidLine ? ssidLine[1] : null;
    const bssid = (get(/physical|bssid|mac/i) || '').match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/)?.[0] || null;
    const sigPct = (pairs.map(p => p[1]).find(v => /\d+%/.test(v)) || '').match(/(\d+)%/)?.[1];
    const chan = (pairs.map(p => p[1]).find(v => /^\s*\d{1,3}\s*$/.test(v)) || '').trim();
    const rates = pairs.map(p => p[1]).match(/\d+(\.\d+)?\s*(?:Mbps|Mb\/s)/gi) || [];
    const auth = authCipher[0] ? authCipher[0][1] : null;
    const cipher = authCipher[1] ? authCipher[1][1] : null;

    if (ssid || sigPct) {
      const signalPct = sigPct ? parseInt(sigPct, 10) : null;
      cur.current = {
        ssid: ssid || '(hidden)',
        bssid,
        signalPct,
        signalDbm: signalPct != null ? pctToDbm(signalPct) : null,
        channel: chan ? parseInt(chan, 10) : null,
        band: bandOf(chan ? parseInt(chan, 10) : null, null, null),
        width: null,
        phy: pairs.find(p => /802\.11/.test(p[1]))?.[1] || null,
        security: classifySecurity(auth, cipher),
        auth, cipher,
        linkSpeed: rates.length ? parseFloat(rates[rates.length - 1]) : null,
      };
    }
  }

  // --- scan list: netsh wlan show networks mode=bssid ---
  const scanOut = run('netsh', ['wlan', 'show', 'networks', 'mode=bssid']);
  if (scanOut) {
    // Each block = one BSSID, separated by blank lines.
    for (const block of scanOut.split(/\r?\n\s*\r?\n/)) {
      const lines = block.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      const kv = [];
      for (const line of lines) {
        const m = line.match(/^([^:]+?)\s*:\s*(.*)$/);
        if (m) kv.push([m[1].trim(), m[2].trim()]);
      }
      const vals = kv.map(p => p[1]);
      const mac = vals.map(v => (v.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/) || [])[0]).find(Boolean) || null;
      const sigPct = (vals.find(v => /\d+%/.test(v)) || '').match(/(\d+)%/)?.[1];
      const chan = (vals.find(v => /^\d{1,3}$/.test(v)) || '');
      const ssidPairs = kv.filter(p => /ssid/i.test(p[0]));
      const ssid = ssidPairs.length ? ssidPairs[ssidPairs.length - 1][1] : null;
      const phy = vals.find(v => /802\.11/.test(v)) || null;
      // auth/cipher: the two non-numeric, non-802.11, non-% values after the SSID lines
      const skip = new Set([mac, ...(sigPct != null ? [vals.find(v => /\d+%/.test(v))] : []), chan, phy,
        ...ssidPairs.map(p => p[1]), ...vals.filter(v => /^(infrastructure|ad-?hoc|mesh)/i.test(v))]);
      const authCipher = kv.map(p => p[1]).filter(v =>
        v && !skip.has(v) && !/802\.11|%|^\d+$|GHz|Mb|basic|other rates|network type/i.test(v)
        && !/^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$/.test(v));
      nets.push({
        ssid: ssid || '(hidden)',
        bssid: mac,
        signalPct: sigPct ? parseInt(sigPct, 10) : null,
        signalDbm: sigPct != null ? pctToDbm(parseInt(sigPct, 10)) : null,
        channel: chan ? parseInt(chan, 10) : null,
        width: null,
        band: bandOf(chan ? parseInt(chan, 10) : null, null, null),
        phy,
        security: classifySecurity(authCipher[0], authCipher[1], null, authCipher.slice(2).join(' ')),
        auth: authCipher[0] || null,
        cipher: authCipher[1] || null,
        linkSpeed: null,
      });
    }
  }
  return cur;
}

function collectMac() {
  const nets = [];
  const cur = { current: null, networks: nets };

  // Current + scan in one shot: system_profiler SPAirPortDataType
  const out = run('system_profiler', ['SPAirPortDataType']);
  if (!out) return cur;

  // Split into "Current Network Information" and "Other Local Wi-Fi Networks"
  const sections = out.split(/Other Local Wi-Fi Networks:/);
  const curSection = sections[0];
  const otherSection = sections[1] || '';

  const parseNetBlock = (block, isCurrent) => {
    const get = (re) => (block.match(re) || [])[1] || null;
    const nameMatch = block.match(/^\s{12,}([^:\n][^:\n]*?):\s*$/m) || block.match(/^\s+(.+?):\s*$/m);
    const name = nameMatch ? nameMatch[1].trim() : null;
    const phy = get(/PHY Mode:\s*(.+)/);
    const chanMatch = block.match(/Channel:\s*(\d+)\s*(?:\(([^)]+)\))?/);
    const channel = chanMatch ? parseInt(chanMatch[1], 10) : null;
    const paren = chanMatch ? chanMatch[2] : null;
    const widthM = paren ? paren.match(/(\d+)\s*MHz/) : null;
    const width = widthM ? parseInt(widthM[1], 10) : null;
    const bandMatch = paren ? paren.match(/(\d(?:\.\d)?)\s*GHz/) : null;
    const band = bandOf(channel, phy, bandMatch ? `${bandMatch[1]}GHz` : null);
    const sigLine = get(/Signal \/ Noise:\s*(-?\d+)\s*dBm\s*\/\s*(-?\d+)/);
    const sigDbm = sigLine ? parseInt(sigLine, 10) : null;
    const security = get(/Security:\s*(.+)/);
    const txRate = get(/Transmit Rate:\s*(\d+)/);
    return {
      ssid: name === '<redacted>' ? '(redacted)' : (name || '(unknown)'),
      bssid: null,
      signalDbm: sigDbm,
      signalPct: sigDbm != null ? dbmToPct(sigDbm) : null,
      channel,
      width,
      band,
      phy,
      security: classifySecurity(null, null, null, security),
      auth: null, cipher: null,
      linkSpeed: txRate ? parseInt(txRate, 10) : null,
      _isCurrent: isCurrent,
    };
  };

  // current network block sits under "Current Network Information:"
  const curIdx = curSection.indexOf('Current Network Information:');
  if (curIdx >= 0) {
    const curBlock = curSection.slice(curIdx);
    cur.current = parseNetBlock(curBlock, true);
    cur.current.ssid = cur.current.ssid === '(hidden)' ? '(hidden)' : cur.current.ssid;
  }

  // each "Other Local Wi-Fi Networks" entry is an indented "name:" header line
  // followed by indented field lines. Header = 12+ spaces, text, colon, EOL.
  const headerRe = /^\s{12,}(\S[^:\n]*):[ \t]*$/gm;
  const headers = [];
  let hm;
  while ((hm = headerRe.exec(otherSection)) !== null) {
    headers.push({ name: hm[1].trim(), start: hm.index, end: headerRe.lastIndex });
  }
  headers.forEach((h, i) => {
    const block = otherSection.slice(h.start, i + 1 < headers.length ? headers[i + 1].start : otherSection.length);
    if (!/PHY Mode:|Channel:|Security:/.test(block)) return;
    const n = parseNetBlock(block, false);
    if (n.channel != null) nets.push(n);
  });
  return cur;
}

function collectLinux() {
  const nets = [];
  const cur = { current: null, networks: nets };

  const list = run('nmcli', ['-t', '-f', 'SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY', 'device', 'wifi', 'list', '--rescan', 'yes']);
  // Fallback if SECURITY field unsupported: retry minimal
  const raw = list || run('nmcli', ['-t', '-f', 'SSID,BSSID,CHAN,FREQ,RATE,SIGNAL', 'device', 'wifi', 'list']);
  if (raw) {
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      const f = line.split(':');
      // nmcli -t escapes ':' as '\:'
      const unesc = f.map(s => s.replace(/\\:/g, ':'));
      const [ssid, bssid, chan, freq, rate, signal, security] = unesc;
      const channel = chan ? parseInt(chan, 10) : null;
      const freqMhz = freq ? parseInt(freq, 10) : null;
      const band = freqMhz ? (freqMhz > 6000 ? '6' : freqMhz > 3000 ? '5' : '2.4')
        : bandOf(channel, null, null);
      const sigPct = signal ? parseInt(signal, 10) : null;
      nets.push({
        ssid: ssid || '(hidden)', bssid: bssid || null,
        signalPct: sigPct, signalDbm: sigPct != null ? pctToDbm(sigPct) : null,
        channel, width: null, band,
        phy: null,
        security: classifySecurity(null, null, null, security),
        auth: security || null, cipher: null,
        linkSpeed: rate ? parseInt(rate, 10) : null,
      });
    }
  }

  const dev = run('nmcli', ['-t', '-f', 'GENERAL.DEVICE,GENERAL.CONNECTION', 'device', 'status']);
  if (dev) {
    const devLine = dev.split('\n').find(l => /wifi|wireless/i.test(l));
    if (devLine) {
      const devName = devLine.split(':')[0];
      const info = run('nmcli', ['-t', '-f', 'GENERAL.SSID,WIFI-PROPERTIES.WEP,WIFI-PROPERTIES.WPA-FLAGS,WIFI-PROPERTIES.WPA2-FLAGS,WIFI-PROPERTIES.RSN-FLAGS,IP4.GATEWAY', 'device', 'show', devName]);
      // Simpler: query active connection details
      const conn = run('nmcli', ['-t', '-f', '802-11-wireless.ssid,802-11-wireless.bssid,802-11-wireless.channel,802-11-wireless.band,802-11-wireless.security.key-mgmt,802-11-wireless.rate', 'connection', 'show', '--active']);
      if (conn) {
        const l = conn.split('\n').find(x => x.trim());
        if (l) {
          const f = l.split(':').map(s => s.replace(/\\:/g, ':'));
          const [ssid, bssid, channel, band, keyMgmt, rate] = f;
          // signal for current: nmcli device wifi list gives per-BSSID signal
          const match = nets.find(n => n.bssid && n.bssid === bssid);
          cur.current = {
            ssid: ssid || '(unknown)', bssid: bssid || null,
            signalPct: match ? match.signalPct : null,
            signalDbm: match ? match.signalDbm : null,
            channel: channel ? parseInt(channel, 10) : null,
            width: null,
            band: (band || '').toLowerCase().includes('5') ? '5' : '2.4',
            phy: null,
            security: classifySecurity(null, null, null, keyMgmt),
            auth: keyMgmt || null, cipher: null,
            linkSpeed: rate ? parseInt(rate, 10) : null,
          };
        }
      }
    }
  }
  return cur;
}

// ---------------------------------------------------------------------------
// Channel analysis
// ---------------------------------------------------------------------------

// 2.4 GHz: 20 MHz channels occupy +/- 4 (ch1: 1-5 overlap region etc.)
const CH24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
function ch24Overlap(a, b, wa = 20, wb = 20) {
  // crude: wider channels spread further
  const spread = (w) => (w >= 40 ? 8 : 4);
  return Math.abs(a - b) <= Math.max(spread(wa), spread(wb));
}

// 5 GHz: treat each 20 MHz primary; 40/80/160 occupy neighbouring primaries.
const CH5_VALID = new Set();
for (let c = 36; c <= 177; c++) {
  // valid 20MHz primaries in common regdomains
  if ([36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165,169,173,177].includes(c)) CH5_VALID.add(c);
}
const ch5Overlap = (a, b, wa = 20, wb = 20) => {
  if (a === b) return true;
  // same 80MHz segment => primaries within same group of 4 (for UNII-1/2A contiguous numbering is irregular; approximate by index distance)
  const span = (w) => (w >= 160 ? 8 : w >= 80 ? 4 : w >= 40 ? 2 : 1);
  const list = [...CH5_VALID].sort((x, y) => x - y);
  const ia = list.indexOf(a), ib = list.indexOf(b);
  if (ia < 0 || ib < 0) return false;
  return Math.abs(ia - ib) < Math.max(span(wa), span(wb));
};

function interferenceScore(nets, channel, band, width) {
  // weighted sum: stronger signals interfere more
  let score = 0;
  const details = [];
  for (const n of nets) {
    if (!n.channel || n.band !== band) continue;
    const overlap = band === '2.4' ? ch24Overlap(channel, n.channel, width, n.width)
      : band === '5' ? ch5Overlap(channel, n.channel, width, n.width)
      : channel === n.channel; // 6 GHz: only exact channel overlap counts (punctured/16MHz rules aside)
    if (!overlap) continue;
    const w = n.signalPct != null ? n.signalPct / 100 : (n.signalDbm != null ? dbmToPct(n.signalDbm) / 100 : 0.3);
    score += w;
    details.push(n);
  }
  return { score: Math.round(score * 100) / 100, interferers: details };
}

function analyzeChannels(nets) {
  const result = {};
  for (const band of ['2.4', '5', '6']) {
    const bandNets = nets.filter(n => n.band === band);
    if (!bandNets.length) { result[band] = null; continue; }
    const candidates = band === '2.4' ? CH24 : band === '5' ? [...CH5_VALID] : [...new Set(bandNets.map(n => n.channel).concat([1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125, 129, 133, 137, 141, 145, 149, 153, 157, 161, 165, 169, 173, 177, 181, 185, 189, 193, 197, 201, 205, 209, 213, 217, 221, 225, 229, 233]))];
    const scored = candidates.map(ch => {
      const { score, interferers } = interferenceScore(nets, ch, band, 20);
      return { channel: ch, score, count: interferers.length };
    }).sort((a, b) => a.score - b.score || a.channel - b.channel);
    result[band] = {
      best: scored.slice(0, 5),
      worst: scored.slice(-3).reverse(),
      congestion: {}, // filled per-channel below for observed channels
      all: scored.slice().sort((a, b) => a.channel - b.channel),
    };
    // congestion on channels actually in use
    const used = [...new Set(bandNets.map(n => n.channel).filter(Boolean))];
    result[band].congestion = used.map(ch => {
      const { score, interferers } = interferenceScore(nets, ch, band, 20);
      return { channel: ch, score, networks: interferers.length };
    }).sort((a, b) => b.score - a.score);
  }
  return result;
}

// ---------------------------------------------------------------------------
// Filtering, grouping, sorting, rendering
// ---------------------------------------------------------------------------

function passesFilters(n) {
  if (opt.band && n.band !== opt.band) return false;
  if (!opt.all && n.signalDbm != null && n.signalDbm < -90) return false;
  if (opt.min != null) {
    if (opt.min < 0) { if (n.signalDbm == null || n.signalDbm < opt.min) return false; }
    else { if (n.signalPct == null || n.signalPct < opt.min) return false; }
  }
  return true;
}

function groupNets(nets) {
  if (opt.group === 'bssid') {
    const map = new Map();
    for (const n of nets) {
      const key = n.bssid || `${n.ssid}|${n.channel}|${n.band}`;
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(n);
    }
    return [...map.values()];
  }
  // per SSID: merge BSSIDs, keep strongest as representative, list AP count.
  // Hidden/unknown SSIDs can't be correlated — treat each AP as its own group.
  const map = new Map();
  for (const n of nets) {
    const hidden = !n.ssid || ['(hidden)', '(unknown)', '(redacted)'].includes(n.ssid);
    const key = hidden ? `__ap_${n._id}` : n.ssid;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(n);
  }
  return [...map.values()];
}

function repOf(group) {
  // strongest AP represents the group
  return group.slice().sort((a, b) => (b.signalPct ?? -1) - (a.signalPct ?? -1))[0];
}

function sortGroups(groups) {
  const r = (g) => repOf(g);
  if (opt.sort === 'name') return groups.sort((a, b) => r(a).ssid.localeCompare(r(b).ssid));
  if (opt.sort === 'channel') return groups.sort((a, b) => (r(a).channel ?? 999) - (r(b).channel ?? 999) || r(a).ssid.localeCompare(r(b).ssid));
  return groups.sort((a, b) => (r(b).signalPct ?? -1) - (r(a).signalPct ?? -1));
}

function securityFlag(sec) {
  const s = (sec || '').toLowerCase();
  if (/open|wep|wpa \(legacy\)|wpa$|wpa[^23]/.test(s) && !/wpa2|wpa3|owe/.test(s)) return 'weak';
  if (/wep/.test(s)) return 'weak';
  if (/wpa \(legacy\)/.test(s)) return 'weak';
  if (/open/.test(s) && !/owe/.test(s)) return 'weak';
  return null;
}

// ---------------------------------------------------------------------------
// LAN device discovery (used by --devices)
// ---------------------------------------------------------------------------

function defaultRoute() {
  if (os.platform() === 'win32') {
    const out = run('route', ['print', '-4']) || '';
    for (const line of out.split(/\r?\n/)) {
      const ips = line.match(/\d+\.\d+\.\d+\.\d+/g) || [];
      const real = ips.filter(ip => !/^0\.0\.0\.0$/.test(ip));
      if (/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+\d/.test(line) && real.length >= 1) {
        return { gateway: real[0], iface: null };
      }
    }
    return null;
  }
  const out = run('route', ['-n', 'get', 'default']);
  if (!out) return null;
  const gateway = (out.match(/gateway:\s*([\d.]+)/) || [])[1];
  const iface = (out.match(/interface:\s*(\S+)/) || [])[1];
  return gateway ? { gateway, iface } : null;
}

const ipToInt = (ip) => ip.split('.').reduce((a, o) => (a << 8) + parseInt(o, 10), 0) >>> 0;
const intToIp = (n) => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');

function localAddress(iface, gateway) {
  // returns { ip, network, broadcast, prefix } or null
  const win = os.platform() === 'win32';
  let ip = null, mask = null, prefix = null;
  if (win) {
    const out = run('ipconfig') || '';
    // every "IPv4 Address" ... "Subnet Mask" pair; prefer the one covering the gateway
    const pairs = [...out.matchAll(/IPv4[^\n]*?:\s*(\d+\.\d+\.\d+\.\d+)[\s\S]{0,300}?Subnet Mask[^\n]*?:\s*(\d+\.\d+\.\d+\.\d+)/gi)];
    for (const m of pairs) {
      const cand = { ip: m[1], mask: m[2] };
      const bits = ipToInt(cand.mask).toString(2).split('').filter(b => b === '1').length;
      if (gateway && bits > 0 && bits <= 32) {
        const net = (x) => (ipToInt(x) & (0xffffffff << (32 - bits) >>> 0)) >>> 0;
        if (net(cand.ip) === net(gateway)) { ip = cand.ip; mask = cand.mask; break; }
      }
      if (!ip) { ip = cand.ip; mask = cand.mask; }
    }
  } else if (iface) {
    const out = run('ip', ['-4', '-o', 'addr', 'show', 'dev', iface]) || run('ifconfig', [iface]) || '';
    const cidr = out.match(/(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
    const ifc = out.match(/inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)/);
    if (cidr) { ip = cidr[1]; prefix = parseInt(cidr[2], 10); }
    if (ifc) {
      ip = ip || ifc[1];
      const hm = parseInt(ifc[2], 16);
      mask = [24, 16, 8, 0].map(s => (hm >>> s) & 255).join('.');
    }
    if (!ip) {
      const gi = run('ipconfig', ['getifaddr', iface]);
      if (gi) ip = gi.trim();
    }
  }
  if (!ip) return null;
  if (prefix == null) {
    prefix = 24;
    if (mask) {
      const bits = ipToInt(mask).toString(2).split('').filter(b => b === '1').length;
      if (bits > 0 && bits <= 32) prefix = bits;
    }
  }
  const n = ipToInt(ip) & (0xffffffff << (32 - prefix) >>> 0);
  const b = n | (~(0xffffffff << (32 - prefix) >>> 0) >>> 0);
  return { ip, network: intToIp(n), broadcast: intToIp(b), prefix };
}

async function pingOne(ip) {
  const args = os.platform() === 'win32'
    ? ['-n', '1', '-w', '400', ip]
    : ['-c', '1', '-W', '400', ip];
  try { await execFileP('ping', args, { timeout: 1500 }); } catch (e) { /* unreachable still ARPs */ }
}

async function pingSweep(local) {
  if (!local) return;
  const size = local.broadcast !== local.network
    ? (ipToInt(local.broadcast) - ipToInt(local.network) - 1)
    : 254;
  const hosts = [];
  for (let i = 1; i <= Math.min(size, 1022); i++) {
    hosts.push(intToIp((ipToInt(local.network) + i) >>> 0));
  }
  const CONC = 64;
  for (let i = 0; i < hosts.length; i += CONC) {
    await Promise.all(hosts.slice(i, i + CONC).map(pingOne));
  }
}

function readArpTable() {
  const out = run('arp', os.platform() === 'win32' ? ['-a'] : ['-an']) || run('arp', ['-a']) || '';
  const res = new Map();
  for (const line of out.split(/\r?\n/)) {
    if (/incomplete/i.test(line)) continue;
    const ip = (line.match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/) || [])[1];
    const mac = (line.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/) || [])[0];
    if (!ip || !mac) continue;
    const m = mac.toLowerCase().replace(/[:-]/g, '');
    const first = parseInt(m.slice(0, 2), 16);
    if ((first & 1) || m === 'ffffffffffff') continue; // multicast
    if (/^224\.|^239\.|^255\.|^0\.0\.0\.0$/.test(ip)) continue;
    res.set(ip, m);
  }
  return res;
}

function ouiVendor(mac) {
  const key = mac.replace(/[:-]/g, '').slice(0, 6);
  const first = parseInt(key.slice(0, 2), 16);
  if (first & 2) return '(private/random MAC)';
  return OUI[key] || 'unknown';
}

async function gatewayLatency(gateway) {
  const win = os.platform() === 'win32';
  const args = win ? ['-n', '10', '-w', '1000', gateway] : ['-c', '10', '-i', '0.2', gateway];
  try {
    const { stdout } = await execFileP('ping', args, { timeout: 20000 });
    const loss = parseFloat((stdout.match(/(\d+(?:\.\d+)?)\s*%\s*(?:packet\s*)?loss/i) || [])[1]);
    if (win) {
      const nums = [...stdout.matchAll(/(\d+(?:\.\d+)?)\s*ms/g)].map(m => parseFloat(m[1]));
      if (nums.length >= 3) {
        const tail = nums.slice(-3);
        return { min: Math.min(...tail), max: Math.max(...tail), avg: tail.reduce((a, b) => a + b) / tail.length, loss };
      }
      return null;
    }
    const m = stdout.match(/min\/avg\/max\/stddev\s*=\s*([\d.]+)\/([\d.]+)\/([\d.]+)/);
    if (m) return { min: +m[1], avg: +m[2], max: +m[3], loss };
  } catch (e) { /* ping failed */ }
  return null;
}

async function lanScan() {
  const route = defaultRoute();
  if (!route) return null;
  const local = localAddress(route.iface, route.gateway);
  await pingSweep(local);
  const arp = readArpTable();
  const devices = [...arp.entries()]
    .filter(([ip]) => !local || ipToInt(ip) >= ipToInt(local.network) && ipToInt(ip) <= ipToInt(local.broadcast))
    .map(([ip, mac]) => ({
      ip, mac,
      vendor: ouiVendor(mac),
      role: ip === route.gateway ? 'router' : (local && ip === local.ip ? 'this device' : ''),
    }))
    .sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));
  const latency = await gatewayLatency(route.gateway);
  return { ...route, localIp: local ? local.ip : null, prefix: local ? local.prefix : null, devices, latency };
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

function fmtSignalCell(n) {
  const pct = n.signalPct ?? (n.signalDbm != null ? dbmToPct(n.signalDbm) : null);
  const parts = [];
  if (pct != null) parts.push(paint(`${barStr(pct)} ${pct}%`, sigColor(pct)));
  if (n.signalDbm != null) parts.push(dim(`${n.signalDbm} dBm`));
  return parts.join('  ') || dim('—');
}

function channelMap(a, recCh) {
  const keep = new Set([...a.best.slice(0, 4).map(b => b.channel), recCh]);
  const pts = (a.all || []).filter(p => p.score > 0 || keep.has(p.channel))
    .sort((x, y) => x.channel - y.channel);
  if (pts.length < 2) return;
  const max = Math.max(...pts.map(p => p.score), 0.0001);
  const heat = '▁▂▃▄▅▆▇█';
  const nums = pts.map(p => pad(p.channel === recCh ? paint(String(p.channel), 'greenbold') : String(p.channel), 4)).join('').replace(/ +$/, '');
  const bars = pts.map(p => {
    if (p.score <= 0) return pad(dim('·'), 4);
    const idx = Math.min(7, Math.max(1, Math.round((p.score / max) * 7)));
    const r = p.score / max;
    const col = r > 0.66 ? 'red' : r > 0.33 ? 'yellow' : 'green';
    return pad(paint(heat[idx], col), 4);
  }).join('').replace(/ +$/, '');
  console.log(`    ${dim('map ')}${nums}`);
  console.log(`    ${dim('    ')}${bars}`);
}

function kv(label, value, color) {
  return `  ${dim(pad(label, 12))}${color ? paint(value, color) : value}`;
}

function render(nets, current, analysis, lan) {
  const W = Math.min(process.stdout.columns || 100, 104);
  const route = defaultRoute();
  const tunnel = route && route.iface && /^(utun|tun|tap|ppp|ipsec|wg)/.test(route.iface);
  const rule = (ch = '─') => dim(ch.repeat(W));
  const filtered = nets.filter(passesFilters);
  const groups = sortGroups(groupNets(filtered));
  const weak = nets.filter(n => securityFlag(n.security));

  // ---- banner ----
  console.log('');
  console.log(paint('╔' + '═'.repeat(W - 2) + '╗', 'cyan'));
  const bLeft = '  📡 Wi-Fi Survey';
  const bRight = new Date().toLocaleString();
  const bGap = Math.max(1, W - stripAnsi(bLeft).length - stripAnsi(bRight).length - 3);
  console.log(paint('║', 'cyan') + paint(bLeft, 'bold') + ' '.repeat(bGap) + dim(bRight) + ' ' + paint('║', 'cyan'));
  console.log(paint('╚' + '═'.repeat(W - 2) + '╝', 'cyan'));
  console.log('');

  // ---- current connection ----
  console.log(section('🔌', 'CURRENT CONNECTION', current ? '' : dim('none detected')));
  if (current) {
    const c = current;
    const pct = c.signalPct ?? (c.signalDbm != null ? dbmToPct(c.signalDbm) : null);
    console.log(kv('Network', paint(c.ssid || '(unknown)', 'bold') + (c.bssid ? dim('  ' + c.bssid) : '')));
    console.log(kv('Signal', pct != null ? paint(`${barStr(pct)} ${pct}%`, sigColor(pct)) + '  ' + dim(`${c.signalDbm ?? '—'} dBm`) : '—'));
    console.log(kv('Channel', c.channel != null
      ? `${c.channel} · ${c.band || '?'} GHz${c.width ? ` · ${c.width} MHz` : ''}` : '—'));
    console.log(kv('Security', c.security ? paint(c.security, secColor(c.security)) : '—'));
    if (c.linkSpeed) console.log(kv('Link speed', `${c.linkSpeed} Mb/s`));
    if (c.phy) console.log(kv('PHY', String(c.phy).replace('802.11', '')));
  }
  if (route) {
    console.log(kv('Gateway', `${route.gateway} · ${route.iface || 'eth'}` +
      (tunnel ? paint('  ⚠ VPN/tunnel — all traffic routed through it', 'yellow') : '')));
  }
  console.log('');

  // ---- networks table ----
  console.log(section('📡', 'NEARBY NETWORKS',
    dim(`${groups.length} network${groups.length === 1 ? '' : 's'} · ${filtered.length} APs`)));
  console.log('');

  const cols = [
    { h: 'SSID', w: 22, get: r => clip(r.ssid || '(hidden)', 21), color: r => {
      if (['(hidden)', '(unknown)', '(redacted)'].includes(r.ssid)) return 'dim';
      if (current && r.ssid === current.ssid) return 'greenbold';
      return null;
    } },
    { h: 'AP / BSSID', w: 18, get: (r, g) => clip(r.bssid || (g.length > 1 ? `×${g.length} APs` : '—'), 17) },
    { h: 'SIGNAL', w: 24, get: fmtSignalCell },
    { h: 'CH', w: 4, get: r => (r.channel ?? '').toString() },
    { h: 'BW', w: 5, get: r => (r.width ? `${r.width}` : '') },
    { h: 'BAND', w: 6, get: r => r.band || '' },
    { h: 'PHY', w: 13, get: r => clip((r.phy || '').replace('802.11', ''), 12) },
    { h: 'SECURITY', w: 20, get: r => clip(r.security || '—', 19), color: r => secColor(r.security) },
  ];
  const renderRow = (cells) => cells.map((cell, i) => {
    const c = cols[i];
    const col = c.color ? c.color(cell._r || {}) : null;
    return pad(col ? paint(cell.text, col) : cell.text, c.w);
  }).join('  ');

  console.log(dim(cols.map(c => pad(c.h, c.w)).join('  ')));
  console.log(dim('─'.repeat(cols.reduce((a, c) => a + c.w + 2, -2))));
  for (const g of groups) {
    const r = repOf(g);
    const weakFlag = securityFlag(r.security) === 'weak';
    const cells = cols.map(c => ({ text: c.get(r, g), _r: r }));
    let line = renderRow(cells);
    if (weakFlag) line += paint('  ⚠', 'yellow');
    console.log(line);
  }
  console.log(dim('  ' + '▂▄▆█ signal quality (weak → strong)   ⚠ weak security (open / WEP / WPA)'));
  console.log('');

  // ---- channel analyzer ----
  console.log(section('📊', 'CHANNEL ANALYZER', dim('interference score — lower is better')));
  console.log('');
  for (const band of ['2.4', '5', '6']) {
    const a = analysis[band];
    if (!a) continue;
    console.log(`  ${paint(band + ' GHz', 'bold')}`);
    const best = a.best.slice(0, 3).map(b => `${b.channel} (${b.score})`).join(', ');
    console.log(`    ${dim(pad('Best', 12))}${best}`);
    if (a.congestion.length) {
      const top = a.congestion.slice(0, 3).map(c => `ch${c.channel}: ${c.score} (${c.networks} net${c.networks === 1 ? '' : 's'})`).join(', ');
      console.log(`    ${dim(pad('Congested', 12))}${top}`);
    }
    let recCh, recLabel, dfs = false;
    if (band === '2.4') {
      recCh = (a.best.find(b => [1, 6, 11].includes(b.channel)) || a.best[0]).channel;
      recLabel = 'channel ' + recCh;
    } else {
      recCh = a.best[0].channel;
      recLabel = 'channel ' + recCh + ' (20 MHz)';
      dfs = (recCh >= 52 && recCh <= 64) || (recCh >= 100 && recCh <= 140);
    }
    console.log(`    ${dim(pad('→ Recommended', 14))}${paint(recLabel, 'green')}${dfs ? dim(' · DFS — radar can force a change') : ''}`);
    channelMap(a, recCh);
  }
  console.log(dim('    map: ▁▂▃▄▅▆▇█ interference · green number = recommended · · = clear'));
  console.log('');

  // ---- your channel ----
  if (current && current.channel != null && current.band) {
    const mine = interferenceScore(nets, current.channel, current.band, current.width || 20);
    const others = mine.interferers.filter(n => n.bssid !== current.bssid && n.ssid !== current.ssid);
    if (others.length) {
      console.log(paint(`  ⚠ Your channel (${current.channel} · ${current.band} GHz) has ${others.length} overlapping network(s):`, 'yellow'));
      for (const n of others.slice(0, 8)) {
        console.log(`    ${dim('·')} ${n.ssid} — ch${n.channel}, ${fmtSignalCell(n)}`);
      }
      console.log('');
    }
  }

  // ---- security ----
  if (weak.length) {
    const byType = {};
    for (const n of weak) byType[n.security] = (byType[n.security] || 0) + 1;
    console.log(section('🔐', 'SECURITY WARNINGS', dim(`${weak.length} network${weak.length === 1 ? '' : 's'} with weak security`)));
    for (const [sec, cnt] of Object.entries(byType)) {
      console.log(`    ${paint(sec, secColor(sec))}: ${cnt}`);
    }
    console.log(dim('    Open / WEP / legacy-WPA networks are trivial to intercept.'));
  } else {
    console.log(section('🔐', 'SECURITY', paint('all networks use modern security', 'green')));
  }
  console.log('');

  // ---- LAN devices ----
  if (lan && lan.devices && lan.devices.length) {
    console.log(section('🏠', 'LAN DEVICES', dim(`${lan.devices.length} hosts${lan.localIp ? ` · you are ${lan.localIp}${lan.prefix ? '/' + lan.prefix : ''}` : ''}`)));
    console.log('');
    const dcols = [
      { h: 'IP', w: 16 }, { h: 'MAC', w: 19 }, { h: 'VENDOR', w: 30 }, { h: 'ROLE', w: 24 },
    ];
    console.log(dim(dcols.map(c => pad(c.h, c.w)).join('  ')));
    console.log(dim('─'.repeat(dcols.reduce((a, c) => a + c.w + 2, -2))));
    for (const d of lan.devices) {
      const mac = d.mac.replace(/(..)(?=.)/g, '$1:');
      const vendor = clip(d.vendor, 29);
      const role = d.role === 'router' ? paint('router', 'cyan')
        : d.role === 'this device' ? paint('this device', 'green') : '';
      console.log([
        pad(d.ip, dcols[0].w),
        pad(mac, dcols[1].w),
        pad(vendor === '(private/random MAC)' ? dim(vendor) : vendor, dcols[2].w),
        pad(role, dcols[3].w),
      ].join('  '));
    }
    if (lan.latency) {
      console.log(dim(`  Gateway latency ${lan.latency.min}/${lan.latency.avg.toFixed(1)}/${lan.latency.max} ms (min/avg/max)` +
        (lan.latency.loss != null ? ` · ${lan.latency.loss}% loss` : '') +
        ' · wired vs wireless not distinguishable via ARP'));
    }
    console.log('');
  }

  // ---- summary ----
  const byBand = {};
  for (const n of nets) byBand[n.band] = (byBand[n.band] || 0) + 1;
  const strongest = nets.reduce((a, b) => ((b.signalPct ?? -1) > (a?.signalPct ?? -1) ? b : a), null);
  const rec24 = analysis['2.4']?.best.filter(b => [1, 6, 11].includes(b.channel))[0];
  const rec5 = analysis['5']?.best[0];
  console.log(rule());
  console.log(dim('  SUMMARY'));
  const bandOrder = { '2.4': 0, '5': 1, '6': 2 };
  const bandSummary = Object.entries(byBand).sort((a, b) => (bandOrder[a[0]] ?? 9) - (bandOrder[b[0]] ?? 9)).map(([b, c]) => `${b} GHz: ${c}`).join(' · ');
  console.log(`    ${dim(pad('Access points', 16))}${nets.length}  (${bandSummary || 'none'})`);
  if (strongest) console.log(`    ${dim(pad('Strongest signal', 17))}${paint(fmtSignalCell(strongest).replace(/\x1b\[[0-9;]*m/g, ''), sigColor(strongest.signalPct))}`);
  if (rec24) console.log(`    ${dim(pad('Best 2.4 GHz ch', 16))}${paint(String(rec24.channel), 'green')}`);
  if (rec5) console.log(`    ${dim(pad('Best 5 GHz ch', 16))}${paint(String(rec5.channel), 'green')}${(rec5.channel >= 52 && rec5.channel <= 64) || (rec5.channel >= 100 && rec5.channel <= 140) ? dim(' (DFS)') : ''}`);
  console.log(`    ${dim(pad('Weak security', 16))}${weak.length ? paint(String(weak.length), 'red') : paint('0', 'green')}`);
  console.log('');
  console.log(dim(`  ${nets.length} APs scanned · ${new Date().toLocaleString()} · read-only, nothing sent` +
    (opt.watch != null ? ` · rescanning every ${opt.watch}s (Ctrl+C to quit)` : '')));
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

function collectAll() {
  const platform = os.platform();
  let data;
  if (platform === 'win32') data = collectWindows();
  else if (platform === 'darwin') data = collectMac();
  else data = collectLinux();

  // de-dupe exact duplicate BSSIDs (scan rescan can repeat)
  const seen = new Set();
  data.networks = data.networks.filter(n => {
    const k = n.bssid || `${n.ssid}|${n.channel}|${n.band}|${n.signalPct}|${n.phy}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  data.networks.forEach((n, i) => { n._id = i; });

  return { platform, data, analysis: analyzeChannels(data.networks) };
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function main() {
  if (opt.json) {
    const lan = await lanScan();
    const { platform, data, analysis } = collectAll();
    console.log(JSON.stringify({
      platform,
      current: data.current,
      networks: data.networks.filter(passesFilters),
      analysis,
      lan,
      scannedAt: new Date().toISOString(),
    }, null, 2));
    return;
  }

  let lanCache = null;
  for (;;) {
    if (opt.watch != null) process.stdout.write('\x1b[2J\x1b[H');
    // full subnet sweep is slow — in watch mode run it once, refresh Wi-Fi each cycle
    const lan = (opt.watch != null && lanCache) ? lanCache : await lanScan();
    if (!lanCache) lanCache = lan;
    const { data, analysis } = collectAll();
    render(data.networks, data.current, analysis, lan);
    if (opt.watch == null) break;
    await sleep(opt.watch * 1000);
  }
}

main();
