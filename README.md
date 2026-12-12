<div align="center">

# 📡 wifi-scan-cli

**Zero-dependency Wi-Fi network scanner & channel analyzer**

*Single Node.js file. No npm install. No telemetry. No internet access.*

[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](#)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)](#)
[![License](https://img.shields.io/badge/license-MIT-green)](#license)

</div>

---

`wifi-scan-cli` turns your terminal into a proper Wi-Fi survey tool. It reads what your OS already knows about nearby networks and answers the questions that actually matter:

- **Who's on my channel?** — overlap-aware interference scoring
- **Which channel should my router use?** — data-driven recommendation
- **Is anything around me insecure?** — open / WEP / legacy WPA flags
- **How good is my own connection?** — signal, link speed, PHY mode

![wifi-scan-cli demo](screenshot.png)

```console
$ wifi-scan
```

```
╔══════════════════════════════════════════════════════════════════════════════╗
║  📡 Wi-Fi Survey                                         13/12/2026, 10:17 am ║
╚══════════════════════════════════════════════════════════════════════════════╝

🔌 CURRENT CONNECTION
  Network     MyHomeNet  fe:66:91:f3:fe:93
  Signal      ▂▄▆█ 90%  -46 dBm
  Channel     36 · 5 GHz · 160 MHz
  Security    WPA2
  Link speed  544 Mb/s
  PHY         ax

📡 NEARBY NETWORKS  4 networks · 6 APs

SSID                    AP / BSSID          SIGNAL                    CH    BW     BAND    PHY            SECURITY
──────────────────────────────────────────────────────────────────────────────────────────────────────────────
MyHomeNet               fe:66:91:f3:fe:93   ▂▄▆█ 90%  -46 dBm         11    20     2.4     b/g/n/ac/ax    WPA2
MyHomeNet               ×3 APs              ▂▄▆░ 67%  -60 dBm         36    160    5       a/n/ac/ax      WPA2
Neighbor-5G             3c:37:86:15:9a:2b   ▂▄▆█ 80%  -52 dBm         11    20     2.4     b/g/n          WPA2
FreeCoffeeWifi          02:11:22:33:44:55   ▂▄▆░ 63%  -62 dBm         1     20     2.4     b/g            Open                  ⚠
  ▂▄▆█ signal quality (weak → strong)   ⚠ weak security (open / WEP / WPA)

📊 CHANNEL ANALYZER  interference score — lower is better

  2.4 GHz
    Best          1 (0.63), 6 (0.73), 2 (1.36)
    Congested     ch11: 1.7 (2 nets), ch6: 0.73 (1 net), ch1: 0.63 (1 net)
    → Recommended channel 1
  5 GHz
    Best          100 (0), 104 (0), 108 (0)
    Congested     ch36: 1.2 (2 nets)
    → Recommended channel 100 (20 MHz) · DFS — radar can force a change

🔐 SECURITY WARNINGS  1 network with weak security
    Open: 1
    Open / WEP / legacy-WPA networks are trivial to intercept.

────────────────────────────────────────────────────────────────────────────────────────────────────
  SUMMARY
    Access points    6  (2.4 GHz: 4 · 5 GHz: 2)
    Strongest signal ▂▄▆█ 90%  -46 dBm
    Best 2.4 GHz ch  1
    Best 5 GHz ch    100 (DFS)
    Weak security    1

  6 APs scanned · 13/12/2026, 10:17:46 am · read-only, nothing sent
```

## ✨ Features

| | |
|---|---|
| 📡 **Network scan** | SSID, BSSID, signal (dBm, %, quality, 1–4 bars), channel, channel width, 2.4 / 5 / 6 GHz band, PHY mode (`802.11ac/ax/be`), security |
| 🔌 **Current connection** | Network, signal, channel, security, link speed |
| 📊 **Channel analyzer** | Overlap-aware interference scores for 2.4 GHz (channels 1–14) and 5 GHz, a recommended router channel, and congestion on *your* channel |
| 🔐 **Security check** | Flags open, WEP and legacy WPA networks nearby |
| 🧩 **Filters** | By band, minimum signal, grouped per network (SSID) or per access point (BSSID), sorted by signal / name / channel, live `--watch` mode |
| 🌍 **Any Windows language** | The `netsh` parser classifies fields by value shape, not English labels |
| 🪶 **Zero dependencies** | Plain Node.js — nothing to install |
| 🔒 **Private by design** | No internet access, no telemetry, nothing stored. It only reads what your OS already knows |

## 🚀 Usage

Requires **Node.js 18+**. No dependencies — just clone and run.

### Run directly

```sh
node wifi-scan.js
```

### Or install as a command

```sh
npm install -g .        # installs the `wifi-scan` command
wifi-scan               # then run it from anywhere
```

### Options

| Flag | Description |
|---|---|
| `--band <2.4\|5\|6>` | Only show networks on this band |
| `--min <n>` | Minimum signal — dBm if negative (`--min -70`), percent otherwise (`--min 50`) |
| `--group <ssid\|bssid>` | Group per network name or per access point (default: `ssid`) |
| `--sort <signal\|name\|channel>` | Sort order (default: `signal`) |
| `--all` | Include hidden and very weak networks (default hides below −90 dBm) |
| `--json` | Machine-readable JSON output |
| `--watch [sec]` | Live rescan every N seconds (default 5) — Ctrl+C to quit |
| `--no-color` | Disable ANSI colors |
| `-h, --help` | Show help |

### Examples

```sh
# What's congesting my 2.4 GHz?
wifi-scan --band 2.4

# Watch the airwaves live, refreshing every 3 seconds
wifi-scan --watch 3

# Only networks I could actually connect to
wifi-scan --min -75

# Pipe into jq for further analysis
wifi-scan --json | jq '.analysis["2.4"].best'
```

## 🖥️ Platform support

| OS | Backend | Notes |
|---|---|---|
| 🪟 Windows | `netsh wlan show interfaces` + `netsh wlan show networks mode=bssid` | Full data incl. BSSID, link rates. Parser is locale-independent. |
| 🍎 macOS | `system_profiler SPAirPortDataType` | See [macOS caveat](#-macos-caveat) below. |
| 🐧 Linux | `nmcli device wifi list` | Falls back gracefully if `nmcli` is absent. |

### 🍎 macOS caveat

macOS redacts Wi-Fi SSIDs and hides BSSIDs from `system_profiler` unless the calling app has **Location Services** permission. To see real network names:

**System Settings → Privacy & Security → Location Services → enable for your terminal app**

Until then networks appear as `(redacted)` — everything else (signal, channel, band, PHY, security) still works.

## 🔒 Privacy

The scanner is strictly read-only:

- ❌ No packets transmitted
- ❌ No internet access
- ❌ No telemetry or analytics
- ❌ Nothing written to disk

It only surfaces information your operating system has already collected.

## 📄 License

MIT — do whatever you want with it.
