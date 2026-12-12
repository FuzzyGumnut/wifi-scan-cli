<div align="center">

# 📡 wifi-scan-cli

### Zero-dependency Wi-Fi network scanner & channel analyzer

**Pure Node.js. No `npm install`. No telemetry. No internet access.**

[![Node](https://img.shields.io/badge/node-%E2%89%A518-brightgreen?style=flat-square)](https://nodejs.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue?style=flat-square)](#)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey?style=flat-square)](#-platform-support)
[![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)

</div>

---

`wifi-scan-cli` turns your terminal into a proper Wi-Fi survey tool. It reads what your OS already knows about nearby networks and answers the questions that actually matter:

> **Who's on my channel?** — overlap-aware interference scoring
>
> **Which channel should my router use?** — data-driven recommendation
>
> **Is anything around me insecure?** — open / WEP / legacy WPA flags
>
> **How good is my own connection?** — signal, link speed, PHY mode

<p align="center">
  <img src="screenshot.png" alt="wifi-scan-cli terminal output" width="880">
</p>

<p align="center"><sub>Real captured output — signal bars, channel congestion and security warnings at a glance.</sub></p>

## 📑 Contents

- [✨ Features](#-features)
- [🚀 Quick start](#-quick-start)
- [⌨️ Options](#-options)
- [🖥️ Platform support](#-platform-support)
- [🔒 Privacy](#-privacy)
- [📄 License](#-license)

## ✨ Features

<table>
<tr>
<td width="50%">

### 📡 Network scan
SSID, BSSID, signal (dBm, %, quality, 1–4 bars), channel, channel width, 2.4 / 5 / 6 GHz band, PHY mode and security — for every access point nearby.

</td>
<td width="50%">

### 🔌 Current connection
Your network's signal, channel, security, link speed and PHY mode — plus a warning when your own channel is crowded.

</td>
</tr>
<tr>
<td>

### 📊 Channel analyzer
Overlap-aware interference scores per band, congestion ranking of channels in use, and a recommended router channel (with a DFS caveat on 5 GHz).

</td>
<td>

### 🔐 Security check
Flags open, WEP and legacy WPA networks nearby — the ones worth worrying about.

</td>
</tr>
<tr>
<td>

### 🧩 Filters & live mode
Filter by band, minimum signal, group per SSID or BSSID, sort by signal / name / channel — or run `--watch` for a live-refreshing dashboard.

</td>
<td>

### 🏠 LAN device scan
`--devices` pings the whole subnet, reads the ARP table and identifies each host by MAC vendor — plus gateway detection, tunnel/VPN warnings and gateway latency.

</td>
</tr>
<tr>
<td>

### 🪶 Zero dependencies
Plain Node.js built-ins only (`zlib` for the bundled OUI map). Nothing to install, works offline.

</td>
<td>

### 🔒 Private by design
No internet access, no telemetry, nothing stored — it only reads what your OS already knows.

</td>
</tr>
</table>

## 🚀 Quick start

**Requirements:** Node.js 18+ — that's it.

```sh
# run it straight from the repo — no install needed
git clone https://github.com/FuzzyGumnut/wifi-scan-cli.git
cd wifi-scan-cli
node wifi-scan.js
```

Or install it as a proper command:

```sh
npm install -g .
wifi-scan
```

## ⌨️ Options

| Flag | Description |
|---|---|
| `--band <2.4\|5\|6>` | Only show networks on this band |
| `--min <n>` | Minimum signal — dBm if negative (`--min -70`), percent otherwise (`--min 50`) |
| `--group <ssid\|bssid>` | Group per network name or per access point (default: `ssid`) |
| `--sort <signal\|name\|channel>` | Sort order (default: `signal`) |
| `--all` | Include hidden and very weak networks (default hides below −90 dBm) |
| `--json` | Machine-readable JSON output |
| `--devices` | Scan LAN devices — gateway, ping sweep, ARP table, OUI vendor lookup, gateway latency |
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

# Group by access point instead of network name
wifi-scan --group bssid --sort channel

# See every device on your LAN with vendor identification
wifi-scan --devices

# Pipe into jq for further analysis
wifi-scan --json | jq '.analysis["2.4"].best'
```

## 🖥️ Platform support

| OS | Backend | Notes |
|---|---|---|
| 🪟 Windows | `netsh wlan show interfaces` + `netsh wlan show networks mode=bssid` | Full data incl. BSSID, link rates. Parser is locale-independent — works with any Windows display language. |
| 🍎 macOS | `system_profiler SPAirPortDataType` | See the caveat below. |
| 🐧 Linux | `nmcli device wifi list` | Requires NetworkManager's `nmcli`. |

<details>
<summary>🍎 macOS caveat</summary>

<br>

macOS redacts Wi-Fi SSIDs and hides BSSIDs from `system_profiler` unless the calling app has **Location Services** permission.

**System Settings → Privacy & Security → Location Services → enable for your terminal app**

Until then networks appear as `(redacted)` — everything else (signal, channel, band, PHY, security) still works.

</details>

## 🔒 Privacy

The scanner is strictly read-only:

- ❌ No packets transmitted
- ❌ No internet access
- ❌ No telemetry or analytics
- ❌ Nothing written to disk

It only surfaces information your operating system has already collected.

## 📄 License

[MIT](LICENSE) — do whatever you want with it.
