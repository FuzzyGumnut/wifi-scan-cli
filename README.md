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

```console
$ node wifi-scan.js
```

```
● Current connection
  MyHomeNet  fe:66:91:f3:fe:93
    Signal     -61 dBm  65%  ▂▄▆░ 3/4
    Channel    36 (5 GHz, 80 MHz)
    Security   WPA2
    Link speed 544 Mb/s
    PHY        ax

📡 Nearby networks (6 shown, 6 APs)
SSID                    BSSID               Signal                Ch    Width   Band    PHY             Security
────────────────────────────────────────────────────────────────────────────────────────────────────────────────
MyHomeNet               fe:66:91:f3:fe:93   -46 dBm  90%  ▂▄▆█    11    20      2.4     b/g/n/ac/ax     WPA2
Neighbor-5G             3c:37:86:15:9a:2b   -52 dBm  80%  ▂▄▆█    11    20      2.4     b/g/n           WPA2
IoT-hub                 aa:bb:cc:dd:ee:ff   -56 dBm  73%  ▂▄▆░    6     20      2.4     b/g/n           WPA2
MyHomeNet               fe:66:91:f3:fe:94   -60 dBm  67%  ▂▄▆░    36    160     5       a/n/ac/ax       WPA2
FreeCoffeeWifi          02:11:22:33:44:55   -62 dBm  63%  ▂▄▆░    1     20      2.4     b/g             Open                    ⚠ Open
MyHomeNet               fe:66:91:f3:fe:95   -68 dBm  53%  ▂▄▆░    36    80      5       a/n/ac          WPA2

📊 Channel analyzer (interference score — lower is better)
  2.4 GHz:
    Best channels : 1 (0.63), 6 (0.73), 2 (1.36)
    Congested     : ch11: 1.7 (2 nets), ch6: 0.73 (1 net), ch1: 0.63 (1 net)
    → Recommended router channel: 1
  5 GHz:
    Best channels : 100 (0), 104 (0), 108 (0)
    Congested     : ch36: 1.2 (2 nets)
    → Recommended router channel: 100 (20 MHz)  · DFS band — radar events can force a channel change

🔐 Security warnings nearby:
    Open: 1 network(s)
    Open/WEP/legacy-WPA networks are trivial to intercept.
```

## ✨ Features

| | |
|---|---|
| 📡 **Network scan** | SSID, BSSID, signal (dBm, %, quality, 1–4 bars), channel, channel width, 2.4 / 5 / 6 GHz band, PHY mode (`802.11ac/ax/be`), security |
| 🔌 **Current connection** | Network, signal, channel, security, link speed |
| 📊 **Channel analyzer** | Overlap-aware interference scores for 2.4 GHz (channels 1–14) and 5 GHz, a recommended router channel, and congestion on *your* channel |
| 🔐 **Security check** | Flags open, WEP and legacy WPA networks nearby |
| 🧩 **Filters** | By band, minimum signal, grouped per network (SSID) or per access point (BSSID), sorted by signal / name / channel |
| 🌍 **Any Windows language** | The `netsh` parser classifies fields by value shape, not English labels |
| 🪶 **Zero dependencies** | Plain Node.js — nothing to install |
| 🔒 **Private by design** | No internet access, no telemetry, nothing stored. It only reads what your OS already knows |

## 🚀 Usage

Requires **Node.js 18+**. No `npm install` needed — just clone and run.

```sh
node wifi-scan.js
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
| `--no-color` | Disable ANSI colors |
| `-h, --help` | Show help |

### Examples

```sh
# What's congesting my 2.4 GHz?
node wifi-scan.js --band 2.4

# Only networks I could actually connect to
node wifi-scan.js --min -75

# Pipe into jq for further analysis
node wifi-scan.js --json | jq '.analysis["2.4"].best'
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
