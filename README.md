# wifi-scan-cli

Zero-dependency Wi-Fi network scanner and channel analyzer. Single Node.js file, no npm install, no telemetry — it only reads what your OS already knows.

## Features

- 📡 Scans nearby networks: SSID, BSSID, signal (dBm, %, quality, 1–4 bars), channel, channel width, 2.4 / 5 / 6 GHz band, PHY mode and security
- 🔌 Current connection: network, signal, channel, security and link speed
- 📊 Channel analyzer: overlap-aware interference scores, recommended router channel, congestion on your channel
- 🔐 Security check: flags open, WEP and legacy WPA networks nearby
- 🧩 Filters: by band, minimum signal, grouped per network or per access point, sorted by signal/name/channel
- 🌍 Windows `netsh` parser that doesn't rely on English labels
- 🪶 Works on Windows (`netsh`), macOS (`system_profiler`) and Linux (`nmcli`)

## Usage

```sh
node wifi-scan.js                    # full report
node wifi-scan.js --band 5           # only 5 GHz networks
node wifi-scan.js --min -70          # minimum signal threshold
node wifi-scan.js --group bssid      # group per access point
node wifi-scan.js --sort channel     # sort by channel
node wifi-scan.js --json             # machine-readable output
node wifi-scan.js --help
```

## Requirements

Node.js 18+ (uses only built-in modules). On macOS, grant your terminal Location Services access to see real SSIDs — macOS redacts them otherwise.
