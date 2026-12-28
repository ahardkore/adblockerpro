# Raspberry Pi Zero W Profile

This profile is tuned for the **Raspberry Pi Zero W** (single-core ARMv6 @ 1 GHz, 512 MB RAM, 2.4 GHz Wi-Fi, microSD) with a focus on keeping your home network and streaming devices fast and uninterrupted.

## What is tuned

- **`config.pizerow.json`**
  - **Streaming-safe allowlist enabled** (`anudeepND/whitelist`) to avoid breaking smart TVs, apps, and CDNs.
  - **Connectivity check allow rules** (`connectivitycheck.gstatic.com`, `captive.apple.com`, `www.msftconnecttest.com`, `clients4.google.com`) to prevent false "No Internet" warnings.
  - **Fast failover**: `upstream_timeout_ms: 2500` so a stalled upstream fails over quickly instead of buffering playback, with `serve_stale: true` and `prefetch: true`.
  - **Right-sized cache & logs**: `cache_size: 12000`, `cache_min_ttl: 60`, `query_log_size: 5000`, and `retention_days: 14` to reduce RAM pressure and microSD wear.
  - **Lighter default blocklists**: `OISD small`, `Peter Lowe's ad servers`, and `Smart-TV & CTV trackers` enabled; heavier lists included but disabled by default.
  - **No extra TLS overhead**: `dns.doh_server: false` and `web.tls.enabled: false`.
  - **HTTPS records allowed**: `block_https_records: false` for iOS/tvOS/macOS streaming compatibility.

- **`adblockerpro-pizerow.service`**
  - `GOMAXPROCS=1`, `GOMEMLIMIT=192MiB`, `GOGC=50`
  - `Nice=-5`, `IOSchedulingClass=best-effort`, `IOSchedulingPriority=2` so DNS stays responsive over background OS tasks.
  - `MemoryHigh=224M`, `MemoryMax=256M`, `LimitNOFILE=16384` to leave headroom for the Linux kernel and Wi-Fi stack.

## Build & Install

```bash
make pizerow
```

Copy the bundle from `dist/` to your Pi Zero W, then:

```bash
sudo install -m 0755 adblockerpro-linux-armv6 /usr/local/bin/adblockerpro
sudo install -m 0755 abpctl-linux-armv6 /usr/local/bin/abpctl
sudo install -m 0640 config.pizerow.json /etc/adblockerpro/config.json
sudo install -m 0644 adblockerpro-pizerow.service /etc/systemd/system/adblockerpro.service
sudo systemctl daemon-reload
sudo systemctl enable --now adblockerpro
```

## Recommended OS tweak (Wi-Fi stability)

On a Pi Zero W, Wi-Fi power saving is the #1 cause of DNS latency spikes and dropped lookups during streaming. Disable it:

```bash
sudo iw wlan0 set power_save off
```

To make this persist across reboots with NetworkManager:

```bash
sudo nmcli connection modify "$(nmcli -t -f NAME,TYPE connection show --active | awk -F: '$2=="802-11-wireless"{print $1; exit}')" 802-11-wireless.powersave 2
```
