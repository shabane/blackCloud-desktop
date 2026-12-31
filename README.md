# BlackCloud Desktop

Cross-platform SmartDNS-over-HTTPS (DoH) desktop client for **macOS**, **Windows**, and **Linux** built with Go and Wails v2.

## Features

- **1-Click Browser Sign-In (Loopback OAuth-style):** Sign in via your BlackCloud portal with Email + Password — no manual token copying required.
- **Local DNS-over-HTTPS Forwarder with TTL Cache & Serve-Stale:** Sub-millisecond cached DNS lookups with automatic stale fallback during transient upstream outages.
- **System DNS Integration & DNS Leak Firewall (Kill-Switch):** Routes OS DNS through `127.0.0.1:53` and blocks rogue IPv4/IPv6 port 53 & DoT (port 853) leaks.
- **Exit Location Switcher & Multi-Profile Support:** Switch exit locations or custom HTTPS DoH profiles with one click.
- **Live Query & Traffic Monitor:** Real-time DNS query log, latency stats, and account quota tracking.
- **Built-in Update Checker:** Automatically checks GitHub Releases for new versions.

## Download & Install

Download the latest build for your operating system from [GitHub Releases](https://github.com/shabane/blackCloud-desktop/releases/latest):

| Platform | Asset |
|---|---|
| macOS (Apple Silicon) | `blackcloud-desktop-darwin-arm64.zip` |
| macOS (Intel) | `blackcloud-desktop-darwin-amd64.zip` |
| Windows (x64) | `blackcloud-desktop-windows-amd64.zip` |
| Linux (x64) | `blackcloud-desktop-linux-amd64.tar.gz` |

### macOS First Launch (Gatekeeper)

Because release binaries are not Apple-notarized, if macOS displays *"unidentified developer"* on first launch, run:

```bash
xattr -cr /Applications/blackCloud.app
```

## Build from Source

Requires Go 1.26+ and [Wails CLI v2](https://wails.io):

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
wails build -clean -ldflags "-s -w -X main.AppVersion=v0.1.3"
```

You can optionally inject a default server URL at build time:

```bash
wails build -clean -ldflags "-s -w -X main.AppVersion=v0.1.3 -X main.DefaultServerURL=https://dns.example.com"
```

## License

MIT — see [LICENSE](LICENSE).
