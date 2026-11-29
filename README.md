# CastFilter

A lightweight, native Windows 11 desktop app (`.NET 10` / WPF) that discovers casting targets on your local network and **persistently blocks unwanted devices by physical MAC address** using the built-in **Windows Filtering Platform (WFP)**.

Designed for shared Wi-Fi networks (apartments, dorms, shared houses) where other tenants' or landlords' TVs and speakers clutter your Chrome, Edge, or Spotify cast menus.

---

## Key Features

- **Zero Background App Required**: Rules are written to the Windows Filtering Platform (`fwpuclnt.dll`) and persist across app exits and reboots. Once you click **Apply Rules**, you can close CastFilter completely.
- **DHCP-Proof Layer 2 MAC Blocking**: Blocks devices by their physical 6-byte MAC address (`FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET` & `FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET`), so dynamic IP changes don't bypass the block.
- **Multi-Protocol Discovery**:
  - **Google Cast / Chromecast** (`_googlecast._tcp.local`)
  - **Spotify Connect (LAN)** (`_spotify-connect._tcp.local`)
  - **Smart TVs / YouTube DIAL / Roku / DLNA** (`SSDP 239.255.255.250:1900`)
  - **Apple AirPlay / RAOP** (`_airplay._tcp.local`, `_raop._tcp.local`)
- **Unprivileged GUI + On-Demand UAC**: Scanning and browsing run as a standard user. Administrator approval (UAC) is requested only when clicking **Apply Rules**, **Verify**, or **Clear All Rules**.
- **Built-in Safety Guards**: Automatically detects and refuses to block your own PC's NIC MACs, your default gateway/router MAC (for devices behind a router/VLAN), or broadcast/multicast/zero MACs.

---

## Requirements

- **Windows 10 / 11** (x64)
- **.NET 10 Desktop Runtime / SDK** (`net10.0-windows`)

---

## Build & Run

```powershell
# Build & run unit tests
dotnet test CastFilter.sln -c Debug

# Build Release binary
dotnet build src/CastFilter/CastFilter.csproj -c Release

# Launch CastFilter
.\src\CastFilter\bin\Release\net10.0-windows\CastFilter.exe
```

---

## Usage

1. Launch **CastFilter** and wait a few seconds (or click **Scan**) for local casting devices to appear.
2. Check **Block** on any unwanted TVs, Chromecasts, or speakers (or click **+ Block MAC** to queue a MAC address manually).
3. Click **Apply Rules** and approve the single UAC prompt.
4. Close CastFilter — the blocks remain active in Windows.

To inspect or remove rules later, reopen CastFilter and click **Verify** or **Clear All Rules**.

---

## Notes & Limitations

- **Open Cast Menus**: Chrome, Edge, or Spotify may keep previously cached devices visible for ~30–60 seconds (or until you reopen the cast menu/app).
- **Spotify Connect Cloud Devices**: Blocking LAN discovery/traffic hides other people's Spotify Connect devices on your Wi-Fi. Devices signed into *your own* Spotify account also sync via Spotify's cloud servers and cannot be hidden purely by local network filtering.
- **Routed / VLAN Devices**: Devices on a separate subnet/VLAN whose packets arrive with your router's MAC are flagged as `Behind Router — Cannot MAC-Block` to protect your internet connection.
