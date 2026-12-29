# GrustWire

<p align="center">
  <img src="gui-qt6/icons/logo.png" alt="GrustWire logo" width="128" height="128">
</p>

A native Linux network monitor and firewall built with **Rust** and **Qt6**, inspired by GlassWire.

## Screenshots

### Dark Mode
<p align="center">
  <img src="docs/screenshots/graph.png" alt="GrustWire Graph view (Dark)" width="49%">
  <img src="docs/screenshots/usage.png" alt="GrustWire Usage view (Dark)" width="49%">
</p>
<p align="center">
  <img src="docs/screenshots/firewall.png" alt="GrustWire Firewall view (Dark)" width="49%">
</p>

### Light Mode
<p align="center">
  <img src="docs/screenshots/graph-light.png" alt="GrustWire Graph view (Light)" width="49%">
  <img src="docs/screenshots/usage-light.png" alt="GrustWire Usage view (Light)" width="49%">
</p>
<p align="center">
  <img src="docs/screenshots/firewall-light.png" alt="GrustWire Firewall view (Light)" width="49%">
</p>

## Features

- **Realtime Kernel Telemetry (1s):** Kernel-native data collection via `NETLINK_ROUTE` (interface counters + ARP/NDP neighbors), `NETLINK_SOCK_DIAG` (IPv4/IPv6 TCP/UDP sockets and per-socket TCP `tcp_info` byte counters), `NETLINK_NETFILTER` conntrack accounting for UDP bytes, and a required eBPF collector loaded at startup under root (tracepoints + cgroup socket hooks) for per-socket process attribution (`pid/comm/exe/cgroup`) and UDP byte accounting. There is no procfs fallback: if the eBPF collector cannot attach, GrustWire shows an error on the startup loader and exits. Cgroup paths are resolved from cgroupfs.
- **GlassWire-Inspired Glassmorphism UI:** Top icon-over-text navigation tabs (`Graph`, `Usage`, `Firewall`, `Alerts`, `Things`), frosted brand logo & dropdown menu, cohesive Dark and Light glassmorphism themes, frosted Startup Splash, and a translucent draggable Mini Graph window.
- **Interactive Graph View:** Smooth cubic Bézier area chart with Light-mode amber/pink fills and Dark-mode blue/magenta curves, per-app curve filtering (`All` / `Apps` / `Traffic`), circular alert pins, bottom overview timeline scrubber, zoom/pan slider, and mouse-wheel zoom.
- **Usage & Data Plans:** GlassWire-style 4-column Usage overview (`Apps` with real system icons, `Hosts`, `Traffic Type`, and `Countries` with vector flags), semicircle arc gauge with `WAN / LAN` breakdown, detailed sortable tables, configurable **global and per-app Data Plan quotas** (GB, 0 = Unlimited) persisted in `~/.config/GrustWire/data_plan.conf`, 75%/100% alerts, and **Reset Usage**.
- **Per-App Firewall & Protection (eBPF + `nftables`):** Top banner with live compact graph and **`ON / OFF`** toggle switch, Click-to-Block / Ask-to-Connect / Block-All modes enforced directly in the Linux kernel via **eBPF `blocked_tgids` hooks** (`connect4/6`, `sendmsg4/6`, `recvmsg4/6`, `cgroup_skb/ingress`, `cgroup_skb/egress` — drops existing & new connections immediately, even through local proxies and shared session cgroups) alongside **`socket cgroupv2` `nftables`** rules. Includes a distro-agnostic **`Protection`** tab discovering installed apps from XDG `.desktop` entries, **Flatpak**, **Snap**, **Nix**, **AppImage**, and system services (with the current OS logo from `/etc/os-release`) for separate **`In Connections`** and **`Out Connections`** blocking.
- **16 Security & Network Alerts:** First connection, system file changes, hardware changes, binary hash changes, ARP changes, data plan limits (global + per-app), DNS/proxy changes, LAN devices, and more. Userspace-only signals (DNS/system files/OUI/service names) are opt-in via `GRUSTWIRE_USERSPACE_ENRICH=1`.
- **Things (LAN Devices):** Kernel neighbor-table discovery via `NETLINK_ROUTE`, optional IEEE OUI vendor lookup, online/offline status, and inline editable custom aliases.
- **Privacy Controls:** **Incognito Mode** pauses recording of history and alerts while keeping live baselines updated; **Snooze Alerts** mutes alerts for 15m/1h/4h/until restart while monitoring and usage continue.
- **Settings & Diagnostics Page:** Dedicated tabbed Settings page inside the main window covering **General** (theme, default graph range, Mini Graph, Incognito, pause, Snooze Alerts, persistent **Minimize to System Tray**), **Data & Alerts** (quota configuration, reset usage, clear history, mark all read), **Updates**, and **About & Diagnostics** (live eBPF attachment status, accounting mode, firewall backend/mode/access, userspace enrichment, Qt display server, and process privileges).
- **In-App Updater:** Accessible from **Settings → Updates** (and the **About** tab). Checks GitHub Releases, verifies `SHA256SUMS.txt`, atomically replaces the AppImage, and restarts automatically. Installed version is shown in Settings and via `--version`.
- **Desktop Integration:** Dark & Light glassmorphism themes, System Tray icon with persistent **Minimize to Tray** toggle, root elevation prompt (`pkexec`) at startup for privileged telemetry/firewall, and CLI mode (`--cli`).

## Run

Simply launch the AppImage with no arguments:

```bash
./GrustWire-x86_64.AppImage
```

On a normal desktop launch (not `--sim`/`--self-test`), GrustWire asks for root via `pkexec` so privileged telemetry/firewall paths are available. Set `GRUSTWIRE_NO_ELEVATE=1` to skip elevation.

Optional flags:
- `--sim` — Run with simulated demo traffic.
- `--version` — Print the installed GrustWire version.
- `--cli status | flows | alerts | things | firewall | watch` — Terminal output.

Optional environment variables:
- `GRUSTWIRE_USERSPACE_ENRICH=1` — Enable optional userspace-only enrichment (`/etc/resolv.conf`, `/etc/hosts` hashes, OUI/port names from `storage.db`); disabled by default to keep telemetry kernel-native.
- `GRUSTWIRE_DATA_PLAN_CONFIG=/path/to/file` — Override the Data Plan persistence file path.
- `GRUSTWIRE_NO_ELEVATE=1` — Do not relaunch with `pkexec`.

## Build from Source

### Prerequisites (Ubuntu / Debian)
```bash
sudo apt install -y cmake g++ clang pkg-config libsqlite3-dev \
  qt6-base-dev qt6-base-dev-tools libqt6svg6-dev qt6-wayland \
  libbpf0 libelf1 libgl1-mesa-dev libglx-dev libegl1-mesa-dev
```
`clang` compiles the required eBPF collector; `pkexec` (polkit) is used at runtime for root elevation; `nft`/`iptables` are optional for firewall enforcement.

### Compile & Test
```bash
# 1. Rust core & C ABI static library
cd rust-anything
cargo test --workspace
cargo build --release --workspace
cd ..

# 2. Native Qt6 GUI
cmake -S gui-qt6 -B gui-qt6/build -DCMAKE_BUILD_TYPE=Release
cmake --build gui-qt6/build -j

# 3. Package AppImage
./packaging/build-appimage.sh
```

## License

MIT — see individual crate manifests.
