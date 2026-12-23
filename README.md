# raat-endpoint

Notes and tools for a native RAAT endpoint (Roon Ready audio transport) on small Linux boxes, to
replace the .NET RoonBridge. The first target is the Gustard R26 streamer
(see [r26-mainline](https://github.com/noas-slopware/r26-mainline)).

Roon Labs (Brian Luczkiewicz) has said reverse engineering for interoperability is fine as long as no
encryption is broken. Nothing here breaks any: script signing is a public-key check that an endpoint
performs, and no key, licence or DRM material is involved. No Roon code, decompiled code or captured
scripts are in this repository; `RAAT-PROTOCOL.md` describes behaviour and cites where it was found.

| Path | What |
|---|---|
| `RAAT-PROTOCOL.md` | the protocol as far as it is known: discovery, the manager JSON-RPC, script loading, the session and audio paths, open questions |
| `tools/r26cap.c` | tiny static pcap capture (AF_PACKET) for boxes without tcpdump: TCP to and from one peer, both directions |
| `tools/ll_decode.py` | reassembles the TCP streams of a capture and decodes the RAAT frames to JSON lines |
| `tools/raatflector.c` | standalone LAN-to-VPN SOOD reflector server (`make raatflector`) for L3 VPNs like Tailscale |
| `src/` | the endpoint in C: SOOD responder, manager JSON-RPC, per-device LL server, Lua 5.3 host for the Core's scripts with the `raat`/`buffer`/`stream`/`uv` surface, ALSA (default bit-perfect) and optional PipeWire backends, optional RAATflector client, and `libraat-endpoint.so`. `make`, `make RAATFLECTOR=1`, `make PIPEWIRE=0`, `make static`, `make armhf`, `make test` |
| `packaging/` | systemd units (system, PipeWire user mode, raatflector server), OpenRC init script and its conf.d, Arch Linux `PKGBUILD` in `packaging/arch/`, and the script that builds the release tarballs |

Status: running on the Gustard R26 against a real Core since 2026-11-24, in place of RoonBridge,
first on Debian 12 (systemd) and now on Alpine (OpenRC). Verified there: discovery, and finding the
Core again after the endpoint reboots; bit-perfect playback at
96 kHz (S32_LE on the DAC); pause and resume; MQA-flagged streams accepted as RoonBridge accepts them;
the channel-map silence lead-in. It uses 5.4 MB RSS and about 1.6% CPU, where RoonBridge took about
96 MB. It also passes a replay of the captured handshake and of a 44.1 kHz playback capture (play, seek,
pause, resume, next track), with a bit-for-bit check of what the output plays (`src/tests/replay.py`,
reads the captures from outside the repo). Still unseen: rates above 96 kHz, grouped zones (`sync`),
gapless track ends.

When the Core restarts, the endpoint finds it again without being restarted itself. While no Core is
connected it announces itself at growing intervals for 34 minutes, and it starts over when a Core asks
for it. `src/tests/test_core_restart.py` runs this against a fake Core in private network namespaces: a
clean stop, a host that vanishes and returns with another MAC or address, lost queries, RAATflector,
and the shared library.

## Static binaries

The [releases](https://github.com/noas-slopware/raat-endpoint/releases) have static `raat-endpoint` and
`raatflector` binaries that need nothing from the distribution:

| Tarball | Runs on |
|---|---|
| `linux-x86_64` | any 64-bit x86 |
| `linux-aarch64` | any 64-bit ARM |
| `linux-armhf` | 32-bit ARM with NEON and VFPv4 (Cortex-A7 or newer) |

They have the ALSA backend and the RAATflector client. They have no PipeWire backend: PipeWire loads its
plugins at run time, which a static binary cannot do. For PipeWire, build from source or use the Arch
package. The armhf binary takes the RAATflector server as an IP address, not as a host name.
`packaging/build-static.sh` builds the tarballs.

## Building on Arch Linux

`packaging/arch/PKGBUILD` builds `raat-endpoint-git` from the `senpai` branch on GitHub (not from
your checkout, so push local changes first). It builds with PipeWire and RAATflector client support,
runs the tests in `check()`, and uses your `makepkg.conf` flags.

```sh
sudo pacman -S --needed base-devel git
git clone https://github.com/noas-slopware/raat-endpoint.git
cd raat-endpoint/packaging/arch
makepkg -si
```

The package puts `raat-endpoint` and `raatflector` in `/usr/bin`, `libraat-endpoint.so` and
`raat_endpoint.h` in `/usr/lib` and `/usr/include`, and the units with `/usr/bin` paths:

```sh
# ALSA, bit-perfect, as root, state in /var/lib/raat-endpoint
sudo systemctl enable --now raat-endpoint
# or PipeWire, as your user (the user unit is also named raat-endpoint.service)
systemctl --user enable --now raat-endpoint
# RAATflector server: give it your VPN address, the Core's and a token first
sudo systemctl edit raatflector
sudo systemctl enable --now raatflector
```

The `raatflector` drop-in clears the shipped `ExecStart` and sets a new one:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/raatflector --bind <server-vpn-ip> --port 9004 --core-ip <core-vpn-ip> --token <secret>
```

To take over a RoonBridge zone, copy its identity into `/var/lib/raat-endpoint/Settings` as below
before the first start.

## Installing in place of RoonBridge

The endpoint takes over RoonBridge's zone only if it reuses RoonBridge's identity (the Core keys an
enabled device on the server's `unique_id` and `machine_id` plus the device config's `unique_id`):

```sh
install -m 755 raat-endpoint /usr/local/bin/raat-endpoint
install -d /var/lib/raat-endpoint/Settings
cp /var/roon/RAATServer/Settings/unique_id /var/lib/raat-endpoint/Settings/unique_id
# RoonBridge's machine_id, as its log prints it (not /etc/machine-id)
grep -h 'machine_id   =' /var/roon/RAATServer/Logs/RAATServer_log.txt | tail -1 | sed 's/.*= //' \
    | tr -d '\r\n' > /var/lib/raat-endpoint/Settings/machine_id
# the device config (RoonBridge names it device_<hash>.json; ours is device_<alsa id>.json)
cp /var/roon/RAATServer/Settings/device_<hash>.json /var/lib/raat-endpoint/Settings/device_hw_CARD_G20_DEV_0.json
```

With systemd:

```sh
install -m 644 packaging/raat-endpoint.service /etc/systemd/system/
systemctl disable --now roonbridge
systemctl daemon-reload && systemctl enable --now raat-endpoint
```

Going back is `systemctl disable --now raat-endpoint && systemctl enable --now roonbridge`.

With OpenRC (Alpine; `/var/lib/raat-endpoint` copied over from the RoonBridge system):

```sh
install -m 755 packaging/raat-endpoint.openrc /etc/init.d/raat-endpoint
install -m 644 packaging/raat-endpoint.confd /etc/conf.d/raat-endpoint
rc-update add raat-endpoint default && rc-service raat-endpoint start
```

The identity files are what make the Core treat it as the same zone. Keep a copy of
`/var/lib/raat-endpoint/Settings`.

## PipeWire user-process mode

ALSA (`hw:`) stays the default bit-perfect backend (supporting PCM plus Native DSD and DoP when the
DAC advertises them). On desktop Linux where PipeWire owns the audio devices, build with
`PIPEWIRE=1` (auto-detected on host when `libpipewire-0.3` is installed; off on `armhf`) and run
with `--pipewire`:

```sh
raat-endpoint --pipewire
```

Non-root runs default their data directory to `$XDG_DATA_HOME/raat-endpoint` (or
`~/.local/share/raat-endpoint`). PipeWire mode exposes `"PipeWire Default Output"` (follows desktop
sink switching) plus each individual `Audio/Sink` node. A user unit is in
`packaging/raat-endpoint-user.service`.

## RAATflector (L3 VPN / Tailscale)

Roon's SOOD discovery relies on UDP multicast (`239.255.90.90:9003`), which does not cross L3 VPNs
like Tailscale. RAATflector reflects only SOOD queries from the Core's LAN to one or more remote
`raat-endpoint` clients; the actual manager, session, audio, and clock traffic goes directly
peer-to-peer over the VPN.

Build client support with `make RAATFLECTOR=1` (off by default). Run `raatflector` on the Core's
LAN (or on the Core host itself), bound to your VPN address:

```sh
# Server (Core LAN / Core host)
raatflector --bind <server-vpn-ip> --port 9004 --core-ip <core-vpn-ip> --token <secret>

# Client (remote Tailscale peer)
raat-endpoint --pipewire --raatflector <server-vpn-ip>:9004 --raatflector-token <secret>
```

Omit `--core-ip` if remote clients already have a subnet route to the Core's LAN IP.

The server also repeats the clients' announces on the Core's LAN, so a client is found again when the
Core or the server has restarted. That needs 1.0.0 on both ends; older versions still work together
with newer ones, without it.

## Shared library (`libraat-endpoint.so`)

Host builds produce `src/build/host/libraat-endpoint.so` with `-fvisibility=hidden`, exporting only
the C API declared in `src/raat_endpoint.h` (vendored Lua and cJSON symbols are hidden). Use
`raat_endpoint_config_init()`, `raat_endpoint_start()`, and `raat_endpoint_stop()` to embed an
endpoint in another application.

## License

GPL-3.0-or-later (`LICENSE`; SPDX headers in the files). The vendored Lua 5.3.6
(`src/third_party/lua-5.3.6`) and cJSON (`src/third_party/cjson`) keep their own MIT licenses.
