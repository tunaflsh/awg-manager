# awg-manager

CLI and dynamic DNS daemon for running an [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) VPN host on Linux.

- Manages server keys, peers, obfuscation parameters (`S1`/`S2`/`H1`–`H4`, optional `S3`/`S4`/`I1`–`I5`), and live `awg syncconf` updates.
- Exports client configs and terminal/PNG QR codes (direct or via an external UDP relay).
- Includes a Netlink-driven DuckDNS daemon, runtime host setup (isolated `awg-manager` `firewalld` zone and `awg-manager-forward` policy with LAN/link-local peer isolation and PMTU MSS clamping, NetworkManager IPv6 token, `awg0` sync), and direct SSH provisioning/diffing/rotation for `realm` UDP relay VPSes (IPv4, IPv6, or dual-stack on either side).

## Requirements

- Linux with `amneziawg-tools` and either `amneziawg-dkms` or `amneziawg-go`
- Optional: `firewalld`, `NetworkManager`, `openssh` (for `relay setup`/`diff`/`rotate`), `upcloud-cli` (`upctl`, for UpCloud `relay rotate`/`down`)

## Install

```bash
make build
sudo make install PREFIX=/usr
sudo systemd-tmpfiles --create
sudo sysctl --system
sudo systemctl daemon-reload
```

(When installed via a distribution package, `tmpfiles.d`, `sysctl.d`, and `systemd` hooks run automatically.)

## Quickstart

```bash
# 1. Create /etc/awg-manager/config.toml with a fresh obfuscation seed
sudo awg-manager init --endpoint vpn.example.org --endpoint-family ipv4
sudo $EDITOR /etc/awg-manager/config.toml

# 2. Preview and apply runtime host setup (IPv6 token, isolated firewalld zone/policy, awg0 config)
sudo awg-manager setup --dry-run
sudo awg-manager setup
sudo systemctl enable --now awg-quick@awg0

# 3. Add a peer and scan its QR code
sudo awg-manager peer add phone
sudo awg-manager peer qr phone

# 4. Inspect peers and host health
sudo awg-manager peer ls
sudo awg-manager doctor
```

## Configuration

`awg-manager` uses a single root-owned configuration file: `--config`, `$AWG_MANAGER_CONFIG`, or `/etc/awg-manager/config.toml`. See [examples/config.toml](examples/config.toml) for all options.

Keys and peer state are stored in `/var/lib/awg-manager/state.json` (`0600`). Non-secret relay runtime state (active relay selection and live managed cloud VM metadata) is stored in `/var/lib/awg-manager/relays.json` (overridable via `server.relay_state_file` or `$AWG_MANAGER_RELAY_STATE`).

### Dynamic DNS

Enable `[ddns]` in `/etc/awg-manager/config.toml` and configure one token source under `[ddns.token]`: `credential` (`systemd-creds`), `file`, `env`, or `command`. Host DDNS publishes the record type(s) matching `server.endpoint_family` (`"ipv4"` default, `"ipv6"`, or `"dual"`).

`awg-manager-ddns.service` ships with `LoadCredentialEncrypted=awg-manager.ddns-token` (ignored if absent); CLI commands also decrypt credentials directly from `/etc/credstore.encrypted/` via `systemd-creds decrypt`:

```bash
printf '%s' "$DUCKDNS_TOKEN" | sudo systemd-creds encrypt --name=awg-manager.ddns-token - /etc/credstore.encrypted/awg-manager.ddns-token
```

```toml
[server]
endpoint = "myhost.duckdns.org"
endpoint_family = "ipv6"

[ddns]
enabled = true
domains = ["myhost"]

[ddns.token]
credential = "awg-manager.ddns-token"
```

Then enable the system unit:

```bash
sudo systemctl enable --now awg-manager-ddns.service
```

### UDP Relay VPS & Rotation (IPv4 / IPv6 / Dual-Stack)

Declare static and/or on-demand cloud relay VPSes in `config.toml` to forward UDP traffic between any IPv4/IPv6/dual-stack client side (`listen_family`, default `"ipv4"`) and upstream side (`remote_family`, inherits `server.endpoint_family`), and optionally publish the active relay's address(es) to a dedicated DuckDNS subdomain so clients never need to re-import configs when rotating IPs:

```toml
[server]
endpoint = "myhost.duckdns.org"
endpoint_family = "ipv6"           # "ipv4" (default), "ipv6", or "dual" (also drives host DDNS)

[ddns]
enabled = true
domains = ["myhost"]
relay_domains = ["myhost-relay"]

[relays.vps1]
endpoint = "203.0.113.10"
# endpoint_ipv6 = "2001:db8::10"   # optional for static dual-stack relays
ports = [51820, 443]
listen_family = "ipv4"             # optional, default: "ipv4"
# remote_family = "ipv6"           # optional; inherits server.endpoint_family
ssh = "root@2001:db8::1"
ssh_identity = "/var/lib/awg-manager/relay_ed25519"

[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
ports = [51820, 443]
listen_family = "ipv4"
ssh_public_key = "/var/lib/awg-manager/relay_ed25519.pub"
ssh_identity = "/var/lib/awg-manager/relay_ed25519"
# Optional encrypted provider token injected as UPCLOUD_TOKEN:
# [relays.upcloud.token]
# credential = "awg-manager.upcloud-token"
```

Provision, inspect, rotate, and tear down relays directly from the CLI:

```bash
# Reconcile or inspect a static relay VPS over SSH
sudo awg-manager relay setup vps1 --dry-run
sudo awg-manager relay setup vps1
sudo awg-manager relay diff vps1

# Spin up a fresh UpCloud VM, disable its cloud firewall, provision realm/nftables,
# verify zero drift, update myhost-relay.duckdns.org, and destroy the previous VM
sudo awg-manager relay rotate upcloud --zone se-sto1

# Switch active relay DDNS without creating/deleting VMs
sudo awg-manager relay use vps1

# Destroy the ephemeral UpCloud VM + disk (€0/hr idle) and fall back DDNS to vps1
sudo awg-manager relay down upcloud

# Export a peer config or QR pointing at the rotating relay DNS name, active relay IP, or a specific relay/port
sudo awg-manager peer qr phone --relay ddns
sudo awg-manager peer conf phone --relay active
sudo awg-manager peer conf phone --relay vps1 --port 443
```

## Commands

```text
awg-manager [-c/--config PATH] [--dry-run] [--json] <command>

  init                  Create a starter config.toml (--endpoint, --endpoint-family, --ddns-domain)
  setup                 Reconcile IPv6 token, firewalld rules, and awg interface config
  doctor                Check host, forwarding, interface, firewall, and DDNS health
  sync                  Render interface config and hot-sync or restart
  params                Print derived obfuscation parameters
  seed                  Generate a random hex seed

  peer add <name>       Create a peer (--ip, --allowed-ips, --comment, --no-psk, --no-sync)
  peer rm <name>        Remove a peer (--no-sync)
  peer enable <name>    Enable a disabled peer (--no-sync)
  peer disable <name>   Disable a peer without deleting its keys or IP (--no-sync)
  peer ls               List peers with handshake and transfer stats
  peer conf <name>      Print or write (-o) client config (--relay <name|active|ddns>, --endpoint, --port)
  peer qr <name>        Print terminal QR or --png [-o FILE] (--relay <name|active|ddns>, --endpoint, --port)

  relay ls              List configured UDP relays and active cloud instances
  relay setup [name]    Provision and reconcile a Debian/Ubuntu relay VPS over SSH
  relay diff [name]     Inspect a relay VPS and diff live files/services against desired config
  relay rotate <name>   Create/provision/verify a fresh cloud relay, publish DDNS, and destroy old VM
  relay use <name>      Switch the active relay and publish its IP(s) to relay DDNS
  relay down <name>     Destroy a managed cloud relay VM + disk and fall back active DDNS

  ddns run              Run the DDNS daemon (syncs host IPv6/IPv4 and active relay IP(s))
  ddns once             Perform a single DDNS update (--relay-only for relay domains only)
  ddns status           Show DDNS config, detected IP(s), and active relay DDNS targets

  completion <shell>    Generate bash, zsh, or fish completions
  version               Print version info
```

## License

[MIT](LICENSE)
