# awg-manager

CLI and dynamic DNS daemon for running an [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) VPN host on Linux.

- Manages server keys, peers, obfuscation parameters (`S1`/`S2`/`H1`–`H4`, optional `S3`/`S4`/`I1`–`I5`), and live `awg syncconf` updates.
- Exports client configs and terminal/PNG QR codes.
- Includes a Netlink-driven DuckDNS daemon and runtime host setup (`firewalld`, NetworkManager IPv6 token, `awg0` sync).

## Requirements

- Linux with `amneziawg-tools` and either `amneziawg-dkms` or `amneziawg-go`
- Optional: `firewalld`, `NetworkManager`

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
sudo awg-manager init --endpoint vpn.example.org
sudo $EDITOR /etc/awg-manager/config.toml

# 2. Preview and apply runtime host setup (IPv6 token, firewalld, awg0 config)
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

`awg-manager` loads configuration from `--config`, `$AWG_MANAGER_CONFIG`, `/etc/awg-manager/config.toml`, or `~/.config/awg-manager/config.toml`. See [examples/config.toml](examples/config.toml) for all options.

Keys and peer state are stored separately in `/var/lib/awg-manager/state.json` (`0600`).

### Dynamic DNS

Enable `[ddns]` in `config.toml` and configure one token source under `[ddns.token]`: `credential` (`systemd-creds`), `file`, `env`, or `command`.

Both `awg-manager-ddns.service` units ship with `LoadCredentialEncrypted=awg-manager.ddns-token` (ignored if absent):

```bash
printf '%s' "$DUCKDNS_TOKEN" | sudo systemd-creds encrypt --name=awg-manager.ddns-token - /etc/credstore.encrypted/awg-manager.ddns-token
```

```toml
[ddns]
enabled = true
domains = ["myhost"]

[ddns.token]
credential = "awg-manager.ddns-token"
```

Then enable the system unit (or `--user` for interactive `pass`/GPG setups):

```bash
sudo systemctl enable --now awg-manager-ddns.service
```

## Commands

```text
awg-manager [-c/--config PATH] [--dry-run] [--json] <command>

  init                  Create a starter config.toml
  setup                 Reconcile IPv6 token, firewalld rules, and awg interface config
  doctor                Check host, forwarding, interface, firewall, and DDNS health
  sync                  Render interface config and hot-sync or restart
  params                Print derived obfuscation parameters
  seed                  Generate a random hex seed

  peer add <name>       Create a peer (--ip, --allowed-ips, --comment, --no-psk, --no-sync)
  peer rm <name>        Remove a peer
  peer enable <name>    Enable a disabled peer
  peer disable <name>   Disable a peer without deleting its keys or IP
  peer ls               List peers with handshake and transfer stats
  peer conf <name>      Print or write (-o) client config
  peer qr <name>        Print terminal QR or --png [-o FILE]

  ddns run              Run the DDNS daemon
  ddns once             Perform a single DDNS update
  ddns status           Show DDNS config and detected IP(s)

  completion <shell>    Generate bash, zsh, or fish completions
  version               Print version info
```

## License

[MIT](LICENSE)
