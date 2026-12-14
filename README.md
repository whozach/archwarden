# archwarden

An open-source antivirus for Arch Linux. Early development (v0.1).

> `archwarden` is a working name. `OWNER` in URLs is a placeholder until the
> project has a home on GitHub.

## What works today

| Feature | Status |
|---|---|
| On-demand scanning (`archwarden scan`) | SHA-256 hash and byte-pattern signatures |
| Real-time protection (`archwardend`) | fanotify: blocks execution of known-bad files, scans files after they are written |
| Quarantine | Isolate, list and restore detected files |
| Pacman integration | Hook that scans files installed or upgraded by pacman |
| Signature tooling | Python `archwarden-sigtool` compiles source lists into the database |

The bundled database contains only the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/),
so this is not yet useful protection. See the roadmap.

## Layout

```
crates/archwarden-core     scan engine, signature database, quarantine (library)
crates/archwarden-cli      `archwarden` command
crates/archwarden-daemon   `archwardend` real-time daemon
tools/                     Python signature tooling (`archwarden-sigtool`)
signatures/                signature sources and the compiled database
packaging/                 PKGBUILD, pacman hook, systemd unit
```

## Build and test

```sh
cargo build --release
cargo test --workspace

pip install -e "tools[dev]"
pytest tools
```

## Usage

```sh
# Scan a directory (exit status: 0 clean, 1 detection, 2 error)
archwarden scan --db signatures/signatures.json ~/Downloads

# Quarantine what is found, with machine-readable output
sudo archwarden scan --quarantine --json /srv

# Manage quarantine
sudo archwarden quarantine list
sudo archwarden quarantine restore <id>

# Real-time protection for the root mount (needs CAP_SYS_ADMIN)
sudo archwardend --db signatures/signatures.json /
```

`ARCHWARDEN_DB` and `ARCHWARDEN_QUARANTINE` override the default database
(`/usr/share/archwarden/signatures.json`) and quarantine directory
(`/var/lib/archwarden/quarantine`).

## Adding signatures

Edit `signatures/hashes.txt` (`<sha256>  <Name>`) or `signatures/patterns.txt`
(`<Name>  <hex bytes>`), then rebuild the database:

```sh
archwarden-sigtool build --hashes signatures/hashes.txt \
    --patterns signatures/patterns.txt -o signatures/signatures.json
```

## Roadmap

- YARA rule support (via `yara-x`) and import of ClamAV / MalwareBazaar hash feeds
- Signed signature updates (`archwarden update`)
- Archive and compressed-file unpacking
- AUR `PKGBUILD` and install-script heuristics
- Verdict cache and exclusions for the real-time daemon
- Heuristic and behavioral detection

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
