# archwarden

An open-source antivirus for Arch Linux. Early development (v0.1).

> `archwarden` is a working name. `OWNER` in URLs is a placeholder until the
> project has a home on GitHub.

## What works today

| Feature | Status |
|---|---|
| On-demand scanning (`archwarden scan`) | SHA-256 hash signatures, byte patterns and YARA rules |
| Real-time protection (`archwardend`) | fanotify: blocks execution of known-bad files, scans files after they are written; unchanged clean files are cached |
| Quarantine | Isolate, list and restore detected files |
| VirusTotal second opinion | `archwarden lookup` and `scan --virustotal` look up hashes; files are never uploaded |
| Pacman integration | Hook that scans files installed or upgraded by pacman |
| Signature tooling | Python `archwarden-sigtool` compiles source lists into the database |

The bundled signatures are only the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
and one YARA rule for reverse-shell scripts, so this is not yet useful
protection on its own. Point `--rules` at your own YARA rule set, and see the
roadmap.

## Layout

```
crates/archwarden-core     scan engine, signature database, quarantine (library)
crates/archwarden-cli      `archwarden` command
crates/archwarden-daemon   `archwardend` real-time daemon
tools/                     Python signature tooling (`archwarden-sigtool`)
signatures/                signature sources and the compiled database
rules/                     bundled YARA rules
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
archwarden scan --db signatures/signatures.json --rules rules ~/Downloads

# Quarantine what is found, with machine-readable output
sudo archwarden scan --quarantine --json /srv

# Manage quarantine
sudo archwarden quarantine list
sudo archwarden quarantine restore <id>

# Second opinion from VirusTotal (free API key from virustotal.com)
export VIRUSTOTAL_API_KEY=...
archwarden lookup ~/Downloads/installer.run
archwarden scan --virustotal ~/Downloads     # annotates each detection

# Real-time protection for the root mount (needs CAP_SYS_ADMIN)
sudo archwardend --db signatures/signatures.json --rules rules /
```

`ARCHWARDEN_DB`, `ARCHWARDEN_RULES` and `ARCHWARDEN_QUARANTINE` override the
default database (`/usr/share/archwarden/signatures.json`), YARA rules
directory (`/usr/share/archwarden/rules`) and quarantine directory
(`/var/lib/archwarden/quarantine`).

### VirusTotal

Only SHA-256 hashes are sent to VirusTotal; files are never uploaded, so a
file VirusTotal has not seen is reported as "hash not known". The free public
API allows 4 lookups per minute and 500 per day and is not licensed for
commercial products, which is why lookups are limited to named files and to
local detections rather than every scanned file.

## Adding signatures

Edit `signatures/hashes.txt` (`<sha256>  <Name>`) or `signatures/patterns.txt`
(`<Name>  <hex bytes>`), then rebuild the database:

```sh
archwarden-sigtool build --hashes signatures/hashes.txt \
    --patterns signatures/patterns.txt -o signatures/signatures.json
```

YARA rules go in `rules/` as `.yar` files. Detections are reported as
`YARA.<rule name>`. Every rule needs a test showing what it matches and, to
keep false positives down, what it must not match (see
`crates/archwarden-core/src/yara.rs`).

## Roadmap

- Import of ClamAV / MalwareBazaar hash feeds and community YARA rule sets
- Signed signature updates (`archwarden update`)
- Archive and compressed-file unpacking
- AUR `PKGBUILD` and install-script heuristics
- Path exclusions and signature reload for the real-time daemon
- Heuristic and behavioral detection

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
