# shonkpass

Zero-secret, deterministic password manager backed by a YubiKey (Slot 2 HMAC-SHA1).

Passwords and cryptographic keys are never stored on disk. Only optional non-secret derivation recipes (`domain`, `username`, `version`, `length`, `flags`) are saved in `~/.config/shonkpass/sites.json`.

> **Status:** Early development. YubiKey HID OTP backend (`yubikit`), `init`/paper `verify`, and the `gen` cryptographic pipeline are implemented and tested; `sites.json` storage, clipboard auto-clear, rotation, and the TUI are in progress.

## How it works

1. Combine your PIN with the site recipe (`domain`, `username`, `version`) into a length-prefixed `SHA-256` challenge before touching hardware.
2. Send the challenge to YubiKey Slot 2 (`HMAC-SHA1`, touch required).
3. Stretch the 20-byte response with `Argon2id` using a per-account `SHA-256` salt.
4. Bind `length` and charset `flags` via `HKDF-Expand`, then derive the password using `ChaCha20` rejection sampling and a Fisher-Yates shuffle.
5. Copy to clipboard with auto-clear and `zeroize` all secrets in RAM.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full pipeline, threat model notes, and diagrams.

## Planned features

- **Unified TUI (`ratatui` + `crossterm`)** for Arch Linux and Windows Terminal
- **`shonkpass init`:** generate 160-bit seed `K`, show once for paper backup, flash Primary (and optional Backup) YubiKey Slot 2, wipe RAM
- **`shonkpass gen`:** derive password from a saved recipe or manual inputs, copy, auto-clear
- **`shonkpass rotate`:** step through saved sites, copy old (`v`), copy new (`v+1`), bump version on confirmation
- **`shonkpass rotate-seed`:** migrate accounts to a new Slot 2 seed (supports both 2-YubiKey and 1-YubiKey flows)

## Linux permissions

Touch-required HMAC-SHA1 uses the USB HID OTP interface (`/dev/hidraw*`). On Linux, if `libfido2` or YubiKey udev rules are not already installed, grant session-only local user access (`TAG+="uaccess"`, rule number `< 73`):

```bash
echo 'KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", TAG+="uaccess"' | sudo tee /etc/udev/rules.d/70-yubikey-hid.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Unplug and replug the YubiKey after applying the rule.
