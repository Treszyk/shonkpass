# Architecture

## Overview

`shonkpass` derives site passwords deterministically from a hardware-bound 160-bit seed `K` (stored write-only in YubiKey Slot 2), a user PIN, and non-secret per-site parameters.

## Initialization (`init`)

![shonkpass init flow](diagrams/shonkpass_init.svg)

- Checks Slot 2 status first (`ykman` / `yubikit`) and refuses to silently overwrite an existing configuration. Never touches Slot 1.
- Generates a 20-byte (160-bit) seed `K` in `Zeroizing` RAM, displays it once for offline paper backup, and flashes Slot 2 with `HMAC-SHA1` and Touch Required enabled.
- Optionally flashes the same `K` to a backup YubiKey before wiping RAM.

## Derivation Pipeline (`gen`)

![shonkpass gen flow](diagrams/shonkpass_gen.svg)

### Invariants

- **Length-prefix encoding:** All variable-length fields are encoded as `len(x) || x` before hashing to prevent concatenation collisions (`"ab"+"c"` vs `"a"+"bc"`).
- **Pre-hardware PIN mixing:** `challenge = SHA-256("shonkpass:v1" || len_prefixed(pin, domain, user, v))` (32 bytes). Hashing the PIN *before* the YubiKey means every PIN guess requires a physical YubiKey round-trip and touch.
- **Per-account salt:** `salt = SHA-256("shonkpass:argon2" || len_prefixed(domain, user, v))` isolates KDF spaces across accounts.
- **Output normalization:** Rejection sampling avoids modulo bias; at least 2 characters from each enabled class (uppercase, lowercase, digits, symbols) are enforced when `n >= 2 * enabled_classes`, followed by a deterministic Fisher-Yates shuffle.
- **Typo-check tag (optional):** A 4-hex tag derived via `HKDF-Expand(prk, "shonkpass:tag:v2")` (after Argon2id, so it cannot shortcut PIN guessing) catches mistyped PINs without storing any secret.
- **Memory & clipboard:** Intermediates are wrapped in `zeroize`; clipboard contents are cleared after a short timeout.

## Storage (`~/.config/shonkpass/sites.json`)

Stores only non-secret per-site recipes and version history:

```json
{
  "sites": [
    {
      "domain": "example.com",
      "username": "user@example.com",
      "current_version": 2,
      "versions": [
        { "version": 1, "length": 16, "flags": ["letters", "digits", "symbols"] },
        { "version": 2, "length": 20, "flags": ["letters", "digits"] }
      ]
    }
  ]
}
```

## Rotation Flows

- **`rotate`:** Iterates over saved recipes, derives `v` (old) then `v + 1` (new), and appends the new version + updates `current_version` in `sites.json` only after user confirmation.
- **`rotate-seed`:**
  - *2 YubiKeys:* Tap old key (`v`), tap new key (`v` under new seed), then re-flash primary key when done.
  - *1 YubiKey:* Verify the typed old paper seed against the plugged-in key on a dummy challenge *before* overwriting Slot 2, then derive old passwords in RAM and new passwords from the YubiKey before wiping RAM.

## Hardware Backend & Distribution

- **Abstraction (`YubiKeyBackend`):** YubiKey operations (Slot 2 status check, challenge-response, flashing) sit behind a small Rust trait, isolating the `yubikit` SDK (`1.0.0-beta.x`) and allowing an in-memory mock backend for `cargo test`.
- **Cross-platform builds:**
  - **Arch Linux / AUR:** Single Rust binary (`cargo`) with `pcsclite` + `ccid` runtime dependencies (no Python `yubikey-manager` needed).
  - **Windows:** Standalone `shonkpass.exe` (via `cargo install` or GitHub Releases) using built-in Windows smartcard/HID support.
