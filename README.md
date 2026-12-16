# dead-drop

Privacy-focused, identity-less, RAM-only terminal (TUI) dead-drop chat routed strictly over Tor with forward-secure X25519 key exchange, symmetric key ratcheting, fixed-size padded traffic analysis resistance, and configurable room locking.

> [!CAUTION]
> **Experimental (0.3.0). Not independently audited. Do not rely on it where your safety or freedom is at stake.**
> The cryptographic protocol is custom-built on standard primitives and has not been reviewed by a third party. The test suite runs over loopback TCP; the Tor path has had limited real-world testing. If you need a vetted secure messenger, use one that has been audited.
>
> Read [THREAT_MODEL.md](THREAT_MODEL.md) for what dead-drop does and does not protect against. Report vulnerabilities privately through GitHub's "Report a vulnerability" button, not in public issues.

## Security Model
- **No Identities / No Persistence:** No accounts, profiles, contact lists, logs, or chat history on disk. All participants receive ephemeral session aliases (`anon-1`, `anon-2`, ...).
- **Zero IP Leakage:** Loopback addresses (`127.0.0.1` / `::1`) are enforced for Tor ControlPort (`9051`) and Tor SOCKS5 (`9050`). Client connections refuse any non-v3-`.onion` destination and resolve `.onion` names strictly inside Tor SOCKS5.
- **Double-Layer Encryption + Ephemeral X25519 PFS + Ratcheting:**
  1. Tor ephemeral ED25519-V3 onion service (`ADD_ONION NEW:ED25519-V3 Flags=DiscardPK`).
  2. Bootstrap room authentication (`RoomSecret` + canonical `.onion` host via `HKDF-SHA256`, with directional keys), then a fresh per-connection `X25519` exchange run alongside **CPace** (a PAKE on ristretto255) for the optional passphrase, so guesses can never be tested offline (the room auto-locks after 5 wrong passphrases). The host commits to its values before seeing the client's, so the 3-word Short Authentication String (`SAS`) cannot be ground by a man in the middle. Both results feed directional `HKDF-SHA256` symmetric KDF chain ratchets (`ChaCha20-Poly1305`).
- **Traffic-Analysis Resistance:** Every post-handshake frame (real chat or dummy chaff) is padded with random bytes to a uniform `1024`-byte plaintext (`1040` bytes ciphertext+tag). With chaff enabled (`--chaff-interval`, default `3000` ms) each connection emits exactly one frame per tick in each direction: a queued message if there is one, otherwise a dummy. Real messages therefore wait up to one interval (and queue behind each other in busy rooms) but never change the frame rate on the wire. `--chaff-interval 0` disables chaff and sends messages immediately.
- **Trust Model (Hub):** The host relays all traffic. Encryption is end-to-end between each client and the host, not between clients: the host sees every message in plaintext, and each SAS verifies only that client's link to the host. Only join rooms whose host you trust.
- **Hostile-Participant Safety:** Message text is stripped of terminal control and invisible formatting characters on the host, on every client and before display, so no participant can inject escape sequences into another's terminal. Unauthenticated handshakes are capped and floods are coalesced.
- **OpSec & Memory Hygiene:** Sensitive keys, chain keys, tokens, chat scrollback entries, and input buffers are zeroized (`zeroize`) on `/clear`, TTL expiration (`--ttl`), idle Dead Man's Switch (`--idle-timeout`), `Ctrl+B` Decoy Mode, and `Ctrl+Q` Panic Wipe.

---

## Kali Linux Tor ControlPort Setup

1. Install Tor (and optional clipboard tools `xclip` or `wl-clipboard` for `/copy`):
   ```bash
   sudo apt update && sudo apt install -y tor xclip
   ```
2. Enable `ControlPort 9051` and `CookieAuthentication 1` in `/etc/tor/torrc`:
   ```text
   SocksPort 127.0.0.1:9050
   ControlPort 127.0.0.1:9051
   CookieAuthentication 1
   CookieAuthFileGroupReadable 1
   ```
   dead-drop authenticates with **SAFECOOKIE** (challenge–response), so it never sends the cookie itself and refuses a fake ControlPort.
   *(Alternatively, generate a password hash with `tor --hash-password "your-pass"`, uncomment `HashedControlPassword`, and run `dead-drop --ask-tor-password`. A password is sent in clear text to whatever listens on the port, so prefer the cookie.)*
3. Add your Kali user to the `debian-tor` group so `dead-drop` can read `/run/tor/control.authcookie` without running as root:
   ```bash
   sudo usermod -aG debian-tor "$USER"
   sudo systemctl enable --now tor
   sudo systemctl restart tor
   ```
   Log out and back in (or run `newgrp debian-tor`) for the group membership to take effect.

---

## Build & Usage

```bash
cargo build --release
```

### Host an ephemeral room
```bash
# Auto-lock after 2 participants, 3s dummy traffic, 30s message TTL, 10m idle wipe:
./target/release/dead-drop --max-peers 2 --chaff-interval 3000 --ttl 30 --idle-timeout 600

# With an optional verbal passphrase (recommended via --ask-passphrase):
./target/release/dead-drop --max-peers 2 --ask-passphrase
```

### Offline Handoff & Joining
- Inside the TUI, run `/token` to display the Base58 Room Key + QR code, or `/token --copy` / `/copy` to copy to the system clipboard with automatic wipe after 15 seconds.
- Run `/export /media/usb/drop.key` to write the Room Key to a USB drive. It only creates a new file (mode `0600` on Unix) and refuses to overwrite an existing one.
- Join immediately from a USB `.key` file, or type the Room Key at a hidden prompt:
  ```bash
  ./target/release/dead-drop --join-file /media/usb/drop.key --ask-passphrase
  ./target/release/dead-drop --ask-join --ask-passphrase
  ```
  Avoid `--join <KEY>`, `--passphrase` and `--tor-password` on shared machines: command-line arguments are visible to other users and saved in shell history.

### Controls & Commands
- `/token [--copy]` — Display Base58 Room Key + Unicode QR code (optionally copy & auto-wipe)
- `/copy` — Copy Room Key to system clipboard (auto-wipes after 15s)
- `/sas` — Display 3-word Short Authentication Strings (`WORD1-WORD2-WORD3`) for all connected peers
- `/ttl [seconds|off]` — Show or update self-destructing message TTL
- `/export <path>` — Export `.key` file (only disk write in the app)
- `/join <token> [passphrase]` / `/join-file <path> [passphrase]` — Join a room
- `/lock` / `/unlock` — Host controls to drop or admit new Tor connections
- `/passphrase [phrase]` — Set or clear the verbal passphrase (CPace PAKE) in RAM
- `/clear` — Zeroize and clear chat buffer
- `/quit` — Cleanly tear down the onion service and exit
- **`Ctrl+B`** — **Decoy Mode**: immediately executes full RAM zeroization + Tor `DEL_ONION` teardown and switches the terminal to a fake `htop` view (press `q` or `Ctrl+C` to exit)
- **`Ctrl+Q`** — **Panic Wipe**: immediately zeroizes RAM buffers/keys, tears down the ephemeral Tor service, purges the terminal buffer, and exits.
