# dead-drop threat model

This document states what dead-drop is designed to protect against, what it is not, and what it assumes. If a claim in the README seems to contradict this file, this file wins.

dead-drop is experimental and has not been independently audited. Treat everything below as design intent backed by tests, not as a guarantee.

## Architecture in one paragraph

One participant (the **host**) starts a room. dead-drop asks the local Tor daemon to publish an ephemeral v3 onion service and prints a **Room Key**: the onion address plus a random 256-bit room secret, encoded as Base58 or a QR code. Other participants (**clients**) connect to that onion service through Tor. Each client runs a handshake with the host that is authenticated by the room secret (and an optional spoken passphrase), performs a fresh X25519 key exchange, and derives per-direction symmetric ratchets. The host relays every message between clients. It is a hub, not a mesh.

## Assets

| Asset | Where it lives |
|---|---|
| Message contents | RAM of every participant, including the host |
| Who is talking to whom | Visible to the host; hidden from the network by Tor |
| Room Key | Shown on screen, optionally copied to the clipboard or exported to a `.key` file |
| Participants' IP addresses | Known to their own Tor client only |

## Adversaries and what dead-drop does about them

### 1. Passive network observer (ISP, Wi-Fi owner, local network)

**In scope.** All traffic goes through Tor. The observer sees that you use Tor, not which onion service you reach. Inside Tor, every frame after the handshake is padded to the same size (1040 bytes on the wire). With chaff enabled (the default), each connection sends exactly one frame per interval in each direction, so the frame count and timing do not reveal when someone types.

**Limits.** The observer still sees *that* you are connected and for how long. With chaff disabled (`--chaff-interval 0`), message timing leaks. A global adversary who can watch both ends of a Tor circuit is outside Tor's own threat model and therefore outside this one.

### 2. Someone who obtains the onion address but not the room secret

**In scope.** The handshake is encrypted and authenticated with a key derived from the room secret, the onion address, and the optional passphrase. Without the secret, a connection fails the handshake and is dropped. Replayed handshake frames are rejected.

### 3. Someone who obtains the Room Key (screenshot, shoulder-surfing, leaked `.key` file, clipboard history)

**Partly in scope.** The Room Key is enough to join. Defences:

- **Passphrase** (`--ask-passphrase`): an extra secret, agreed verbally, mixed into key derivation. A stolen Room Key alone then fails the handshake.
- **Room locking**: `--max-peers` locks the room automatically once full; `/lock` does it manually. A locked room refuses new connections.
- **SAS check**: every client–host link has a 3-word Short Authentication String. Compare it out-of-band (in person or by voice). A mismatch means someone is in the middle.
- **Join notices**: every join is announced to everyone in the room.

Someone who holds both the Room Key and the passphrase, and joins before the room is locked, is a legitimate participant as far as the software can tell.

### 4. Man-in-the-middle on a client–host link

**In scope, if users compare SAS words.** The SAS covers the onion address, both ephemeral public keys, and the shared secret, so an active attacker who substitutes keys produces different words on each side. Without the room secret an attacker cannot complete the handshake at all; the SAS mainly protects against an attacker who has the Room Key.

### 5. A malicious or compromised host

**Out of scope.** The host decrypts every message and re-encrypts it for each client. It can read, drop, reorder, delay, or forge messages from any alias. Clients cannot verify each other directly: each SAS covers only that client's link to the host. **Only join rooms run by someone you trust, on a machine you trust.**

### 6. Compromise of a key during or after a session

**Partly in scope.**

- **After the session (forward secrecy):** each connection uses fresh ephemeral X25519 keys, and the symmetric ratchet discards each key after use. Recorded traffic cannot be decrypted later by stealing the room secret, as long as the ephemeral keys and ratchet state were gone from memory.
- **During the session:** there is no DH ratchet. If an attacker reads a chain key from memory mid-session, they can derive every later message key on that link until it closes. There is no post-compromise recovery (unlike the Signal Double Ratchet).

### 7. Forensic examination of the device afterwards

**Partly in scope.** dead-drop writes nothing to disk except an explicit `/export`. Keys, chain keys, the Room Key, scrollback and input buffers are zeroized on `/clear`, TTL expiry, idle timeout, `Ctrl+B` (decoy) and `Ctrl+Q` (panic wipe).

Not covered:

- **Swap and hibernation files.** Memory is not locked (`mlock`), so the OS may page secrets to disk before they are zeroized.
- **Crash dumps.** Core dumps or Windows error reports may capture process memory.
- **Copies outside the process.** Zeroization cannot reach the terminal emulator's own scrollback, `tmux`/`screen` history, clipboard managers or OS clipboard history, screen recorders, or a `.key` file once written.
- **Rust and library internals.** Some intermediate copies made by the standard library, the async runtime or the TUI library may not be zeroized.

### 8. Compromised endpoint (malware, keylogger, someone with your unlocked machine)

**Out of scope.** No chat application can protect messages on a device the attacker controls.

### 9. Denial of service

**Mostly out of scope.** Anyone who knows the onion address can open connections that fail the handshake (each is dropped after a timeout). A participant can flood the room; per-peer send queues are capped (oldest messages are dropped past 256) but there is no rate limiting. Tor itself can be blocked or degraded.

## Assumptions

- The local Tor daemon is genuine and listening on loopback (dead-drop refuses non-loopback ControlPort and SOCKS addresses).
- The OS random number generator is sound.
- The Room Key travels to participants over a channel the adversary does not control (in person, QR code, USB stick).
- Participants actually compare SAS words when it matters.
- The host is trusted (see 5).

## Cryptographic summary

| Purpose | Construction |
|---|---|
| Handshake encryption | ChaCha20-Poly1305, key = HKDF-SHA256(room secret ‖ passphrase, salt = SHA-256(onion)) |
| Key agreement | X25519 ephemeral–ephemeral, non-contributory results rejected |
| Session keys | HKDF-SHA256 over room secret, shared secret and passphrase, salted with the onion and both public keys; separate host→client and client→host chains |
| Per-message keys | HKDF-SHA256 symmetric chain ratchet; chain key replaced after every frame |
| Frame format | 1024-byte padded plaintext → 1040-byte ciphertext, length prefix as AAD |
| SAS | 3 words × 8 bits = 24 bits, from HKDF-SHA256 over onion, both public keys and shared secret |

## Reporting

Report vulnerabilities privately through GitHub's "Report a vulnerability" button on the repository. Please do not open public issues for security problems.
