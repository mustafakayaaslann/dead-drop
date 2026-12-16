# dead-drop threat model

This document states what dead-drop is designed to protect against, what it is not, and what it assumes. If a claim in the README seems to contradict this file, this file wins.

dead-drop is experimental and has not been independently audited. Treat everything below as design intent backed by tests, not as a guarantee.

## Architecture in one paragraph

One participant (the **host**) starts a room. dead-drop asks the local Tor daemon to publish an ephemeral v3 onion service and prints a **Room Key**: the onion address plus a random 256-bit room secret, encoded as Base58 or a QR code. Other participants (**clients**) connect to that onion service through Tor. Each client runs a handshake with the host that is authenticated by the room secret, checks the optional spoken passphrase with a PAKE (CPace), performs a fresh X25519 key exchange, and derives per-direction symmetric ratchets. The host relays every message between clients. It is a hub, not a mesh.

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

**In scope.** The handshake is encrypted and authenticated with keys derived from the room secret and the onion address. Without the secret, a connection fails the handshake and is dropped. Replayed handshake frames are rejected, and each direction uses its own key, so frames cannot be reflected.

Such an attacker can still open connections. The host runs at most 8 unauthenticated handshakes at once and drops the rest, Tor closes any circuit that opens more than 8 streams to the room, and repeated security notices are coalesced so a flood cannot bury real messages. Failed handshakes from outsiders do **not** count towards the passphrase lockout below, so they cannot lock legitimate users out.

### 3. Someone who obtains the Room Key (screenshot, shoulder-surfing, leaked `.key` file, clipboard history)

**Partly in scope.** The Room Key is enough to join. Defences:

- **Passphrase** (`--ask-passphrase`): an extra secret, agreed verbally. A stolen Room Key alone then fails the handshake. The passphrase is checked with **CPace**, a password-authenticated key exchange: it is never used as an encryption key and nothing sent over the wire can be used to test guesses offline, not even by someone who controls the onion service. Each guess costs a fresh connection, and after **5 wrong passphrases** from Room Key holders the room locks itself and the host is warned that the Room Key may have leaked. A predictable phrase can still be guessed within those 5 tries, so use one that is not.
- **Room locking**: `--max-peers` locks the room automatically once full; `/lock` does it manually. A locked room refuses new connections.
- **SAS check**: every client–host link has a 3-word Short Authentication String. Compare it out-of-band (in person or by voice). A mismatch means someone is in the middle.
- **Join notices**: every join is announced to everyone in the room.

Someone who holds both the Room Key and the passphrase, and joins before the room is locked, is a legitimate participant as far as the software can tell.

### 4. Man-in-the-middle on a client–host link

**Mostly handled by Tor; the SAS is a backstop.** Tor authenticates the onion service, so getting between a client and the host requires the onion's private key or control of the host's Tor daemon. Holding only the Room Key does not let anyone sit in the middle; the realistic Room Key threat is joining as an extra participant (see 3), which the SAS does not detect but join notices and locking do.

If the onion or the host's Tor *is* compromised, compare the SAS words. They are derived from the whole handshake transcript (onion, session id, both sides' X25519 and CPace values) and both key exchange results. The host **commits** to its values before it sees the client's, and the client picks its values before it sees the host's, so an attacker in the middle cannot search for keys that produce matching words: each attempt has a 1 in 16.7 million (2^-24) chance, and a failed attempt shows up as mismatched words. A client aborts if the host's revealed values do not match its commitment.

An attacker in the middle would also need the passphrase, if one is set: without it CPace fails and the host sees a wrong-passphrase attempt.

### 5. A malicious or compromised host

**Out of scope.** The host decrypts every message and re-encrypts it for each client. It can read, drop, reorder, delay, or forge messages from any alias. Clients cannot verify each other directly: each SAS covers only that client's link to the host. **Only join rooms run by someone you trust, on a machine you trust.**

### 6. Compromise of a key during or after a session

**Partly in scope.**

- **After the session (forward secrecy):** each connection uses fresh ephemeral X25519 keys, and the symmetric ratchet discards each key after use. Recorded traffic cannot be decrypted later by stealing the room secret, as long as the ephemeral keys and ratchet state were gone from memory.
- **During the session:** there is no DH ratchet. If an attacker reads a chain key from memory mid-session, they can derive every later message key on that link until it closes. There is no post-compromise recovery (unlike the Signal Double Ratchet).

### 7. Forensic examination of the device afterwards

**Partly in scope.** dead-drop writes nothing to disk except an explicit `/export`, which only creates a new file (it never overwrites or follows an existing path) with mode 0600 on Unix. Keys, chain keys, the Room Key, scrollback and input buffers are zeroized on `/clear`, TTL expiry, idle timeout, `Ctrl+B` (decoy) and `Ctrl+Q` (panic wipe). The UI draws message bodies, the Room Key and the input box from the app's own buffers instead of copying them every frame, and a Room Key passed with `--join` is wiped right after it is decoded.

The idle timeout (Dead Man's Switch) counts only **local** key presses: other people chatting does not keep an unattended session open. Time the machine spends suspended counts towards both message TTLs and the idle timeout (detected by comparing the wall clock with the monotonic clock), and queued messages that outlive the TTL are dropped instead of being sent late.

If a background task crashes, the session is wiped and the program exits; a crash in the UI thread purges the screen and scrollback before the error is printed.

Not covered:

- **Swap and hibernation files.** Memory is not locked (`mlock`), so the OS may page secrets to disk before they are zeroized.
- **Crash dumps.** Core dumps or Windows error reports may capture process memory.
- **Copies outside the process.** Zeroization cannot reach the terminal emulator's own scrollback, `tmux`/`screen` history, clipboard managers or OS clipboard history, screen recorders, or a `.key` file once written.
- **Rust and library internals.** Some intermediate copies made by the standard library, the async runtime, the TUI library or the terminal event queue may not be zeroized. The input box and secret prompts are allocated once at a fixed size so typing does not leave reallocated copies.
- **Command-line arguments.** `--join`, `--passphrase` and `--tor-password` are visible to other local users (`ps`, `/proc`) and may land in shell history. Use `--ask-join` or `--join-file`, `--ask-passphrase`, and Tor cookie authentication or `--ask-tor-password` instead.
- **Windows file permissions.** An exported `.key` file inherits the folder's permissions on Windows.
- **Decoy mode** is a quick cover screen, not a hiding place: the process is still called `dead-drop` in the process list.

### 8. A malicious participant

**In scope.** A participant controls only the text of their own messages: the host stamps every relayed message with the sender's real alias and ignores control packets from clients. All message text is stripped of terminal control characters (ESC, CR, BEL and the rest) and invisible formatting characters (bidi overrides, zero-width characters) on the host before relaying, on each client on receipt, and again before display, so a participant cannot move the cursor, forge lines or notices, change window titles or write to the clipboard through escape sequences. Oversized messages are rejected instead of breaking relays for everyone else.

### 9. Compromised endpoint (malware, keylogger, someone with your unlocked machine)

**Out of scope.** No chat application can protect messages on a device the attacker controls.

### 10. Denial of service

**Partly in scope.** Connection floods from outsiders are limited as described in 2. Every per-peer send queue is capped at 256 messages, with or without chaff, so a peer that stops reading cannot make the host's memory grow. A participant can still flood the room with messages (there is no per-participant rate limit), and Tor itself can be blocked or degraded.

## Assumptions

- The local Tor daemon is genuine and listening on loopback (dead-drop refuses non-loopback ControlPort and SOCKS addresses). dead-drop authenticates with **SAFECOOKIE**: the ControlPort must prove it can read Tor's cookie before dead-drop sends anything derived from it, and the cookie file must be exactly 32 bytes, so a program impersonating Tor on a shared machine cannot steal the cookie or other files. A ControlPort password (`--tor-password`) has no such protection and is sent to whoever is listening.
- The OS random number generator is sound.
- The Room Key travels to participants over a channel the adversary does not control (in person, QR code, USB stick).
- The host is trusted (see 5).

## Cryptographic summary

| Purpose | Construction |
|---|---|
| Handshake encryption | ChaCha20-Poly1305 with random 96-bit nonces; one key per direction from HKDF-SHA256(room secret, salt = SHA-256(onion)); the passphrase is never part of these keys |
| Handshake flow | host → `challenge, commit(host values)`; client → `X25519 + CPace values`; host → `values`; client → `key confirmation` |
| Passphrase check | CPace on ristretto255 (SHA-512 hash-to-group over HKDF(room secret ‖ passphrase), onion and session id); client key confirmation, auto-lock after 5 failures |
| Key agreement | X25519 ephemeral–ephemeral (non-contributory results rejected) alongside CPace (identity and reflected values rejected) |
| Session keys | HKDF-SHA256 over room secret, X25519 result and CPace result, salted with a hash of the full transcript; separate host→client and client→host chains |
| Per-message keys | HKDF-SHA256 symmetric chain ratchet; chain key replaced after every frame |
| Frame format | 1024-byte padded plaintext → 1040-byte ciphertext, length prefix as AAD |
| SAS | 3 words × 8 bits = 24 bits from the same HKDF; the host's values are committed (SHA-256) before the client's are sent |
| Tor ControlPort | SAFECOOKIE (HMAC-SHA256 challenge–response with server proof first); plain COOKIE is never used |

## Reporting

Report vulnerabilities privately through GitHub's "Report a vulnerability" button on the repository. Please do not open public issues for security problems.
