//! Room-level end-to-end cryptography layered inside Tor onion encryption.
//!
//! - Bootstrap handshake authentication uses a 256-bit ephemeral `RoomSecret`
//!   mixed with canonical `.onion` host and optional verbal passphrase via HKDF-SHA256.
//! - Each peer connection establishes forward secrecy (PFS) via ephemeral `X25519`
//!   key exchange (`x25519-dalek` with `ZeroizeOnDrop`) and derives directional
//!   symmetric KDF chain ratchets (`SymmetricRatchet`) plus a deterministic 3-word SAS.
//! - Post-handshake frames are padded to a fixed uniform 1024-byte plaintext size
//!   (`1040` bytes ciphertext+tag) before AEAD sealing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
const REPLAY_WINDOW_SIZE: usize = 512;

pub const PADDED_FRAME_LEN: usize = 1024;
pub const PADDED_WIRE_BODY_LEN: usize = PADDED_FRAME_LEN + TAG_LEN; // 1040
pub const MAX_PADDED_PAYLOAD_LEN: usize = PADDED_FRAME_LEN - 3; // 1021
pub const FRAME_TYPE_CHAT: u8 = 0x01;
pub const FRAME_TYPE_DUMMY: u8 = 0x02;

/// 256 distinct, clear uppercase English words for 3-word Short Authentication Strings.
pub const SAS_WORDS: [&str; 256] = [
    "ACORN",
    "ALPINE",
    "AMBER",
    "ANCHOR",
    "ANVIL",
    "APEX",
    "APPLE",
    "ARCH",
    "ARROW",
    "ASHEN",
    "ATLAS",
    "ATOM",
    "AURA",
    "AUTUMN",
    "AVALON",
    "AXIS",
    "BADGER",
    "BAKERY",
    "BAMBOO",
    "BANNER",
    "BARREL",
    "BASALT",
    "BEACON",
    "BEAVER",
    "BIRCH",
    "BISON",
    "BLADE",
    "BLAZE",
    "BLOOM",
    "BOLT",
    "BONFIRE",
    "BORDER",
    "BOULDER",
    "BRANCH",
    "BRASS",
    "BREEZE",
    "BRIDGE",
    "BRONZE",
    "BROOK",
    "BRUSH",
    "BUCKET",
    "BUFFALO",
    "CABIN",
    "CACTUS",
    "CANDLE",
    "CANYON",
    "CAPE",
    "CARBON",
    "CARGO",
    "CARPET",
    "CASTLE",
    "CEDAR",
    "CELLAR",
    "CHALK",
    "CHERRY",
    "CHESS",
    "CHIME",
    "CIPHER",
    "CITADEL",
    "CLAY",
    "CLIFF",
    "CLOAK",
    "CLOCK",
    "CLOUD",
    "CLOVER",
    "COBALT",
    "COFFEE",
    "COMET",
    "COMPASS",
    "COPPER",
    "CORAL",
    "CORNER",
    "COSMOS",
    "COTTON",
    "COUGAR",
    "CRANE",
    "CRATER",
    "CREEK",
    "CREST",
    "CROWN",
    "CRYSTAL",
    "CYPRESS",
    "DAGGER",
    "DAISY",
    "DAWN",
    "DELTA",
    "DESERT",
    "DIAMOND",
    "DIESEL",
    "DOLPHIN",
    "DOME",
    "DRAGON",
    "DRIFT",
    "DRUM",
    "DUNE",
    "EAGLE",
    "ECHO",
    "ECLIPSE",
    "ELDER",
    "EMBER",
    "EMERALD",
    "ENGINE",
    "EPOCH",
    "EQUATOR",
    "FALCON",
    "FERN",
    "FERRY",
    "FIELD",
    "FILTER",
    "FINCH",
    "FJORD",
    "FLAME",
    "FLINT",
    "FOREST",
    "FORGE",
    "FOSSIL",
    "FOUNTAIN",
    "FOX",
    "FROST",
    "GALAXY",
    "GARDEN",
    "GARNET",
    "GATEWAY",
    "GAZELLE",
    "GEYSER",
    "GLACIER",
    "GLIDER",
    "GLOBE",
    "GRANITE",
    "GRAVEL",
    "GRIFFIN",
    "GROVE",
    "HAMMER",
    "HARBOR",
    "HARVEST",
    "HAWK",
    "HAZEL",
    "HELMET",
    "HERON",
    "HICKORY",
    "HIGHWAY",
    "HORIZON",
    "HORNET",
    "HUNTER",
    "ICEBERG",
    "IGLOO",
    "INDIGO",
    "INGOT",
    "INLET",
    "IRON",
    "ISLAND",
    "IVORY",
    "JACKAL",
    "JADE",
    "JAGUAR",
    "JASPER",
    "JELLY",
    "JESTER",
    "JETTY",
    "JUNIPER",
    "KAYAK",
    "KELP",
    "KESTREL",
    "KETTLE",
    "KEYSTONE",
    "KINGDOM",
    "KITE",
    "KNIGHT",
    "LAGOON",
    "LANTERN",
    "LARCH",
    "LASER",
    "LAUREL",
    "LAVA",
    "LEDGE",
    "LEMON",
    "LEOPARD",
    "LIGHTHOUSE",
    "LILAC",
    "LINDEN",
    "LION",
    "LIZARD",
    "LOBSTER",
    "LOCUST",
    "LODGE",
    "LOTUS",
    "LUMBER",
    "LYNX",
    "MAGNET",
    "MAGPIE",
    "MAMMOTH",
    "MANGO",
    "MANOR",
    "MAPLE",
    "MARBLE",
    "MARINA",
    "MEADOW",
    "MERCURY",
    "METEOR",
    "MIRAGE",
    "MONARCH",
    "MONSOON",
    "MOON",
    "MOSS",
    "MOTH",
    "MOUNTAIN",
    "MULBERRY",
    "MUSEUM",
    "MYRTLE",
    "NARWHAL",
    "NEBULA",
    "NECTAR",
    "NEEDLE",
    "NEON",
    "NETTLE",
    "NEXUS",
    "NICKEL",
    "NIMBUS",
    "NOMAD",
    "NOODLE",
    "NORTH",
    "NUTMEG",
    "OAK",
    "OASIS",
    "OBELISK",
    "OBSIDIAN",
    "OCEAN",
    "OCTANE",
    "OLIVE",
    "OMEGA",
    "ONYX",
    "OPAL",
    "ORBIT",
    "ORCHARD",
    "ORIOLE",
    "OSPREY",
    "OTTER",
    "OWL",
    "OXIDE",
    "OXYGEN",
    "OYSTER",
    "PADDLE",
    "PALACE",
    "PANTHER",
    "PAPER",
    "PARROT",
    "PEBBLE",
    "PELICAN",
    "PENGUIN",
    "PEPPER",
    "PHOENIX",
    "PILLAR",
    "PINE",
    "PIRATE",
    "PLANET",
    "PLASMA",
];

/// Ephemeral 256-bit room secret kept strictly in RAM and zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RoomSecret([u8; KEY_LEN]);

impl RoomSecret {
    /// Generates a fresh 256-bit cryptographically random room secret.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Wraps an existing 32-byte key into a zeroizing `RoomSecret`.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the raw 32-byte secret.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for RoomSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomSecret([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    KeyDerivationFailed,
    EncryptionFailed,
    DecryptionFailed,
    FrameTooShort,
    ReplayDetected,
    NonContributoryKeyExchange,
    PayloadTooLarge,
    InvalidFrameFormat,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyDerivationFailed => write!(f, "HKDF-SHA256 key derivation failed"),
            Self::EncryptionFailed => write!(f, "ChaCha20-Poly1305 encryption failed"),
            Self::DecryptionFailed => {
                write!(
                    f,
                    "AEAD authentication/decryption failed (wrong Room Key or passphrase)"
                )
            }
            Self::FrameTooShort => write!(f, "encrypted frame shorter than nonce + Poly1305 tag"),
            Self::ReplayDetected => write!(f, "duplicate AEAD nonce detected (replay rejected)"),
            Self::NonContributoryKeyExchange => {
                write!(f, "X25519 shared secret was non-contributory (rejected)")
            }
            Self::PayloadTooLarge => {
                write!(f, "plaintext payload exceeds fixed padded frame capacity")
            }
            Self::InvalidFrameFormat => write!(f, "malformed padded frame header or length"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Normalizes an onion host string to lowercase `<id>.onion`.
pub fn canonical_onion(onion: &str) -> String {
    let trimmed = onion.trim().to_ascii_lowercase();
    if trimmed.ends_with(".onion") {
        trimmed
    } else {
        format!("{trimmed}.onion")
    }
}

/// Bounded ring-buffer of recently accepted AEAD nonces to defeat replay attacks.
struct ReplayWindow {
    entries: VecDeque<[u8; NONCE_LEN]>,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(REPLAY_WINDOW_SIZE),
        }
    }

    fn contains(&self, nonce: &[u8; NONCE_LEN]) -> bool {
        self.entries.iter().any(|item| item == nonce)
    }

    fn insert(&mut self, nonce: [u8; NONCE_LEN]) {
        if self.entries.len() >= REPLAY_WINDOW_SIZE {
            if let Some(mut evicted) = self.entries.pop_front() {
                evicted.zeroize();
            }
        }
        self.entries.push_back(nonce);
    }
}

impl Drop for ReplayWindow {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
    }
}

/// Which bootstrap key seals a handshake frame. Each direction and purpose has its own key, so
/// a frame can never be reflected back to its sender or reinterpreted as another frame type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapKey {
    /// Host -> client frames. Derived from the room secret only.
    HostToClient,
    /// Client -> host proof of room membership. Derived from the room secret only.
    ClientRoom,
    /// Client -> host proof of the passphrase. Derived from the room secret and passphrase.
    ///
    /// Only the client ever seals under this key, and the host answers a wrong guess by closing
    /// the connection, so nothing an attacker receives can be used to test passphrase guesses
    /// offline: each guess costs one connection.
    ClientPassphrase,
}

/// Room-level AEAD keys derived via HKDF-SHA256, used to authenticate the bootstrap
/// handshake and retain room context for per-connection X25519 PFS key derivation.
pub struct RoomCipher {
    host_to_client: ChaCha20Poly1305,
    client_room: ChaCha20Poly1305,
    client_passphrase: ChaCha20Poly1305,
    has_passphrase: bool,
    replay_window: Mutex<ReplayWindow>,
    room_secret: RoomSecret,
    canonical_onion: String,
    passphrase: Option<Zeroizing<String>>,
}

/// Appends the optional passphrase to `ikm` with an unambiguous length-prefixed encoding.
fn push_passphrase_block(ikm: &mut Vec<u8>, passphrase: Option<&str>) {
    match passphrase {
        Some(pass) => {
            ikm.push(0x01);
            let pass_bytes = pass.as_bytes();
            ikm.extend_from_slice(&(pass_bytes.len() as u32).to_be_bytes());
            ikm.extend_from_slice(pass_bytes);
        }
        None => ikm.push(0x00),
    }
}

fn expand_aead(hk: &Hkdf<Sha256>, info: &[u8]) -> Result<ChaCha20Poly1305, CryptoError> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, &mut *key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(ChaCha20Poly1305::new((&*key).into()))
}

impl RoomCipher {
    /// Derives the room-bound bootstrap keys from the 256-bit `RoomSecret`,
    /// canonical `.onion` host, and optional verbal passphrase.
    pub fn derive(
        secret: &RoomSecret,
        onion_host: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, CryptoError> {
        let canonical = canonical_onion(onion_host);

        let mut salt_hasher = Sha256::new();
        salt_hasher.update(b"dead-drop-salt-v2:");
        salt_hasher.update(canonical.as_bytes());
        let salt = salt_hasher.finalize();

        let normalized_pass = passphrase.filter(|p| !p.is_empty());
        let has_passphrase = normalized_pass.is_some();

        let room_hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), secret.as_bytes());
        let host_to_client = expand_aead(&room_hk, b"dead-drop/bootstrap/host-to-client/v2")?;
        let client_room = expand_aead(&room_hk, b"dead-drop/bootstrap/client-room-proof/v2")?;

        let mut pass_ikm = Zeroizing::new(Vec::with_capacity(
            KEY_LEN + 5 + normalized_pass.map_or(0, str::len),
        ));
        pass_ikm.extend_from_slice(secret.as_bytes());
        push_passphrase_block(&mut pass_ikm, normalized_pass);
        let pass_hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), &pass_ikm);
        let client_passphrase =
            expand_aead(&pass_hk, b"dead-drop/bootstrap/client-passphrase-proof/v2")?;

        Ok(Self {
            host_to_client,
            client_room,
            client_passphrase,
            has_passphrase,
            replay_window: Mutex::new(ReplayWindow::new()),
            room_secret: secret.clone(),
            canonical_onion: canonical,
            passphrase: normalized_pass.map(|p| Zeroizing::new(p.to_string())),
        })
    }

    /// Returns true if an optional verbal passphrase was mixed into HKDF-SHA256.
    pub fn has_passphrase(&self) -> bool {
        self.has_passphrase
    }

    fn aead(&self, key: BootstrapKey) -> &ChaCha20Poly1305 {
        match key {
            BootstrapKey::HostToClient => &self.host_to_client,
            BootstrapKey::ClientRoom => &self.client_room,
            BootstrapKey::ClientPassphrase => &self.client_passphrase,
        }
    }

    /// Encrypts `plaintext` with `aad` under `key` using a fresh random 96-bit nonce.
    /// Output format: `[12-byte nonce || ciphertext || 16-byte Poly1305 tag]`.
    pub fn encrypt(
        &self,
        key: BootstrapKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = self
            .aead(key)
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        nonce_bytes.zeroize();
        Ok(out)
    }

    /// Authenticates and decrypts `[12-byte nonce || ciphertext || tag]` under `key`.
    pub fn decrypt(
        &self,
        key: BootstrapKey,
        aad: &[u8],
        frame: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if frame.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::FrameTooShort);
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&frame[..NONCE_LEN]);
        let ciphertext = &frame[NONCE_LEN..];

        {
            let guard = self
                .replay_window
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.contains(&nonce_bytes) {
                nonce_bytes.zeroize();
                return Err(CryptoError::ReplayDetected);
            }
        }

        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = self
            .aead(key)
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        // Only record nonce after AEAD verification succeeds so forged frames cannot poison the cache.
        {
            let mut guard = self
                .replay_window
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(nonce_bytes);
        }
        nonce_bytes.zeroize();

        Ok(Zeroizing::new(plaintext))
    }
}

impl Drop for RoomCipher {
    fn drop(&mut self) {
        self.canonical_onion.zeroize();
        self.room_secret.zeroize();
        if let Some(mut psk) = self.passphrase.take() {
            psk.zeroize();
        }
    }
}

/// Ephemeral X25519 keypair generated per connection in RAM (`EphemeralSecret` is `ZeroizeOnDrop`).
pub struct EphemeralKeyPair {
    secret: EphemeralSecret,
    public: PublicKey,
}

/// Directional ratcheted PFS session + 3-word SAS established after X25519 handshake.
pub struct PfsSession {
    pub send: SymmetricRatchet,
    pub recv: SymmetricRatchet,
    pub sas: String,
}

impl EphemeralKeyPair {
    /// Generates a fresh ephemeral X25519 keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        // x25519-dalek 3 draws from the OS CSPRNG via `getrandom` directly.
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Returns the 32-byte X25519 public key.
    pub fn public_bytes(&self) -> [u8; KEY_LEN] {
        self.public.to_bytes()
    }

    /// Consumes the ephemeral secret to perform X25519 ECDH with `peer_pub_bytes`,
    /// deriving directional send/receive symmetric ratchets and the 3-word SAS.
    pub fn complete_pfs(
        self,
        cipher: &RoomCipher,
        peer_pub_bytes: &[u8; KEY_LEN],
        is_host: bool,
    ) -> Result<PfsSession, CryptoError> {
        let mut own_pub = self.public.to_bytes();
        let (mut host_pub, mut client_pub) = if is_host {
            (own_pub, *peer_pub_bytes)
        } else {
            (*peer_pub_bytes, own_pub)
        };
        own_pub.zeroize();

        let peer_pub = PublicKey::from(*peer_pub_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);
        if !shared.was_contributory() {
            host_pub.zeroize();
            client_pub.zeroize();
            return Err(CryptoError::NonContributoryKeyExchange);
        }

        let mut salt_buf = Zeroizing::new(Vec::with_capacity(
            22 + cipher.canonical_onion.len() + KEY_LEN * 2,
        ));
        salt_buf.extend_from_slice(b"dead-drop-pfs-salt-v2:");
        salt_buf.extend_from_slice(cipher.canonical_onion.as_bytes());
        salt_buf.extend_from_slice(&host_pub);
        salt_buf.extend_from_slice(&client_pub);
        let salt = Sha256::digest(&*salt_buf);

        let pass_len = cipher.passphrase.as_ref().map_or(0, |p| p.len());
        let mut ikm = Zeroizing::new(Vec::with_capacity(KEY_LEN * 2 + 5 + pass_len));
        ikm.extend_from_slice(cipher.room_secret.as_bytes());
        ikm.extend_from_slice(shared.as_bytes());
        if let Some(pass) = &cipher.passphrase {
            ikm.push(0x01);
            let pass_bytes = pass.as_bytes();
            ikm.extend_from_slice(&(pass_bytes.len() as u32).to_be_bytes());
            ikm.extend_from_slice(pass_bytes);
        } else {
            ikm.push(0x00);
        }

        let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), &ikm);
        let mut h2c_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut c2h_key = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(b"dead-drop/pfs/host-to-client-chain/v2", &mut *h2c_key)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        hk.expand(b"dead-drop/pfs/client-to-host-chain/v2", &mut *c2h_key)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        let (send, recv) = if is_host {
            (
                SymmetricRatchet::new(*h2c_key),
                SymmetricRatchet::new(*c2h_key),
            )
        } else {
            (
                SymmetricRatchet::new(*c2h_key),
                SymmetricRatchet::new(*h2c_key),
            )
        };

        let sas = derive_sas(
            &cipher.canonical_onion,
            &host_pub,
            &client_pub,
            shared.as_bytes(),
        )?;

        host_pub.zeroize();
        client_pub.zeroize();

        Ok(PfsSession { send, recv, sas })
    }
}

/// Derives a deterministic 3-word SAS (`WORD1-WORD2-WORD3`) over the canonical onion host,
/// both ephemeral X25519 public keys, and the X25519 ECDH shared secret.
pub fn derive_sas(
    onion_host: &str,
    host_pub: &[u8; KEY_LEN],
    client_pub: &[u8; KEY_LEN],
    shared_secret: &[u8; KEY_LEN],
) -> Result<String, CryptoError> {
    let canonical = canonical_onion(onion_host);
    let mut ikm = Zeroizing::new(Vec::with_capacity(canonical.len() + KEY_LEN * 3));
    ikm.extend_from_slice(canonical.as_bytes());
    ikm.extend_from_slice(host_pub);
    ikm.extend_from_slice(client_pub);
    ikm.extend_from_slice(shared_secret);

    let hk = Hkdf::<Sha256>::new(Some(b"dead-drop-sas-salt-v1"), &ikm);
    let mut idx = Zeroizing::new([0u8; 3]);
    hk.expand(b"dead-drop/sas-3word/v1", &mut *idx)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(format!(
        "{}-{}-{}",
        SAS_WORDS[idx[0] as usize], SAS_WORDS[idx[1] as usize], SAS_WORDS[idx[2] as usize]
    ))
}

/// Symmetric KDF chain ratchet (`HKDF-SHA256`) that derives a fresh per-frame ChaCha20-Poly1305
/// key and nonce on every sealed or opened frame and immediately zeroizes the previous chain key.
pub struct SymmetricRatchet {
    chain_key: [u8; KEY_LEN],
    step_counter: u64,
}

type RatchetStep = (
    Zeroizing<[u8; KEY_LEN]>,
    Zeroizing<[u8; KEY_LEN]>,
    [u8; NONCE_LEN],
);

impl SymmetricRatchet {
    pub fn new(initial_chain_key: [u8; KEY_LEN]) -> Self {
        Self {
            chain_key: initial_chain_key,
            step_counter: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn step_counter(&self) -> u64 {
        self.step_counter
    }

    /// Returns `(next_chain_key, message_key, nonce)` for the current step.
    fn derive_step(&self) -> Result<RatchetStep, CryptoError> {
        let step_salt = self.step_counter.to_be_bytes();
        let hk = Hkdf::<Sha256>::new(Some(&step_salt), &self.chain_key);

        let mut next_ck = Zeroizing::new([0u8; KEY_LEN]);
        let mut msg_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut nonce = [0u8; NONCE_LEN];

        hk.expand(b"dead-drop/ratchet/next-chain-key/v1", &mut *next_ck)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        hk.expand(b"dead-drop/ratchet/message-key/v1", &mut *msg_key)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        hk.expand(b"dead-drop/ratchet/message-nonce/v1", &mut nonce)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        Ok((next_ck, msg_key, nonce))
    }

    /// Seals `padded_plaintext` under the current step key, advances the ratchet, and zeroizes old state.
    pub fn seal(&mut self, aad: &[u8], padded_plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (next_ck, msg_key, mut nonce_bytes) = self.derive_step()?;
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: padded_plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        nonce_bytes.zeroize();
        self.chain_key.zeroize();
        self.chain_key.copy_from_slice(&*next_ck);
        self.step_counter = self.step_counter.wrapping_add(1);

        Ok(ciphertext)
    }

    /// Opens `ciphertext_and_tag` under the current step key, advancing the ratchet only on valid AEAD auth.
    pub fn open(
        &mut self,
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext_and_tag.len() < TAG_LEN {
            return Err(CryptoError::FrameTooShort);
        }

        let (next_ck, msg_key, mut nonce_bytes) = self.derive_step()?;
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let res = cipher.decrypt(
            nonce,
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        );
        nonce_bytes.zeroize();

        let plaintext = res.map_err(|_| CryptoError::DecryptionFailed)?;

        self.chain_key.zeroize();
        self.chain_key.copy_from_slice(&*next_ck);
        self.step_counter = self.step_counter.wrapping_add(1);

        Ok(Zeroizing::new(plaintext))
    }
}

impl Drop for SymmetricRatchet {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.step_counter = 0;
    }
}

/// Decoded contents of a fixed-size `1024`-byte padded frame.
#[derive(Debug, PartialEq, Eq)]
pub enum UnpaddedFrame {
    Chat(Zeroizing<Vec<u8>>),
    Dummy,
}

/// Pads an encoded chat/control packet to exactly `PADDED_FRAME_LEN` (`1024`) bytes
/// with random padding bytes.
pub fn pad_chat_frame(payload: &[u8]) -> Result<Zeroizing<[u8; PADDED_FRAME_LEN]>, CryptoError> {
    if payload.len() > MAX_PADDED_PAYLOAD_LEN {
        return Err(CryptoError::PayloadTooLarge);
    }
    let mut buf = Zeroizing::new([0u8; PADDED_FRAME_LEN]);
    buf[0] = FRAME_TYPE_CHAT;
    buf[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    buf[3..3 + payload.len()].copy_from_slice(payload);
    OsRng.fill_bytes(&mut buf[3 + payload.len()..]);
    Ok(buf)
}

/// Constructs a `1024`-byte random dummy/chaff frame.
pub fn pad_dummy_frame() -> Zeroizing<[u8; PADDED_FRAME_LEN]> {
    let mut buf = Zeroizing::new([0u8; PADDED_FRAME_LEN]);
    buf[0] = FRAME_TYPE_DUMMY;
    buf[1..3].copy_from_slice(&0u16.to_be_bytes());
    OsRng.fill_bytes(&mut buf[3..]);
    buf
}

/// Parses a `1024`-byte decrypted padded frame into either `Chat(payload)` or `Dummy`.
pub fn unpad_frame(padded: &[u8]) -> Result<UnpaddedFrame, CryptoError> {
    if padded.len() != PADDED_FRAME_LEN {
        return Err(CryptoError::InvalidFrameFormat);
    }
    let payload_len = u16::from_be_bytes([padded[1], padded[2]]) as usize;
    if payload_len > MAX_PADDED_PAYLOAD_LEN {
        return Err(CryptoError::InvalidFrameFormat);
    }
    match padded[0] {
        FRAME_TYPE_CHAT => Ok(UnpaddedFrame::Chat(Zeroizing::new(
            padded[3..3 + payload_len].to_vec(),
        ))),
        FRAME_TYPE_DUMMY => Ok(UnpaddedFrame::Dummy),
        _ => Err(CryptoError::InvalidFrameFormat),
    }
}

/// Computes the 32-byte challenge response tag binding the challenge and both ephemeral X25519 keys.
pub fn compute_handshake_auth_tag(
    challenge: &[u8; 32],
    host_pub: &[u8; KEY_LEN],
    client_pub: &[u8; KEY_LEN],
) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(18 + 32 * 3));
    buf.extend_from_slice(b"dead-drop-auth-v3:");
    buf.extend_from_slice(challenge);
    buf.extend_from_slice(host_pub);
    buf.extend_from_slice(client_pub);
    let digest = Sha256::digest(&*buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the 32-byte tag that proves knowledge of the passphrase for this handshake. It is
/// sealed under `BootstrapKey::ClientPassphrase`, so only a client holding the right passphrase
/// can produce a frame the host accepts.
pub fn compute_passphrase_proof_tag(
    challenge: &[u8; 32],
    host_pub: &[u8; KEY_LEN],
    client_pub: &[u8; KEY_LEN],
) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(24 + 32 * 3));
    buf.extend_from_slice(b"dead-drop-pass-proof-v2:");
    buf.extend_from_slice(challenge);
    buf.extend_from_slice(host_pub);
    buf.extend_from_slice(client_pub);
    let digest = Sha256::digest(&*buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compares two 32-byte tags without an early exit.
pub fn tags_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const TEST_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    const OTHER_ONION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion";

    #[test]
    fn roundtrip_and_none_empty_passphrase_equivalence() {
        let secret = RoomSecret::generate();
        let c1 = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let c2 = RoomCipher::derive(&secret, &TEST_ONION.to_uppercase(), Some("")).unwrap();

        let aad = b"frame-len-42";
        let frame = c1
            .encrypt(BootstrapKey::ClientPassphrase, aad, b"meet at 0300")
            .unwrap();
        let plain = c2
            .decrypt(BootstrapKey::ClientPassphrase, aad, &frame)
            .unwrap();
        assert_eq!(&*plain, b"meet at 0300");
        assert!(!c1.has_passphrase());
    }

    #[test]
    fn passphrase_and_onion_binding_enforced() {
        let secret = RoomSecret::generate();
        let host = RoomCipher::derive(&secret, TEST_ONION, Some("amber-fox")).unwrap();
        let wrong_pass = RoomCipher::derive(&secret, TEST_ONION, Some("wrong-fox")).unwrap();
        let no_pass = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let wrong_onion = RoomCipher::derive(&secret, OTHER_ONION, Some("amber-fox")).unwrap();
        assert!(host.has_passphrase());

        // Passphrase proofs only open with the same passphrase and onion.
        let ct = wrong_pass
            .encrypt(BootstrapKey::ClientPassphrase, b"aad", b"payload")
            .unwrap();
        assert_eq!(
            host.decrypt(BootstrapKey::ClientPassphrase, b"aad", &ct)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
        let ct = no_pass
            .encrypt(BootstrapKey::ClientPassphrase, b"aad", b"payload")
            .unwrap();
        assert_eq!(
            host.decrypt(BootstrapKey::ClientPassphrase, b"aad", &ct)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
        let ct = wrong_onion
            .encrypt(BootstrapKey::ClientRoom, b"aad", b"payload")
            .unwrap();
        assert_eq!(
            host.decrypt(BootstrapKey::ClientRoom, b"aad", &ct)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
        let ct = host
            .encrypt(BootstrapKey::ClientPassphrase, b"aad", b"payload")
            .unwrap();
        assert_eq!(
            host.decrypt(BootstrapKey::ClientPassphrase, b"tampered-aad", &ct)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    /// Frames the host sends must not depend on the passphrase: otherwise anyone holding the
    /// Room Key could record one and test passphrase guesses offline.
    #[test]
    fn host_frames_are_independent_of_passphrase() {
        let secret = RoomSecret::generate();
        let host = RoomCipher::derive(&secret, TEST_ONION, Some("amber-fox")).unwrap();
        let guesser = RoomCipher::derive(&secret, TEST_ONION, Some("any-guess")).unwrap();

        let ct = host
            .encrypt(BootstrapKey::HostToClient, b"aad", b"challenge")
            .unwrap();
        // Every guess opens it equally, so it carries no information about the passphrase.
        assert_eq!(
            &*guesser
                .decrypt(BootstrapKey::HostToClient, b"aad", &ct)
                .unwrap(),
            b"challenge"
        );
    }

    #[test]
    fn bootstrap_keys_are_separated_by_direction_and_purpose() {
        let secret = RoomSecret::generate();
        let a = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let keys = [
            BootstrapKey::HostToClient,
            BootstrapKey::ClientRoom,
            BootstrapKey::ClientPassphrase,
        ];
        for seal in keys {
            let ct = a.encrypt(seal, b"aad", b"frame").unwrap();
            for open in keys {
                // Fresh receiver each time: a successful open records the nonce for replay
                // protection, which would mask the result of the next attempt.
                let b = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
                let res = b.decrypt(open, b"aad", &ct);
                if seal == open {
                    assert!(res.is_ok(), "{seal:?} should open under itself");
                } else {
                    assert_eq!(res.unwrap_err(), CryptoError::DecryptionFailed);
                }
            }
        }
    }

    #[test]
    fn replay_protection_rejects_duplicate_nonces() {
        let secret = RoomSecret::generate();
        let sender = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let receiver = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();

        let ct = sender
            .encrypt(BootstrapKey::HostToClient, b"aad", b"once")
            .unwrap();
        let ok = receiver
            .decrypt(BootstrapKey::HostToClient, b"aad", &ct)
            .unwrap();
        assert_eq!(&*ok, b"once");

        let replay = receiver
            .decrypt(BootstrapKey::HostToClient, b"aad", &ct)
            .unwrap_err();
        assert_eq!(replay, CryptoError::ReplayDetected);
    }

    #[test]
    fn room_secret_zeroize_clears_bytes() {
        let mut secret = RoomSecret::from_bytes([0xAB; KEY_LEN]);
        assert_eq!(secret.as_bytes(), &[0xAB; KEY_LEN]);
        secret.zeroize();
        assert_eq!(secret.as_bytes(), &[0u8; KEY_LEN]);

        let auth = compute_handshake_auth_tag(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let pass = compute_passphrase_proof_tag(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        assert_ne!(auth, pass);
        assert!(tags_equal(&auth, &auth));
        assert!(!tags_equal(&auth, &pass));
    }

    #[test]
    fn sas_wordlist_has_256_unique_uppercase_words() {
        let set: HashSet<&str> = SAS_WORDS.iter().copied().collect();
        assert_eq!(set.len(), 256);
        for word in SAS_WORDS {
            assert!(!word.is_empty());
            assert_eq!(word, word.to_ascii_uppercase());
        }
    }

    #[test]
    fn x25519_pfs_and_sas_match_and_mitm_mismatch() {
        let secret = RoomSecret::generate();
        let host_cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();
        let client_cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();

        let host_eph = EphemeralKeyPair::generate();
        let client_eph = EphemeralKeyPair::generate();
        let host_pub = host_eph.public_bytes();
        let client_pub = client_eph.public_bytes();

        let mut host_sess = host_eph
            .complete_pfs(&host_cipher, &client_pub, true)
            .unwrap();
        let mut client_sess = client_eph
            .complete_pfs(&client_cipher, &host_pub, false)
            .unwrap();

        assert_eq!(host_sess.sas, client_sess.sas);
        assert_eq!(host_sess.sas.split('-').count(), 3);

        // Directional ratcheted communication works
        let padded = pad_chat_frame(b"hello pfs").unwrap();
        let ct = host_sess.send.seal(b"1040", &*padded).unwrap();
        let opened = client_sess.recv.open(b"1040", &ct).unwrap();
        assert_eq!(
            unpad_frame(&opened).unwrap(),
            UnpaddedFrame::Chat(Zeroizing::new(b"hello pfs".to_vec()))
        );

        // Tampered / MITM ephemeral key produces different SAS and incompatible keys
        let mitm_eph = EphemeralKeyPair::generate();
        let mitm_pub = mitm_eph.public_bytes();
        let real_host = EphemeralKeyPair::generate();
        let real_client = EphemeralKeyPair::generate();
        let real_host_pub = real_host.public_bytes();

        let mut host_mitm = real_host
            .complete_pfs(&host_cipher, &mitm_pub, true)
            .unwrap();
        let mut client_mitm = real_client
            .complete_pfs(&client_cipher, &real_host_pub, false)
            .unwrap();

        assert_ne!(host_mitm.sas, client_mitm.sas);
        let ct_mitm = host_mitm
            .send
            .seal(b"1040", &*pad_chat_frame(b"secret").unwrap())
            .unwrap();
        assert_eq!(
            client_mitm.recv.open(b"1040", &ct_mitm).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn symmetric_ratchet_advances_and_rejects_old_keys() {
        let mut sender = SymmetricRatchet::new([0x42; KEY_LEN]);
        let mut receiver = SymmetricRatchet::new([0x42; KEY_LEN]);

        let p1 = pad_chat_frame(b"msg-1").unwrap();
        let p2 = pad_chat_frame(b"msg-2").unwrap();

        let ct1 = sender.seal(b"aad", &*p1).unwrap();
        let ct2 = sender.seal(b"aad", &*p2).unwrap();
        assert_eq!(sender.step_counter(), 2);

        // Same plaintext sealed twice produces distinct ciphertexts under advancing keys
        let mut s_dup = SymmetricRatchet::new([0x42; KEY_LEN]);
        let _ = s_dup.seal(b"aad", &*p1).unwrap();
        let ct2_alt = s_dup.seal(b"aad", &*p1).unwrap();
        assert_ne!(ct1, ct2_alt);

        // Receiver opens ct1 -> ratchet advances -> replaying ct1 now fails!
        let dec1 = receiver.open(b"aad", &ct1).unwrap();
        assert_eq!(
            unpad_frame(&dec1).unwrap(),
            UnpaddedFrame::Chat(Zeroizing::new(b"msg-1".to_vec()))
        );
        assert_eq!(receiver.step_counter(), 1);
        assert_eq!(
            receiver.open(b"aad", &ct1).unwrap_err(),
            CryptoError::DecryptionFailed
        );
        // Failed decrypt must NOT have corrupted step_counter: ct2 still opens cleanly
        assert_eq!(receiver.step_counter(), 1);
        let dec2 = receiver.open(b"aad", &ct2).unwrap();
        assert_eq!(
            unpad_frame(&dec2).unwrap(),
            UnpaddedFrame::Chat(Zeroizing::new(b"msg-2".to_vec()))
        );
        assert_eq!(receiver.step_counter(), 2);
    }

    #[test]
    fn fixed_size_padding_uniform_ciphertext_length() {
        let mut ratchet = SymmetricRatchet::new([0x7E; KEY_LEN]);

        let tiny = pad_chat_frame(b"a").unwrap();
        let large = pad_chat_frame(&vec![b'X'; 900]).unwrap();
        let dummy = pad_dummy_frame();

        assert_eq!(tiny.len(), PADDED_FRAME_LEN);
        assert_eq!(large.len(), PADDED_FRAME_LEN);
        assert_eq!(dummy.len(), PADDED_FRAME_LEN);

        let ct_tiny = ratchet.seal(b"1040", &*tiny).unwrap();
        let ct_large = ratchet.seal(b"1040", &*large).unwrap();
        let ct_dummy = ratchet.seal(b"1040", &*dummy).unwrap();

        assert_eq!(ct_tiny.len(), PADDED_WIRE_BODY_LEN);
        assert_eq!(ct_large.len(), PADDED_WIRE_BODY_LEN);
        assert_eq!(ct_dummy.len(), PADDED_WIRE_BODY_LEN);

        assert_eq!(unpad_frame(&*dummy).unwrap(), UnpaddedFrame::Dummy);
    }
}
