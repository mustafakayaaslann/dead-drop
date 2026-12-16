//! Room-level end-to-end cryptography layered inside Tor onion encryption.
//!
//! - Bootstrap handshake frames are sealed with keys derived from the 256-bit `RoomSecret`
//!   and the canonical `.onion` host via HKDF-SHA256, one key per direction.
//! - The optional verbal passphrase is checked with CPace (a balanced PAKE over
//!   ristretto255), so neither a Room Key holder nor a fake host can test guesses offline.
//! - Each connection runs ephemeral `X25519` alongside CPace; the host commits to both of
//!   its public values before seeing the client's, so the 3-word SAS cannot be ground.
//! - Directional symmetric KDF chain ratchets (`SymmetricRatchet`) protect every frame.
//! - Post-handshake frames are padded to a fixed uniform 1024-byte plaintext size
//!   (`1040` bytes ciphertext+tag) before AEAD sealing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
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
    PakeFailed,
    CommitmentMismatch,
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
            Self::PakeFailed => write!(f, "CPace key exchange failed (invalid peer value)"),
            Self::CommitmentMismatch => {
                write!(f, "host key did not match its commitment (possible MITM)")
            }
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

/// Which bootstrap key seals a handshake frame. Each direction has its own key, so a frame
/// can never be reflected back to its sender. Both depend on the room secret only: the
/// passphrase is never used as a symmetric key, only as the CPace password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapKey {
    /// Host -> client frames.
    HostToClient,
    /// Client -> host frames.
    ClientRoom,
}

/// Room-level AEAD keys derived via HKDF-SHA256, used to authenticate the bootstrap
/// handshake, plus the CPace password and room context for per-connection key derivation.
pub struct RoomCipher {
    host_to_client: ChaCha20Poly1305,
    client_room: ChaCha20Poly1305,
    has_passphrase: bool,
    replay_window: Mutex<ReplayWindow>,
    room_secret: RoomSecret,
    canonical_onion: String,
    /// CPace password: HKDF over the room secret and the passphrase block.
    pake_password: Zeroizing<[u8; KEY_LEN]>,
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

/// Feeds `data` into `hasher` with a 4-byte length prefix, so concatenations are unambiguous.
fn lv_update<D: Digest>(hasher: &mut D, data: &[u8]) {
    hasher.update((data.len() as u32).to_be_bytes());
    hasher.update(data);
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
        let host_to_client = expand_aead(&room_hk, b"dead-drop/bootstrap/host-to-client/v3")?;
        let client_room = expand_aead(&room_hk, b"dead-drop/bootstrap/client-to-host/v3")?;

        let mut pass_ikm = Zeroizing::new(Vec::with_capacity(
            KEY_LEN + 5 + normalized_pass.map_or(0, str::len),
        ));
        pass_ikm.extend_from_slice(secret.as_bytes());
        push_passphrase_block(&mut pass_ikm, normalized_pass);
        let pass_hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), &pass_ikm);
        let mut pake_password = Zeroizing::new([0u8; KEY_LEN]);
        pass_hk
            .expand(b"dead-drop/cpace/password/v1", &mut *pake_password)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        Ok(Self {
            host_to_client,
            client_room,
            has_passphrase,
            replay_window: Mutex::new(ReplayWindow::new()),
            room_secret: secret.clone(),
            canonical_onion: canonical,
            pake_password,
        })
    }

    /// Returns true if an optional verbal passphrase is part of the CPace password.
    pub fn has_passphrase(&self) -> bool {
        self.has_passphrase
    }

    fn aead(&self, key: BootstrapKey) -> &ChaCha20Poly1305 {
        match key {
            BootstrapKey::HostToClient => &self.host_to_client,
            BootstrapKey::ClientRoom => &self.client_room,
        }
    }

    /// CPace generator for one handshake: a hash of the password, the onion (channel
    /// identifier) and the host's random challenge (session id), mapped onto ristretto255.
    fn cpace_generator(&self, sid: &[u8; 32]) -> RistrettoPoint {
        let mut hasher = Sha512::new();
        lv_update(&mut hasher, b"dead-drop/CPace-ristretto255-SHA512/v1");
        lv_update(&mut hasher, &*self.pake_password);
        lv_update(&mut hasher, self.canonical_onion.as_bytes());
        lv_update(&mut hasher, sid);
        let mut wide = Zeroizing::new([0u8; 64]);
        wide.copy_from_slice(&hasher.finalize());
        RistrettoPoint::from_uniform_bytes(&wide)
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
    }
}

/// Per-connection ephemeral secrets: an X25519 keypair (`EphemeralSecret` is `ZeroizeOnDrop`)
/// and a CPace scalar, both bound to one handshake's session id.
pub struct EphemeralKeyPair {
    secret: EphemeralSecret,
    public: PublicKey,
    pake_scalar: Zeroizing<Scalar>,
    pake_public: [u8; KEY_LEN],
    sid: [u8; 32],
}

/// Directional ratcheted session, the 3-word SAS and the client's key-confirmation tag.
pub struct PfsSession {
    pub send: SymmetricRatchet,
    pub recv: SymmetricRatchet,
    pub sas: String,
    /// The client sends this and the host compares it. It only matches when both sides used
    /// the same room secret and passphrase, which is how a wrong passphrase is detected.
    pub client_confirm: [u8; 32],
}

impl EphemeralKeyPair {
    /// Generates fresh X25519 and CPace secrets from the OS CSPRNG for the handshake whose
    /// host challenge is `sid`.
    pub fn generate(cipher: &RoomCipher, sid: &[u8; 32]) -> Self {
        // x25519-dalek 3 draws from the OS CSPRNG via `getrandom` directly.
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);

        let mut wide = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *wide);
        let pake_scalar = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        let pake_public = (cipher.cpace_generator(sid) * *pake_scalar)
            .compress()
            .to_bytes();

        Self {
            secret,
            public,
            pake_scalar,
            pake_public,
            sid: *sid,
        }
    }

    /// Returns the 32-byte X25519 public key.
    pub fn public_bytes(&self) -> [u8; KEY_LEN] {
        self.public.to_bytes()
    }

    /// Returns the 32-byte CPace public value.
    pub fn pake_public(&self) -> [u8; KEY_LEN] {
        self.pake_public
    }

    /// Consumes the ephemeral secrets: runs X25519 and CPace against the peer's values and
    /// derives the directional ratchets, the SAS and the key-confirmation tag from both
    /// results, the room secret and the full handshake transcript.
    pub fn complete_pfs(
        self,
        cipher: &RoomCipher,
        peer_pub_bytes: &[u8; KEY_LEN],
        peer_pake_bytes: &[u8; KEY_LEN],
        is_host: bool,
    ) -> Result<PfsSession, CryptoError> {
        let own_pub = self.public.to_bytes();
        let (host_pub, client_pub) = if is_host {
            (own_pub, *peer_pub_bytes)
        } else {
            (*peer_pub_bytes, own_pub)
        };
        let (host_pake, client_pake) = if is_host {
            (self.pake_public, *peer_pake_bytes)
        } else {
            (*peer_pake_bytes, self.pake_public)
        };

        // CPace: K = own scalar * peer value. A reflected, malformed or low-order value is
        // rejected; ristretto255 has no small subgroup, so only the identity needs checking.
        if peer_pake_bytes == &self.pake_public {
            return Err(CryptoError::PakeFailed);
        }
        let peer_point = CompressedRistretto(*peer_pake_bytes)
            .decompress()
            .ok_or(CryptoError::PakeFailed)?;
        let pake_shared = peer_point * *self.pake_scalar;
        if pake_shared.is_identity() {
            return Err(CryptoError::PakeFailed);
        }
        let pake_shared = Zeroizing::new(pake_shared.compress().to_bytes());

        let peer_pub = PublicKey::from(*peer_pub_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributoryKeyExchange);
        }

        let mut th = Sha256::new();
        lv_update(&mut th, b"dead-drop/transcript/v3");
        lv_update(&mut th, cipher.canonical_onion.as_bytes());
        lv_update(&mut th, &self.sid);
        lv_update(&mut th, &host_pub);
        lv_update(&mut th, &host_pake);
        lv_update(&mut th, &client_pub);
        lv_update(&mut th, &client_pake);
        let transcript = th.finalize();

        let mut ikm = Zeroizing::new(Vec::with_capacity(KEY_LEN * 3));
        ikm.extend_from_slice(cipher.room_secret.as_bytes());
        ikm.extend_from_slice(shared.as_bytes());
        ikm.extend_from_slice(&*pake_shared);

        let hk = Hkdf::<Sha256>::new(Some(transcript.as_slice()), &ikm);
        let mut h2c_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut c2h_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut client_confirm = [0u8; 32];
        let mut sas_idx = Zeroizing::new([0u8; 3]);
        for (info, out) in [
            (
                &b"dead-drop/pfs/host-to-client-chain/v3"[..],
                &mut h2c_key[..],
            ),
            (
                &b"dead-drop/pfs/client-to-host-chain/v3"[..],
                &mut c2h_key[..],
            ),
            (
                &b"dead-drop/pfs/client-confirm/v3"[..],
                &mut client_confirm[..],
            ),
            (&b"dead-drop/sas-3word/v3"[..], &mut sas_idx[..]),
        ] {
            hk.expand(info, out)
                .map_err(|_| CryptoError::KeyDerivationFailed)?;
        }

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

        Ok(PfsSession {
            send,
            recv,
            sas: sas_words(&sas_idx),
            client_confirm,
        })
    }
}

/// Formats three bytes as a `WORD1-WORD2-WORD3` Short Authentication String.
fn sas_words(idx: &[u8; 3]) -> String {
    format!(
        "{}-{}-{}",
        SAS_WORDS[idx[0] as usize], SAS_WORDS[idx[1] as usize], SAS_WORDS[idx[2] as usize]
    )
}

/// The host's commitment to its X25519 and CPace public values, sent before it sees the
/// client's. Because the host cannot change its values afterwards and the client picks its
/// own before seeing them, an active attacker gets one 2^-24 chance per attempt at matching
/// SAS words instead of being able to search for a collision.
pub fn host_commitment(
    sid: &[u8; 32],
    host_pub: &[u8; KEY_LEN],
    host_pake: &[u8; KEY_LEN],
) -> [u8; 32] {
    let mut h = Sha256::new();
    lv_update(&mut h, b"dead-drop/host-commitment/v1");
    lv_update(&mut h, sid);
    lv_update(&mut h, host_pub);
    lv_update(&mut h, host_pake);
    h.finalize().into()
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

/// Computes the 32-byte tag that binds the client's hello to this handshake's challenge and
/// the host's commitment, so it cannot be replayed into another handshake.
pub fn compute_handshake_auth_tag(
    challenge: &[u8; 32],
    host_commit: &[u8; 32],
    client_pub: &[u8; KEY_LEN],
    client_pake: &[u8; KEY_LEN],
) -> [u8; 32] {
    let mut h = Sha256::new();
    lv_update(&mut h, b"dead-drop/client-auth/v4");
    lv_update(&mut h, challenge);
    lv_update(&mut h, host_commit);
    lv_update(&mut h, client_pub);
    lv_update(&mut h, client_pake);
    h.finalize().into()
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
            .encrypt(BootstrapKey::ClientRoom, aad, b"meet at 0300")
            .unwrap();
        let plain = c2.decrypt(BootstrapKey::ClientRoom, aad, &frame).unwrap();
        assert_eq!(&*plain, b"meet at 0300");
        assert!(!c1.has_passphrase());
    }

    #[test]
    fn onion_binding_and_aad_enforced() {
        let secret = RoomSecret::generate();
        let host = RoomCipher::derive(&secret, TEST_ONION, Some("amber-fox")).unwrap();
        let wrong_onion = RoomCipher::derive(&secret, OTHER_ONION, Some("amber-fox")).unwrap();
        let other_secret =
            RoomCipher::derive(&RoomSecret::generate(), TEST_ONION, Some("amber-fox")).unwrap();
        assert!(host.has_passphrase());

        for sender in [&wrong_onion, &other_secret] {
            let ct = sender
                .encrypt(BootstrapKey::ClientRoom, b"aad", b"payload")
                .unwrap();
            assert_eq!(
                host.decrypt(BootstrapKey::ClientRoom, b"aad", &ct)
                    .unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }
        let ct = host
            .encrypt(BootstrapKey::ClientRoom, b"aad", b"payload")
            .unwrap();
        assert_eq!(
            host.decrypt(BootstrapKey::ClientRoom, b"tampered-aad", &ct)
                .unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    /// Bootstrap frames must not depend on the passphrase: otherwise anyone holding the Room
    /// Key could record one and test passphrase guesses offline.
    #[test]
    fn bootstrap_frames_are_independent_of_passphrase() {
        let secret = RoomSecret::generate();
        let host = RoomCipher::derive(&secret, TEST_ONION, Some("amber-fox")).unwrap();
        for key in [BootstrapKey::HostToClient, BootstrapKey::ClientRoom] {
            let ct = host.encrypt(key, b"aad", b"frame").unwrap();
            let guesser = RoomCipher::derive(&secret, TEST_ONION, Some("any-guess")).unwrap();
            assert_eq!(&*guesser.decrypt(key, b"aad", &ct).unwrap(), b"frame");
        }
    }

    #[test]
    fn bootstrap_keys_are_separated_by_direction() {
        let secret = RoomSecret::generate();
        let a = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let keys = [BootstrapKey::HostToClient, BootstrapKey::ClientRoom];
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

        let auth = compute_handshake_auth_tag(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32]);
        let other = compute_handshake_auth_tag(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x45; 32]);
        assert!(tags_equal(&auth, &auth));
        assert!(!tags_equal(&auth, &other));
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

    /// Runs both sides of the key exchange and returns (host, client) sessions.
    fn handshake(
        host_cipher: &RoomCipher,
        client_cipher: &RoomCipher,
    ) -> (
        Result<PfsSession, CryptoError>,
        Result<PfsSession, CryptoError>,
    ) {
        let mut sid = [0u8; 32];
        OsRng.fill_bytes(&mut sid);
        let host = EphemeralKeyPair::generate(host_cipher, &sid);
        let client = EphemeralKeyPair::generate(client_cipher, &sid);
        let (hp, hk) = (host.public_bytes(), host.pake_public());
        let (cp, ck) = (client.public_bytes(), client.pake_public());
        (
            host.complete_pfs(host_cipher, &cp, &ck, true),
            client.complete_pfs(client_cipher, &hp, &hk, false),
        )
    }

    #[test]
    fn x25519_cpace_session_and_sas_match_and_mitm_mismatch() {
        let secret = RoomSecret::generate();
        let host_cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();
        let client_cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();

        let (host_sess, client_sess) = handshake(&host_cipher, &client_cipher);
        let (mut host_sess, mut client_sess) = (host_sess.unwrap(), client_sess.unwrap());
        assert_eq!(host_sess.sas, client_sess.sas);
        assert_eq!(host_sess.sas.split('-').count(), 3);
        assert!(tags_equal(
            &host_sess.client_confirm,
            &client_sess.client_confirm
        ));

        // Directional ratcheted communication works
        let padded = pad_chat_frame(b"hello pfs").unwrap();
        let ct = host_sess.send.seal(b"1040", &*padded).unwrap();
        let opened = client_sess.recv.open(b"1040", &ct).unwrap();
        assert_eq!(
            unpad_frame(&opened).unwrap(),
            UnpaddedFrame::Chat(Zeroizing::new(b"hello pfs".to_vec()))
        );

        // An attacker who substitutes its own values produces different SAS and keys.
        let sid = [9u8; 32];
        let real_host = EphemeralKeyPair::generate(&host_cipher, &sid);
        let real_client = EphemeralKeyPair::generate(&client_cipher, &sid);
        let mitm = EphemeralKeyPair::generate(&client_cipher, &sid);
        let (mp, mk) = (mitm.public_bytes(), mitm.pake_public());
        let (rp, rk) = (real_host.public_bytes(), real_host.pake_public());
        let mut host_mitm = real_host
            .complete_pfs(&host_cipher, &mp, &mk, true)
            .unwrap();
        let mut client_mitm = real_client
            .complete_pfs(&client_cipher, &rp, &rk, false)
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

    /// A wrong passphrase gives a different confirmation tag and different keys, so the host
    /// detects it and the two sides cannot talk.
    #[test]
    fn cpace_wrong_passphrase_is_detected() {
        let secret = RoomSecret::generate();
        let host_cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();
        for wrong in [Some("verbenA"), Some("guess"), None] {
            let client_cipher = RoomCipher::derive(&secret, TEST_ONION, wrong).unwrap();
            let (h, c) = handshake(&host_cipher, &client_cipher);
            let (h, c) = (h.unwrap(), c.unwrap());
            assert!(!tags_equal(&h.client_confirm, &c.client_confirm));
        }
        // No passphrase on either side still works.
        let a = RoomCipher::derive(&secret, TEST_ONION, None).unwrap();
        let b = RoomCipher::derive(&secret, TEST_ONION, Some("")).unwrap();
        let (h, c) = handshake(&a, &b);
        assert!(tags_equal(
            &h.unwrap().client_confirm,
            &c.unwrap().client_confirm
        ));
    }

    /// The CPace public value must look the same whatever the passphrase is: it is a random
    /// group element either way, so it reveals nothing that could be used to test guesses.
    #[test]
    fn cpace_values_differ_per_handshake_and_reject_bad_points() {
        let secret = RoomSecret::generate();
        let cipher = RoomCipher::derive(&secret, TEST_ONION, Some("verbena")).unwrap();
        let sid = [3u8; 32];
        let a = EphemeralKeyPair::generate(&cipher, &sid);
        let b = EphemeralKeyPair::generate(&cipher, &sid);
        assert_ne!(a.pake_public(), b.pake_public());
        let bp = b.public_bytes();

        // The identity point (all zeros), an invalid encoding and a reflected value are refused.
        for case in 0..3 {
            let k = EphemeralKeyPair::generate(&cipher, &sid);
            let bad = match case {
                0 => [0u8; 32],
                1 => [0xFF; 32],
                _ => k.pake_public(),
            };
            assert_eq!(
                k.complete_pfs(&cipher, &bp, &bad, true).err(),
                Some(CryptoError::PakeFailed)
            );
        }
        drop(a);
    }

    #[test]
    fn host_commitment_binds_both_values_and_the_session() {
        let base = host_commitment(&[1; 32], &[2; 32], &[3; 32]);
        assert_ne!(base, host_commitment(&[0; 32], &[2; 32], &[3; 32]));
        assert_ne!(base, host_commitment(&[1; 32], &[0; 32], &[3; 32]));
        assert_ne!(base, host_commitment(&[1; 32], &[2; 32], &[0; 32]));
        assert_eq!(base, host_commitment(&[1; 32], &[2; 32], &[3; 32]));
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
