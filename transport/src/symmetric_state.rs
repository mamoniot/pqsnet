use core::{fmt, ops::Range};

use zeroize::Zeroizing;

use crate::{KdfSuite, PublicKeySuite, SecretKeySuite, SymmetricSuite};

/* NIST SECURITY CATEGORIES */

pub const NIST_CATEGORY_1_LEN: usize = 16;
pub const NIST_CATEGORY_2_LEN: usize = 32;
pub const NIST_CATEGORY_3_LEN: usize = 24;
pub const NIST_CATEGORY_4_LEN: usize = 48;
pub const NIST_CATEGORY_5_LEN: usize = 32;
pub const NIST_CATEGORY_5_HASH_LEN: usize = 64;

/* HANDSHAKE OUTPUT DEFINITION */

const STEP_NO_IDX: usize = 0;

const CHAINING_KEY_START: usize = STEP_NO_IDX + 1;
pub const CHAINING_KEY_LEN: usize = NIST_CATEGORY_5_HASH_LEN;
const CHAINING_KEY_END: usize = CHAINING_KEY_START + CHAINING_KEY_LEN;

pub const DOMAIN_LEN: usize = CHAINING_KEY_END;
const CHAINING_DOMAIN_RANGE: Range<usize> = STEP_NO_IDX..CHAINING_KEY_END;

const CIPHER_KEY_START: usize = CHAINING_KEY_END;
pub const CIPHER_KEY_LEN: usize = NIST_CATEGORY_5_LEN;
const CIPHER_KEY_END: usize = CIPHER_KEY_START + CIPHER_KEY_LEN;
const CIPHER_KEY_RANGE: Range<usize> = CIPHER_KEY_START..CIPHER_KEY_END;

const CHANNEL_BINDING_START: usize = CIPHER_KEY_END;
const CHANNEL_BINDING_LEN: usize = NIST_CATEGORY_5_HASH_LEN;
const CHANNEL_BINDING_END: usize = CHANNEL_BINDING_START + CHANNEL_BINDING_LEN;
const CHANNEL_BINDING_RANGE: Range<usize> = CHANNEL_BINDING_START..CHANNEL_BINDING_END;

const SYMMETRIC_STATE_LEN: usize = CHANNEL_BINDING_END;
const HANDSHAKE_OUTPUT_RANGE: Range<usize> = CHAINING_KEY_START..CHANNEL_BINDING_END;

/* SPLIT OUTPUT DEFINITION */

const ALICE_KEY_START: usize = 0;
const ALICE_KEY_LEN: usize = CIPHER_KEY_LEN;
const ALICE_KEY_END: usize = ALICE_KEY_START + ALICE_KEY_LEN;
const ALICE_KEY_RANGE: Range<usize> = ALICE_KEY_START..ALICE_KEY_END;

const BOB_KEY_START: usize = ALICE_KEY_END;
const BOB_KEY_LEN: usize = CIPHER_KEY_LEN;
const BOB_KEY_END: usize = BOB_KEY_START + BOB_KEY_LEN;
const BOB_KEY_RANGE: Range<usize> = BOB_KEY_START..BOB_KEY_END;

const RESUMPTION_KEY_START: usize = BOB_KEY_END;
pub const RESUMPTION_KEY_LEN: usize = NIST_CATEGORY_5_LEN;
const RESUMPTION_KEY_END: usize = RESUMPTION_KEY_START + RESUMPTION_KEY_LEN;
const RESUMPTION_KEY_RANGE: Range<usize> = RESUMPTION_KEY_START..RESUMPTION_KEY_END;

pub const RESUMPTION_TOKEN_LEN: usize = NIST_CATEGORY_5_LEN;

const ALICE_RESUMPTION_TOKEN_START: usize = RESUMPTION_KEY_END;
const ALICE_RESUMPTION_TOKEN_LEN: usize = RESUMPTION_TOKEN_LEN;
const ALICE_RESUMPTION_TOKEN_END: usize = ALICE_RESUMPTION_TOKEN_START + ALICE_RESUMPTION_TOKEN_LEN;
const ALICE_RESUMPTION_TOKEN_RANGE: Range<usize> = ALICE_RESUMPTION_TOKEN_START..ALICE_RESUMPTION_TOKEN_END;

const BOB_RESUMPTION_TOKEN_START: usize = ALICE_RESUMPTION_TOKEN_END;
const BOB_RESUMPTION_TOKEN_LEN: usize = RESUMPTION_TOKEN_LEN;
const BOB_RESUMPTION_TOKEN_END: usize = BOB_RESUMPTION_TOKEN_START + BOB_RESUMPTION_TOKEN_LEN;
const BOB_RESUMPTION_TOKEN_RANGE: Range<usize> = BOB_RESUMPTION_TOKEN_START..BOB_RESUMPTION_TOKEN_END;

pub const KDF_OUTPUT_LEN: usize = BOB_RESUMPTION_TOKEN_END;

/* DOMAIN SEPARATION */

const HANDSHAKE_NONRESUMPTION_DOMAIN: &[u8; DOMAIN_LEN] =
    b"\0POST_QUANTUM_SECURE_NETWORK_TRANSPORT_PROTOCOL_KDF_DOMAIN\0\0\0\0\0\0\0";

const HANDSHAKE_RESUMPTION_DOMAIN: &[u8; DOMAIN_LEN] =
    b"\0POST_QUANTUM_SECURE_NETWORK_RESUMPTION_PROTOCOL_KDF_DOMAIN\0\0\0\0\0\0";

const HANDSHAKE_SIGN_DOMAIN: &[u8] = b"PQSNET_TRANSPORT_SIGNATURE";

const SPLIT_FLAG: u8 = 0b10000000;
const FALLBACK_FLAG: u8 = 0b01000000;

/* API */

#[derive(Clone)]
pub(crate) struct SymmetricState {
    buf: Zeroizing<[u8; SYMMETRIC_STATE_LEN]>,
}

#[derive(Clone)]
pub struct HandshakeKey {
    buf: Zeroizing<[u8; DOMAIN_LEN]>,
    is_alice: bool,
}

#[derive(Clone)]
pub struct SymmetricKeys {
    buf: Zeroizing<[u8; KDF_OUTPUT_LEN]>,
    is_alice: bool,
}

#[derive(Clone)]
pub struct Resumption<S: PublicKeySuite> {
    pub token: [u8; RESUMPTION_TOKEN_LEN],
    pub key: Zeroizing<[u8; RESUMPTION_KEY_LEN]>,
    pub remote_public_key: S::PublicKey,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub enum Error {
    /// The packet received was invalidly encoded.
    Invalid,
    /// The message contained in the received packet could not be authenticated.
    Inauthentic,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid => write!(f, "invalid"),
            Error::Inauthentic => write!(f, "inauthentic"),
        }
    }
}

impl core::error::Error for Error {}

impl SymmetricState {
    fn chaining_domain(&self) -> &[u8; DOMAIN_LEN] {
        self.buf[CHAINING_DOMAIN_RANGE].try_into().unwrap()
    }

    fn cipher_key(&self) -> &[u8; CIPHER_KEY_LEN] {
        self.buf[CIPHER_KEY_RANGE].try_into().unwrap()
    }

    fn channel_binding(&self) -> &[u8; CHANNEL_BINDING_LEN] {
        self.buf[CHANNEL_BINDING_RANGE].try_into().unwrap()
    }

    pub fn mix<S: SymmetricSuite>(&mut self, ctx: &mut S, shared_data: &[u8]) {
        let new_buf = Zeroizing::new(ctx.kdf(self.chaining_domain(), shared_data));

        /* SYMMETRIC STATE WRITE */

        // We want the temporary buffer to be dropped and thus zeroized on the stack.
        self.buf[HANDSHAKE_OUTPUT_RANGE].copy_from_slice(&new_buf[..]);
        self.buf[STEP_NO_IDX] += 1;
    }

    pub fn new<S: SymmetricSuite>(ctx: &mut S, is_resumption: bool, aad: &[u8]) -> Self {
        let mut ret = Self { buf: Zeroizing::new([0u8; _]) };

        /* SYMMETRIC STATE WRITE */

        ret.buf[CHAINING_DOMAIN_RANGE].copy_from_slice(if is_resumption {
            HANDSHAKE_RESUMPTION_DOMAIN
        } else {
            HANDSHAKE_NONRESUMPTION_DOMAIN
        });

        ret.mix(ctx, aad);
        ret
    }

    pub fn set_fallback(&mut self) {
        self.buf[STEP_NO_IDX] |= FALLBACK_FLAG;
    }

    pub fn encrypt_and_mix<S: SymmetricSuite>(&mut self, suite: &mut S, plaintext_and_tag: &mut [u8]) {
        suite.encrypt_in_place(
            self.cipher_key(),
            self.buf[STEP_NO_IDX],
            self.channel_binding(),
            plaintext_and_tag,
        );

        self.mix(suite, plaintext_and_tag);
    }

    pub fn decrypt_and_mix<S: SymmetricSuite>(
        &mut self,
        suite: &mut S,
        ciphertext_and_tag: &mut [u8],
    ) -> Result<(), Error> {
        let new_buf = Zeroizing::new(suite.kdf(self.chaining_domain(), ciphertext_and_tag));

        let auth = suite.decrypt_in_place(
            self.cipher_key(),
            self.buf[STEP_NO_IDX],
            self.channel_binding(),
            ciphertext_and_tag,
        );

        /* SYMMETRIC STATE WRITE */

        self.buf[HANDSHAKE_OUTPUT_RANGE].copy_from_slice(&new_buf[..]);
        self.buf[STEP_NO_IDX] += 1;

        auth.ok_or(Error::Inauthentic)
    }

    pub fn sign<'a, S: SymmetricSuite + SecretKeySuite>(
        &mut self,
        suite: &mut S,
        secret_key: S::SecretKey<'a>,
        sign_dest: &mut [u8],
    ) {
        let ciphertext_end = sign_dest.len() - suite.tag_len();

        suite.sign(
            secret_key,
            HANDSHAKE_SIGN_DOMAIN,
            self.channel_binding(),
            &mut sign_dest[..ciphertext_end],
        );

        self.encrypt_and_mix(suite, sign_dest);
    }

    pub fn verify<S: SymmetricSuite + PublicKeySuite>(
        &mut self,
        suite: &mut S,
        public_key: &mut S::PublicKey,
        sign: &mut [u8],
    ) -> Result<(), Error> {
        let sign_channel_binding = *self.channel_binding();

        self.decrypt_and_mix(suite, sign)?;

        let ciphertext_end = sign.len() - suite.tag_len();

        suite
            .verify(
                public_key,
                HANDSHAKE_SIGN_DOMAIN,
                &sign_channel_binding,
                &sign[..ciphertext_end],
            )
            .ok_or(Error::Inauthentic)
    }

    pub fn split(mut self, is_alice: bool) -> HandshakeKey {
        self.buf[STEP_NO_IDX] |= SPLIT_FLAG;
        HandshakeKey { buf: Zeroizing::new(*self.chaining_domain()), is_alice }
    }
}

impl HandshakeKey {
    pub fn derive<S: KdfSuite>(&self, ctx: &mut S) -> SymmetricKeys {
        SymmetricKeys {
            buf: Zeroizing::new(ctx.kdf(&self.buf, &[])),
            is_alice: self.is_alice,
        }
    }

    pub fn derive_with_key_material<S: KdfSuite>(&self, ctx: &mut S, key_material: &[u8]) -> SymmetricKeys {
        SymmetricKeys {
            buf: Zeroizing::new(ctx.kdf(&self.buf, key_material)),
            is_alice: self.is_alice,
        }
    }
}

impl SymmetricKeys {
    pub fn resumption_key(&self) -> &[u8; RESUMPTION_KEY_LEN] {
        (&self.buf[RESUMPTION_KEY_RANGE]).try_into().unwrap()
    }

    pub fn send_resumption_token(&self) -> &[u8; RESUMPTION_TOKEN_LEN] {
        let range = if self.is_alice {
            ALICE_RESUMPTION_TOKEN_RANGE
        } else {
            BOB_RESUMPTION_TOKEN_RANGE
        };
        (&self.buf[range]).try_into().unwrap()
    }

    pub fn recv_resumption_token(&self) -> &[u8; RESUMPTION_TOKEN_LEN] {
        let range = if self.is_alice {
            BOB_RESUMPTION_TOKEN_RANGE
        } else {
            ALICE_RESUMPTION_TOKEN_RANGE
        };
        (&self.buf[range]).try_into().unwrap()
    }

    pub fn send_resumption<S: PublicKeySuite>(&self, remote_public_key: S::PublicKey) -> Resumption<S> {
        Resumption {
            token: *self.send_resumption_token(),
            key: Zeroizing::new(*self.resumption_key()),
            remote_public_key,
        }
    }

    pub fn recv_resumption<S: PublicKeySuite>(&self, remote_public_key: S::PublicKey) -> Resumption<S> {
        Resumption {
            token: *self.recv_resumption_token(),
            key: Zeroizing::new(*self.resumption_key()),
            remote_public_key,
        }
    }

    pub fn send_key(&self) -> &[u8; CIPHER_KEY_LEN] {
        let range = if self.is_alice { ALICE_KEY_RANGE } else { BOB_KEY_RANGE };
        (&self.buf[range]).try_into().unwrap()
    }

    pub fn recv_key(&self) -> &[u8; CIPHER_KEY_LEN] {
        let range = if self.is_alice { BOB_KEY_RANGE } else { ALICE_KEY_RANGE };
        (&self.buf[range]).try_into().unwrap()
    }
}
