use core::{fmt, ops::Range};

use zeroize::Zeroizing;

use crate::{PublicKey, SecretKey, SymmetricCtx};

/* NIST SECURITY CATEGORIES */

pub const NIST_CATEGORY_1_LEN: usize = 16;
pub const NIST_CATEGORY_2_LEN: usize = 32;
pub const NIST_CATEGORY_3_LEN: usize = 24;
pub const NIST_CATEGORY_4_LEN: usize = 48;
pub const NIST_CATEGORY_5_LEN: usize = 32;
pub const NIST_CATEGORY_5_HASH_LEN: usize = 64;

/* HANDSHAKE OUTPUT DEFINITION */

const CHAINING_KEY_START: usize = 0;
pub const CHAINING_KEY_LEN: usize = NIST_CATEGORY_5_HASH_LEN;
const CHAINING_KEY_END: usize = CHAINING_KEY_START + CHAINING_KEY_LEN;
const CHAINING_KEY_RANGE: Range<usize> = CHAINING_KEY_START..CHAINING_KEY_END;

const CIPHER_KEY_START: usize = CHAINING_KEY_END;
pub const CIPHER_KEY_LEN: usize = NIST_CATEGORY_5_LEN;
const CIPHER_KEY_END: usize = CIPHER_KEY_START + CIPHER_KEY_LEN;
const CIPHER_KEY_RANGE: Range<usize> = CIPHER_KEY_START..CIPHER_KEY_END;

const CHANNEL_BINDING_START: usize = CIPHER_KEY_END;
const CHANNEL_BINDING_LEN: usize = NIST_CATEGORY_5_HASH_LEN;
const CHANNEL_BINDING_END: usize = CHANNEL_BINDING_START + CHANNEL_BINDING_LEN;
const CHANNEL_BINDING_RANGE: Range<usize> = CHANNEL_BINDING_START..CHANNEL_BINDING_END;

const HANDSHAKE_OUTPUT_LEN: usize = CHANNEL_BINDING_END;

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

const SPLIT_OUTPUT_LEN: usize = BOB_RESUMPTION_TOKEN_END;

/* DOMAIN SEPARATION */

const HANDSHAKE_SALT: &[u8] = b"PQSNET_TRANSPORT_PROTOCOL";

const HANDSHAKE_SIGN: [u8; 22] = *b"PQSNET_TRANSPORT_SIGN\0";

const RESUMPTION_FLAG: u8 = 0b10000000;

const FALLBACK_FLAG: u8 = 0b01000000;

/* API */

#[derive(Clone)]
pub(crate) struct SymmetricState {
    buf: Zeroizing<[u8; HANDSHAKE_OUTPUT_LEN]>,
    step_no: u8,
}

#[derive(Clone)]
pub struct SymmetricKeys {
    buf: Zeroizing<[u8; SPLIT_OUTPUT_LEN]>,
    is_alice: bool,
}

#[derive(Clone)]
pub struct Resumption<P: PublicKey> {
    pub token: [u8; RESUMPTION_TOKEN_LEN],
    pub key: Zeroizing<[u8; RESUMPTION_KEY_LEN]>,
    pub remote_public_key: P,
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
    fn chaining_key(&self) -> &[u8; CHAINING_KEY_LEN] {
        self.buf[CHAINING_KEY_RANGE].try_into().unwrap()
    }

    fn cipher_key(&self) -> &[u8; CIPHER_KEY_LEN] {
        self.buf[CIPHER_KEY_RANGE].try_into().unwrap()
    }

    fn channel_binding(&self) -> &[u8; CHANNEL_BINDING_LEN] {
        self.buf[CHANNEL_BINDING_RANGE].try_into().unwrap()
    }

    pub fn mix<C: SymmetricCtx>(&mut self, ctx: &mut C, shared_data: &[u8]) {
        let mut new_buf = Zeroizing::new([0; HANDSHAKE_OUTPUT_LEN]);
        ctx.kdf(self.step_no, self.chaining_key(), shared_data, &mut new_buf[..]);

        // We want the temporary buffer to be dropped and thus zeroized on the stack.
        self.buf.copy_from_slice(&new_buf[..]);
        self.step_no += 1;
    }

    pub fn new<C: SymmetricCtx>(ctx: &mut C, is_resumption: bool, aad: &[u8]) -> Self {
        let mut ret = Self {
            buf: Zeroizing::new([0u8; _]),
            step_no: is_resumption as u8 * RESUMPTION_FLAG,
        };

        ret.buf[..HANDSHAKE_SALT.len()].copy_from_slice(HANDSHAKE_SALT);
        ret.mix(ctx, aad);

        ret
    }

    pub fn set_fallback(&mut self) {
        self.step_no |= FALLBACK_FLAG;
    }

    pub fn encrypt_and_mix<C: SymmetricCtx>(&mut self, ctx: &mut C, plaintext_and_tag: &mut [u8]) {
        ctx.encrypt_in_place(self.cipher_key(), self.step_no, plaintext_and_tag);

        self.mix(ctx, plaintext_and_tag);
    }

    pub fn decrypt_and_mix<C: SymmetricCtx>(
        &mut self,
        ctx: &mut C,
        ciphertext_and_tag: &mut [u8],
    ) -> Result<(), Error> {
        let mut new_buf = Zeroizing::new([0; HANDSHAKE_OUTPUT_LEN]);
        ctx.kdf(self.step_no, self.chaining_key(), ciphertext_and_tag, &mut new_buf[..]);

        let auth = ctx.decrypt_in_place(self.cipher_key(), self.step_no, ciphertext_and_tag);

        self.buf.copy_from_slice(&new_buf[..]);
        self.step_no += 1;

        auth.ok_or(Error::Inauthentic)
    }

    pub fn sign<C: SymmetricCtx, S: SecretKey>(
        &mut self,
        ctx: &mut C,
        tag_len: usize,
        secret_key: S,
        sign_dest: &mut [u8],
    ) {
        let mut domain = HANDSHAKE_SIGN;
        domain[domain.len() - 1] = self.step_no;

        let ciphertext_end = sign_dest.len() - tag_len;

        secret_key.sign(
            &domain,
            &self.buf[CHANNEL_BINDING_RANGE],
            &mut sign_dest[..ciphertext_end],
        );

        self.encrypt_and_mix(ctx, sign_dest);
    }

    pub fn verify<C: SymmetricCtx, P: PublicKey>(
        &mut self,
        ctx: &mut C,
        tag_len: usize,
        public_key: &mut P,
        sign: &mut [u8],
    ) -> Result<(), Error> {
        let mut domain = HANDSHAKE_SIGN;
        domain[domain.len() - 1] = self.step_no;

        let sign_channel_binding = *self.channel_binding();

        self.decrypt_and_mix(ctx, sign)?;

        let ciphertext_end = sign.len() - tag_len;

        public_key
            .verify(&domain, &sign_channel_binding, &sign[..ciphertext_end])
            .ok_or(Error::Inauthentic)
    }

    pub fn split<C: SymmetricCtx>(self, ctx: &mut C, is_alice: bool) -> SymmetricKeys {
        let mut buf = Zeroizing::new([0u8; _]);

        ctx.kdf(self.step_no, self.chaining_key(), &[], &mut buf[..]);

        SymmetricKeys { buf, is_alice }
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

    pub fn send_resumption<P: PublicKey>(&self, remote_public_key: P) -> Resumption<P> {
        Resumption {
            token: *self.send_resumption_token(),
            key: Zeroizing::new(*self.resumption_key()),
            remote_public_key,
        }
    }

    pub fn recv_resumption<P: PublicKey>(&self, remote_public_key: P) -> Resumption<P> {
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

    pub fn mix_aad<C: SymmetricCtx>(&self, ctx: &mut C, aad: &[u8]) -> Self {
        let mut buf = Zeroizing::new([0; _]);
        ctx.kdf(0, &self.buf[..], aad, &mut buf[..]);

        Self { buf, is_alice: self.is_alice }
    }
}
