use core::ops::Range;

use constant_time_eq::constant_time_eq_32;

use crate::{
    CryptoLen, Error, HandshakeKey, InitCryptoLen, KemCtx, PublicKey, RESUMPTION_TOKEN_LEN, Resumption, SecretKey,
    SymmetricCtx, SymmetricState, protocol::*,
};

/* ALICE STATE MACHINE */

pub struct AliceInit<K: KemCtx, P: PublicKey> {
    symmetric: SymmetricState,
    decapsulation_key: K::DecapsulationKey,
    crypto_len: CryptoLen,
    fallback_and_public_key: Option<(SymmetricState, P)>,
}

pub enum AliceReply<P: PublicKey> {
    Full(AliceFull, Range<usize>),
    Resume(HandshakeKey, Range<usize>, P),
}

#[derive(Clone)]
pub struct AliceFull {
    symmetric: SymmetricState,
    crypto_len: CryptoLen,
}

#[derive(Clone)]
pub struct AliceConfirm {
    symmetric: SymmetricState,
    crypto_len: CryptoLen,
}

/* BOB STATE MACHINE */

pub enum BobInit<K: KemCtx, P: PublicKey> {
    Full(BobFull<K>),
    Resume(BobResume<K>, Range<usize>, P),
}

pub struct BobResume<K: KemCtx> {
    symmetric: SymmetricState,
    kem_ciphertext: K::Ciphertext,
    shared_secret: K::SharedSecret,
    crypto_len: CryptoLen,
}

pub struct BobFull<K: KemCtx> {
    symmetric: SymmetricState,
    kem_ciphertext: K::Ciphertext,
    shared_secret: K::SharedSecret,
    crypto_len: CryptoLen,
}

#[derive(Clone)]
pub struct BobReply {
    symmetric: SymmetricState,
    crypto_len: CryptoLen,
}

#[derive(Clone)]
pub struct BobConfirm {
    symmetric: SymmetricState,
    crypto_len: CryptoLen,
}

/* ALICE HANDSHAKE */

pub fn initialize_len(crypto_len: InitCryptoLen) -> usize {
    Initialize::send(crypto_len, false, 0).len
}

pub fn resume_len(crypto_len: CryptoLen, payload_len: usize) -> usize {
    Initialize::send(*crypto_len, true, payload_len).len
}

impl<K: KemCtx, P: PublicKey> AliceInit<K, P> {
    pub fn initialize<C: SymmetricCtx>(
        sym_ctx: &mut C,
        kem_ctx: &mut K,
        crypto_len: InitCryptoLen,
        aad: &[u8],
        dest: &mut [u8],
    ) -> Self {
        let init = Initialize::send(crypto_len, false, 0);

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (encapsulation_key, decapsulation_key) = kem_ctx.generate();
        dest[init.encapsulation_key].copy_from_slice(&encapsulation_key);

        let mut symmetric = SymmetricState::new(sym_ctx, false, aad);

        symmetric.mix(sym_ctx, &dest[init.transcript]);

        Self {
            symmetric,
            decapsulation_key,
            crypto_len: crypto_len.into(),
            fallback_and_public_key: None,
        }
    }

    pub fn resume<C: SymmetricCtx, S: SecretKey>(
        sym_ctx: &mut C,
        kem_ctx: &mut K,
        secret_key: S,
        crypto_len: CryptoLen,
        resumption: Resumption<P>,
        aad: &[u8],
        payload: &[u8],
        dest: &mut [u8],
    ) -> Self {
        let init = Initialize::send(*crypto_len, true, payload.len());

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (encapsulation_key, decapsulation_key) = kem_ctx.generate();
        dest[init.encapsulation_key].copy_from_slice(&encapsulation_key);

        /* RESUMPTION HANDLING */

        let mut symmetric = SymmetricState::new(sym_ctx, true, aad);

        dest[init.resumption_token].copy_from_slice(&resumption.token);
        symmetric.mix(sym_ctx, &dest[init.transcript]);

        // If we are allowing fallback we need the symmetric state from before mixing the
        // secret resumption key.
        let mut fallback = symmetric.clone();

        symmetric.mix(sym_ctx, &resumption.key[..]);

        /* PAYLOAD HANDLING */

        dest[init.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(sym_ctx, &mut dest[init.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(sym_ctx, crypto_len.tag_len, secret_key, &mut dest[init.sign]);

        // A fallback handshake must still authenticate the entire init message.
        fallback.set_fallback();
        fallback.mix(sym_ctx, &dest[init.transcript_fallback]);

        AliceInit {
            symmetric,
            decapsulation_key,
            crypto_len,
            fallback_and_public_key: Some((fallback, resumption.remote_public_key)),
        }
    }

    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn process_reply<C: SymmetricCtx>(
        self,
        sym_ctx: &mut C,
        kem_ctx: &mut K,
        message: &mut [u8],
    ) -> Result<AliceReply<P>, Error> {
        /* RESUMPTION HANDLING */

        let is_resumption = match message.first() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::Invalid),
        };

        let (mut symmetric, bobs_public_key) = match (self.fallback_and_public_key, is_resumption) {
            (Some(data), false) => (data.0, Some(data.1)),
            (Some(_), true) | (None, false) => (self.symmetric, None),
            (None, true) => return Err(Error::Invalid),
        };

        let reply = Reply::recv(self.crypto_len, is_resumption, message.len());
        if !reply.is_valid {
            return Err(Error::Invalid);
        }

        /* CIPHERTEXT HANDLING */

        let shared_secret = kem_ctx
            .decapsulate(self.decapsulation_key, &mut message[reply.kem_ciphertext])
            .ok_or(Error::Inauthentic)?;

        symmetric.mix(sym_ctx, &message[reply.transcript]);

        symmetric.mix(sym_ctx, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(sym_ctx, &mut message[reply.payload_encryption])?;

        if let Some(mut bobs_public_key) = bobs_public_key {
            /* SIGNATURE HANDLING */

            symmetric.verify(
                sym_ctx,
                self.crypto_len.tag_len,
                &mut bobs_public_key,
                &mut message[reply.sign],
            )?;

            // Resume in 1 round trip.
            Ok(AliceReply::Resume(
                symmetric.split(true),
                reply.payload,
                bobs_public_key,
            ))
        } else {
            Ok(AliceReply::Full(
                AliceFull { symmetric, crypto_len: self.crypto_len },
                reply.payload,
            ))
        }
    }
}

impl AliceFull {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn set_bobs_crypto_len(&mut self, bobs_public_key_len: usize, bobs_sign_len: usize) {
        self.crypto_len.bobs_public_key_len = bobs_public_key_len;
        self.crypto_len.bobs_sign_len = bobs_sign_len;
    }

    pub fn confirm_len(tag_len: usize, alices_public_key_len: usize, sign_len: usize, payload_len: usize) -> usize {
        ConfirmAndFinalize::send(tag_len, alices_public_key_len, sign_len, payload_len).len
    }

    pub fn write_confirm<C: SymmetricCtx, S: SecretKey>(
        self,
        sym_ctx: &mut C,
        secret_key: S,
        local_public_key: &[u8],
        payload: &[u8],
        dest: &mut [u8],
    ) -> AliceConfirm {
        let Self { mut symmetric, crypto_len } = self;
        assert_eq!(
            local_public_key.len(),
            crypto_len.alices_public_key_len,
            "unexpected public key length"
        );

        let confirm = ConfirmAndFinalize::send(
            crypto_len.tag_len,
            crypto_len.alices_public_key_len,
            crypto_len.alices_sign_len,
            payload.len(),
        );

        /* PAYLOAD HANDLING */

        dest[confirm.public_key].copy_from_slice(local_public_key);
        dest[confirm.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(sym_ctx, &mut dest[confirm.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(sym_ctx, crypto_len.tag_len, secret_key, &mut dest[confirm.sign]);

        AliceConfirm { symmetric, crypto_len: self.crypto_len }
    }
}

impl AliceConfirm {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn process_finalize<C: SymmetricCtx, P: PublicKey>(
        self,
        sym_ctx: &mut C,
        decode: impl FnOnce(&[u8]) -> Option<P>,
        message: &mut [u8],
    ) -> Result<(HandshakeKey, Range<usize>, P), Error> {
        let Self { mut symmetric, crypto_len } = self;

        let finalize = ConfirmAndFinalize::recv(
            crypto_len.tag_len,
            crypto_len.bobs_public_key_len,
            crypto_len.bobs_sign_len,
            message.len(),
        );
        if !finalize.is_valid {
            return Err(Error::Invalid);
        }

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(sym_ctx, &mut message[finalize.payload_encryption])?;

        let mut bobs_public_key = decode(&message[finalize.public_key]).ok_or(Error::Inauthentic)?;

        /* SIGNATURE HANDLING */

        symmetric.verify(
            sym_ctx,
            crypto_len.tag_len,
            &mut bobs_public_key,
            &mut message[finalize.sign],
        )?;

        Ok((symmetric.split(true), finalize.payload, bobs_public_key))
    }
}

/* BOB HANDSHAKE */

impl<K: KemCtx, P: PublicKey> BobInit<K, P> {
    pub fn get_resumption_token(
        crypto_len: CryptoLen,
        message: &[u8],
    ) -> Result<Option<[u8; RESUMPTION_TOKEN_LEN]>, Error> {
        let init = Initialize::recv(*crypto_len, message.len());
        if init.is_valid {
            Ok(init
                .is_resumption
                .then_some(message[init.resumption_token].try_into().unwrap()))
        } else {
            Err(Error::Invalid)
        }
    }

    pub fn process_initialize<C: SymmetricCtx>(
        sym_ctx: &mut C,
        kem_ctx: &mut K,
        crypto_len: CryptoLen,
        resumption: Option<Resumption<P>>,
        aad: &[u8],
        message: &mut [u8],
    ) -> Result<Self, Error> {
        let init = Initialize::recv(*crypto_len, message.len());
        if !init.is_valid {
            return Err(Error::Invalid);
        }

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (kem_ciphertext, shared_secret) = kem_ctx
            .encapsulate(&message[init.encapsulation_key])
            .ok_or(Error::Inauthentic)?;

        let mut symmetric = SymmetricState::new(sym_ctx, init.is_resumption, aad);

        symmetric.mix(sym_ctx, &message[init.transcript]);

        if let Some(mut resumption) = resumption {
            // Check that the caller gave us matching resumption data.
            if !init.is_resumption
                || !constant_time_eq_32(&resumption.token, (&message[init.resumption_token]).try_into().unwrap())
            {
                return Err(Error::Invalid);
            }

            /* RESUMPTION HANDLING */

            symmetric.mix(sym_ctx, &resumption.key[..]);

            /* PAYLOAD HANDLING */

            symmetric.decrypt_and_mix(sym_ctx, &mut message[init.payload_encryption])?;

            /* SIGNATURE HANDLING */

            symmetric.verify(
                sym_ctx,
                crypto_len.tag_len,
                &mut resumption.remote_public_key,
                &mut message[init.sign],
            )?;

            Ok(Self::Resume(
                BobResume { symmetric, kem_ciphertext, shared_secret, crypto_len },
                init.payload,
                resumption.remote_public_key,
            ))
        } else if init.is_resumption {
            // The remote peer attempted resumption but for some reason we don't know the
            // correct resumption key. We want the remote peer to let us connect without it.

            /* FALLBACK */

            symmetric.set_fallback();
            symmetric.mix(sym_ctx, &message[init.transcript_fallback]);

            Ok(Self::Full(BobFull {
                symmetric,
                kem_ciphertext,
                shared_secret,
                crypto_len,
            }))
        } else {
            Ok(Self::Full(BobFull {
                symmetric,
                kem_ciphertext,
                shared_secret,
                crypto_len,
            }))
        }
    }
}

impl<K: KemCtx> BobResume<K> {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn reply_len(&self, payload_len: usize) -> usize {
        Reply::send(self.crypto_len, true, payload_len).len
    }

    pub fn write_reply<C: SymmetricCtx, S: SecretKey>(
        self,
        sym_ctx: &mut C,
        secret_key: S,
        payload: &[u8],
        dest: &mut [u8],
    ) -> HandshakeKey {
        let Self { mut symmetric, shared_secret, kem_ciphertext, crypto_len } = self;
        let reply = Reply::send(crypto_len, true, payload.len());

        /* KEM CIPHERTEXT HANDLING */

        dest[0] = 1;
        dest[reply.kem_ciphertext].copy_from_slice(&kem_ciphertext);
        symmetric.mix(sym_ctx, &dest[reply.transcript]);

        symmetric.mix(sym_ctx, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        dest[reply.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(sym_ctx, &mut dest[reply.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(sym_ctx, crypto_len.tag_len, secret_key, &mut dest[reply.sign]);

        symmetric.split(false)
    }
}

impl<K: KemCtx> BobFull<K> {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn reply_len(&self, payload_len: usize) -> usize {
        Reply::send(self.crypto_len, false, payload_len).len
    }

    pub fn write_reply<C: SymmetricCtx>(self, sym_ctx: &mut C, insecure_payload: &[u8], dest: &mut [u8]) -> BobReply {
        let Self { mut symmetric, shared_secret, kem_ciphertext, crypto_len } = self;
        let reply = Reply::send(self.crypto_len, false, insecure_payload.len());

        /* KEM CIPHERTEXT HANDLING */

        dest[0] = 0;
        dest[reply.kem_ciphertext].copy_from_slice(&kem_ciphertext);
        symmetric.mix(sym_ctx, &dest[reply.transcript]);

        symmetric.mix(sym_ctx, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        dest[reply.payload].copy_from_slice(insecure_payload);
        symmetric.encrypt_and_mix(sym_ctx, &mut dest[reply.payload_encryption]);

        BobReply { symmetric, crypto_len }
    }
}

impl BobReply {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn process_confirm<C: SymmetricCtx, P: PublicKey>(
        self,
        sym_ctx: &mut C,
        decode: impl FnOnce(&[u8]) -> Option<P>,
        message: &mut [u8],
    ) -> Result<(BobConfirm, Range<usize>, P), Error> {
        let Self { mut symmetric, crypto_len } = self;
        let confirm = ConfirmAndFinalize::recv(
            crypto_len.tag_len,
            crypto_len.alices_public_key_len,
            crypto_len.alices_sign_len,
            message.len(),
        );
        if !confirm.is_valid {
            return Err(Error::Invalid);
        }

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(sym_ctx, &mut message[confirm.payload_encryption])?;

        let mut alices_public_key = decode(&message[confirm.public_key]).ok_or(Error::Inauthentic)?;

        /* SIGNATURE HANDLING */

        symmetric.verify(
            sym_ctx,
            crypto_len.tag_len,
            &mut alices_public_key,
            &mut message[confirm.sign],
        )?;

        Ok((BobConfirm { symmetric, crypto_len }, confirm.payload, alices_public_key))
    }
}

impl BobConfirm {
    pub fn crypto_len(&self) -> CryptoLen {
        self.crypto_len
    }

    pub fn finalize_len(&self, payload_len: usize) -> usize {
        ConfirmAndFinalize::send(
            self.crypto_len.tag_len,
            self.crypto_len.bobs_public_key_len,
            self.crypto_len.bobs_sign_len,
            payload_len,
        )
        .len
    }

    pub fn write_finalize<C: SymmetricCtx, S: SecretKey>(
        self,
        sym_ctx: &mut C,
        secret_key: S,
        local_public_key: &[u8],
        payload: &[u8],
        dest: &mut [u8],
    ) -> HandshakeKey {
        let Self { mut symmetric, crypto_len } = self;
        assert_eq!(
            local_public_key.len(),
            crypto_len.bobs_public_key_len,
            "unexpected public key length"
        );

        let confirm = ConfirmAndFinalize::send(
            crypto_len.tag_len,
            crypto_len.bobs_public_key_len,
            crypto_len.bobs_sign_len,
            payload.len(),
        );

        /* PAYLOAD HANDLING */

        dest[confirm.public_key].copy_from_slice(local_public_key);
        dest[confirm.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(sym_ctx, &mut dest[confirm.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(sym_ctx, crypto_len.tag_len, secret_key, &mut dest[confirm.sign]);

        symmetric.split(false)
    }
}

impl<K: KemCtx, P: PublicKey> Clone for AliceInit<K, P>
where
    P: Clone,
    K::DecapsulationKey: Clone,
{
    fn clone(&self) -> Self {
        Self {
            symmetric: self.symmetric.clone(),
            decapsulation_key: self.decapsulation_key.clone(),
            crypto_len: self.crypto_len,
            fallback_and_public_key: self.fallback_and_public_key.clone(),
        }
    }
}

impl<K: KemCtx> Clone for BobResume<K>
where
    K::Ciphertext: Clone,
    K::SharedSecret: Clone,
{
    fn clone(&self) -> Self {
        Self {
            symmetric: self.symmetric.clone(),
            kem_ciphertext: self.kem_ciphertext.clone(),
            shared_secret: self.shared_secret.clone(),
            crypto_len: self.crypto_len,
        }
    }
}

impl<K: KemCtx> Clone for BobFull<K>
where
    K::Ciphertext: Clone,
    K::SharedSecret: Clone,
{
    fn clone(&self) -> Self {
        Self {
            symmetric: self.symmetric.clone(),
            kem_ciphertext: self.kem_ciphertext.clone(),
            shared_secret: self.shared_secret.clone(),
            crypto_len: self.crypto_len,
        }
    }
}
