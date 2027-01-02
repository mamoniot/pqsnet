use core::ops::Range;

use constant_time_eq::constant_time_eq_32;

use crate::{CipherSuite, Error, HandshakeKey, RESUMPTION_TOKEN_LEN, Resumption, SymmetricState, protocol::*};

/* ALICE STATE MACHINE */

#[derive(Clone)]
pub struct AliceInit<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
    decapsulation_key: S::DecapsulationKey,
    fallback_and_public_key: Option<(SymmetricState, S::PublicKey)>,
}

pub enum AliceReply<S: CipherSuite> {
    Full(AliceFull<S>, Range<usize>),
    Resume(HandshakeKey, Range<usize>, S::PublicKey),
}

#[derive(Clone)]
pub struct AliceFull<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
}

#[derive(Clone)]
pub struct AliceConfirm<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
}

/* BOB STATE MACHINE */

pub enum BobInit<S: CipherSuite> {
    Full(BobFull<S>),
    Resume(BobResume<S>, Range<usize>, S::PublicKey),
}

#[derive(Clone)]
pub struct BobResume<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
    kem_ciphertext: S::Ciphertext,
    shared_secret: S::SharedSecret,
}

#[derive(Clone)]
pub struct BobFull<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
    kem_ciphertext: S::Ciphertext,
    shared_secret: S::SharedSecret,
}

#[derive(Clone)]
pub struct BobReply<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
}

#[derive(Clone)]
pub struct BobConfirm<S: CipherSuite> {
    suite: S,
    symmetric: SymmetricState,
}

/* ALICE HANDSHAKE */

impl<S: CipherSuite> AliceInit<S> {
    pub fn initialize_len(suite: &S) -> usize {
        Initialize::send(suite, false, 0).len
    }

    pub fn resume_len(suite: &S, payload_len: usize) -> usize {
        Initialize::send(suite, true, payload_len).len
    }

    pub fn initialize(mut suite: S, aad: &[u8], dest: &mut [u8]) -> Self {
        let init = Initialize::send(&suite, false, 0);

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (encapsulation_key, decapsulation_key) = suite.generate();
        dest[init.encapsulation_key].copy_from_slice(&encapsulation_key);

        let mut symmetric = SymmetricState::new(&mut suite, false, aad);

        symmetric.mix(&mut suite, &dest[init.transcript]);

        Self {
            suite,
            symmetric,
            decapsulation_key,
            fallback_and_public_key: None,
        }
    }

    pub fn resume<'a>(
        mut suite: S,
        secret_key: S::SecretKey<'a>,
        resumption: Resumption<S>,
        aad: &[u8],
        payload: &[u8],
        dest: &mut [u8],
    ) -> Self {
        let init = Initialize::send(&suite, true, payload.len());

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (encapsulation_key, decapsulation_key) = suite.generate();
        dest[init.encapsulation_key].copy_from_slice(&encapsulation_key);

        /* RESUMPTION HANDLING */

        let mut symmetric = SymmetricState::new(&mut suite, true, aad);

        dest[init.resumption_token].copy_from_slice(&resumption.token);
        symmetric.mix(&mut suite, &dest[init.transcript]);

        // If we are allowing fallback we need the symmetric state from before mixing the
        // secret resumption key.
        let mut fallback = symmetric.clone();

        symmetric.mix(&mut suite, &resumption.key[..]);

        /* PAYLOAD HANDLING */

        dest[init.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(&mut suite, &mut dest[init.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(&mut suite, secret_key, &mut dest[init.sign]);

        // A fallback handshake must still authenticate the entire init message.
        fallback.set_fallback();
        fallback.mix(&mut suite, &dest[init.transcript_fallback]);

        AliceInit {
            suite,
            symmetric,
            decapsulation_key,
            fallback_and_public_key: Some((fallback, resumption.remote_public_key)),
        }
    }

    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn process_reply(self, message: &mut [u8]) -> Result<AliceReply<S>, Error> {
        let mut suite = self.suite;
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

        let reply = Reply::recv(&suite, is_resumption, message.len());
        if !reply.is_valid {
            return Err(Error::Invalid);
        }

        /* CIPHERTEXT HANDLING */

        let shared_secret = suite
            .decapsulate(self.decapsulation_key, &mut message[reply.kem_ciphertext])
            .ok_or(Error::Inauthentic)?;

        symmetric.mix(&mut suite, &message[reply.transcript]);

        symmetric.mix(&mut suite, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(&mut suite, &mut message[reply.payload_encryption])?;

        if let Some(mut bobs_public_key) = bobs_public_key {
            /* SIGNATURE HANDLING */

            symmetric.verify(&mut suite, &mut bobs_public_key, &mut message[reply.sign])?;

            // Resume in 1 round trip.
            Ok(AliceReply::Resume(
                symmetric.split(true),
                reply.payload,
                bobs_public_key,
            ))
        } else {
            Ok(AliceReply::Full(AliceFull { suite, symmetric }, reply.payload))
        }
    }
}

impl<S: CipherSuite> AliceFull<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn suite_mut(&mut self) -> &mut S {
        &mut self.suite
    }

    pub fn confirm_len(&self, payload_len: usize) -> usize {
        ConfirmAndFinalize::send(
            self.suite.tag_len(),
            self.suite.local_public_key_len(),
            self.suite.local_sign_len(),
            payload_len,
        )
        .len
    }

    pub fn write_confirm<'a>(
        self,
        mut secret_key: S::SecretKey<'a>,
        payload: &[u8],
        dest: &mut [u8],
    ) -> AliceConfirm<S> {
        let Self { mut suite, mut symmetric } = self;

        let confirm = ConfirmAndFinalize::send(
            suite.tag_len(),
            suite.local_public_key_len(),
            suite.local_sign_len(),
            payload.len(),
        );

        /* PAYLOAD HANDLING */

        suite.encode(&mut secret_key, &mut dest[confirm.public_key]);
        dest[confirm.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(&mut suite, &mut dest[confirm.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(&mut suite, secret_key, &mut dest[confirm.sign]);

        AliceConfirm { suite, symmetric }
    }
}

impl<S: CipherSuite> AliceConfirm<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn process_finalize(self, message: &mut [u8]) -> Result<(HandshakeKey, S, Range<usize>, S::PublicKey), Error> {
        let Self { mut suite, mut symmetric } = self;

        let finalize = ConfirmAndFinalize::recv(
            suite.tag_len(),
            suite.remote_public_key_len(),
            suite.remote_sign_len(),
            message.len(),
        );
        if !finalize.is_valid {
            return Err(Error::Invalid);
        }

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(&mut suite, &mut message[finalize.payload_encryption])?;

        let mut bobs_public_key = suite.decode(&message[finalize.public_key]).ok_or(Error::Inauthentic)?;

        /* SIGNATURE HANDLING */

        symmetric.verify(&mut suite, &mut bobs_public_key, &mut message[finalize.sign])?;

        Ok((symmetric.split(true), suite, finalize.payload, bobs_public_key))
    }
}

/* BOB HANDSHAKE */

impl<S: CipherSuite> BobInit<S> {
    pub fn get_resumption_token(suite: &S, message: &[u8]) -> Result<Option<[u8; RESUMPTION_TOKEN_LEN]>, Error> {
        let init = Initialize::recv(suite, message.len());
        if init.is_valid {
            Ok(init
                .is_resumption
                .then_some(message[init.resumption_token].try_into().unwrap()))
        } else {
            Err(Error::Invalid)
        }
    }

    pub fn process_initialize(
        mut suite: S,
        resumption: Option<Resumption<S>>,
        aad: &[u8],
        message: &mut [u8],
    ) -> Result<Self, Error> {
        let init = Initialize::recv(&suite, message.len());
        if !init.is_valid {
            return Err(Error::Invalid);
        }

        /* EPHEMERAL ENCAPSULATION KEY HANDLING */

        let (kem_ciphertext, shared_secret) = suite
            .encapsulate(&message[init.encapsulation_key])
            .ok_or(Error::Inauthentic)?;

        let mut symmetric = SymmetricState::new(&mut suite, init.is_resumption, aad);

        symmetric.mix(&mut suite, &message[init.transcript]);

        if let Some(mut resumption) = resumption {
            // Check that the caller gave us matching resumption data.
            if !init.is_resumption
                || !constant_time_eq_32(&resumption.token, (&message[init.resumption_token]).try_into().unwrap())
            {
                return Err(Error::Invalid);
            }

            /* RESUMPTION HANDLING */

            symmetric.mix(&mut suite, &resumption.key[..]);

            /* PAYLOAD HANDLING */

            symmetric.decrypt_and_mix(&mut suite, &mut message[init.payload_encryption])?;

            /* SIGNATURE HANDLING */

            symmetric.verify(&mut suite, &mut resumption.remote_public_key, &mut message[init.sign])?;

            Ok(Self::Resume(
                BobResume { suite, symmetric, kem_ciphertext, shared_secret },
                init.payload,
                resumption.remote_public_key,
            ))
        } else if init.is_resumption {
            // The remote peer attempted resumption but for some reason we don't know the
            // correct resumption key. We want the remote peer to let us connect without it.

            /* FALLBACK */

            symmetric.set_fallback();
            symmetric.mix(&mut suite, &message[init.transcript_fallback]);

            Ok(Self::Full(BobFull { suite, symmetric, kem_ciphertext, shared_secret }))
        } else {
            Ok(Self::Full(BobFull { suite, symmetric, kem_ciphertext, shared_secret }))
        }
    }
}

impl<S: CipherSuite> BobResume<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn reply_len(&self, payload_len: usize) -> usize {
        Reply::send(&self.suite, true, payload_len).len
    }

    pub fn write_reply<'a>(self, secret_key: S::SecretKey<'a>, payload: &[u8], dest: &mut [u8]) -> HandshakeKey {
        let Self { mut suite, mut symmetric, shared_secret, kem_ciphertext } = self;
        let reply = Reply::send(&suite, true, payload.len());

        /* KEM CIPHERTEXT HANDLING */

        dest[0] = 1;
        dest[reply.kem_ciphertext].copy_from_slice(&kem_ciphertext);
        symmetric.mix(&mut suite, &dest[reply.transcript]);

        symmetric.mix(&mut suite, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        dest[reply.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(&mut suite, &mut dest[reply.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(&mut suite, secret_key, &mut dest[reply.sign]);

        symmetric.split(false)
    }
}

impl<S: CipherSuite> BobFull<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn reply_len(&self, payload_len: usize) -> usize {
        Reply::send(&self.suite, false, payload_len).len
    }

    pub fn write_reply(self, insecure_payload: &[u8], dest: &mut [u8]) -> BobReply<S> {
        let Self { mut suite, mut symmetric, shared_secret, kem_ciphertext } = self;
        let reply = Reply::send(&suite, false, insecure_payload.len());

        /* KEM CIPHERTEXT HANDLING */

        dest[0] = 0;
        dest[reply.kem_ciphertext].copy_from_slice(&kem_ciphertext);
        symmetric.mix(&mut suite, &dest[reply.transcript]);

        symmetric.mix(&mut suite, &shared_secret[..]);

        /* PAYLOAD HANDLING */

        dest[reply.payload].copy_from_slice(insecure_payload);
        symmetric.encrypt_and_mix(&mut suite, &mut dest[reply.payload_encryption]);

        BobReply { suite, symmetric }
    }
}

impl<S: CipherSuite> BobReply<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn process_confirm(self, message: &mut [u8]) -> Result<(BobConfirm<S>, Range<usize>, S::PublicKey), Error> {
        let Self { mut suite, mut symmetric } = self;
        let confirm = ConfirmAndFinalize::recv(
            suite.tag_len(),
            suite.remote_public_key_len(),
            suite.remote_sign_len(),
            message.len(),
        );
        if !confirm.is_valid {
            return Err(Error::Invalid);
        }

        /* PAYLOAD HANDLING */

        symmetric.decrypt_and_mix(&mut suite, &mut message[confirm.payload_encryption])?;

        let mut alices_public_key = suite.decode(&message[confirm.public_key]).ok_or(Error::Inauthentic)?;

        /* SIGNATURE HANDLING */

        symmetric.verify(&mut suite, &mut alices_public_key, &mut message[confirm.sign])?;

        Ok((BobConfirm { suite, symmetric }, confirm.payload, alices_public_key))
    }
}

impl<S: CipherSuite> BobConfirm<S> {
    pub fn suite(&self) -> &S {
        &self.suite
    }

    pub fn finalize_len(&self, payload_len: usize) -> usize {
        ConfirmAndFinalize::send(
            self.suite.tag_len(),
            self.suite.local_public_key_len(),
            self.suite.local_sign_len(),
            payload_len,
        )
        .len
    }

    pub fn write_finalize<'a>(
        self,
        mut secret_key: S::SecretKey<'a>,
        payload: &[u8],
        dest: &mut [u8],
    ) -> (HandshakeKey, S) {
        let Self { mut suite, mut symmetric } = self;

        let confirm = ConfirmAndFinalize::send(
            suite.tag_len(),
            suite.local_public_key_len(),
            suite.local_sign_len(),
            payload.len(),
        );

        /* PAYLOAD HANDLING */

        suite.encode(&mut secret_key, &mut dest[confirm.public_key]);
        dest[confirm.payload].copy_from_slice(payload);
        symmetric.encrypt_and_mix(&mut suite, &mut dest[confirm.payload_encryption]);

        /* SIGNATURE HANDLING */

        symmetric.sign(&mut suite, secret_key, &mut dest[confirm.sign]);

        (symmetric.split(false), suite)
    }
}
