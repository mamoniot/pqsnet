use core::ops::Range;

use crate::{CryptoSuite, RESUMPTION_TOKEN_LEN};

pub struct Initialize {
    pub encapsulation_key: Range<usize>,
    pub resumption_token: Range<usize>,
    pub transcript: Range<usize>,
    pub transcript_fallback: Range<usize>,
    pub payload: Range<usize>,
    pub payload_encryption: Range<usize>,
    pub sign: Range<usize>,
    pub len: usize,
    pub is_resumption: bool,
    pub is_valid: bool,
}

pub struct Reply {
    pub kem_ciphertext: Range<usize>,
    pub transcript: Range<usize>,
    pub payload: Range<usize>,
    pub payload_encryption: Range<usize>,
    pub sign: Range<usize>,
    pub len: usize,
    pub is_valid: bool,
}

pub struct ConfirmAndFinalize {
    pub public_key: Range<usize>,
    pub payload: Range<usize>,
    pub payload_encryption: Range<usize>,
    pub sign: Range<usize>,
    pub len: usize,
    pub is_valid: bool,
}

impl Initialize {
    pub fn send<C: CryptoSuite>(suite: &C, is_resumption: bool, payload_len: usize) -> Self {
        let encapsulation_key_start = 0;
        let resumption_token_start = encapsulation_key_start + suite.encapsulation_key_len();
        let payload_start = resumption_token_start + RESUMPTION_TOKEN_LEN;
        let payload_tag_start = payload_start + payload_len;
        let sign_start = payload_tag_start + suite.tag_len();
        let sign_tag_start = sign_start + suite.local_sign_len();
        let resume_len = sign_tag_start + suite.tag_len();

        Self {
            encapsulation_key: encapsulation_key_start..resumption_token_start,
            resumption_token: resumption_token_start..payload_start,
            transcript: if is_resumption {
                0..payload_start
            } else {
                0..resumption_token_start
            },
            transcript_fallback: payload_start..resume_len,
            payload: payload_start..payload_tag_start,
            payload_encryption: payload_start..sign_start,
            sign: sign_start..resume_len,
            len: if is_resumption {
                resume_len
            } else {
                resumption_token_start
            },
            is_resumption,
            is_valid: true,
        }
    }

    pub fn recv<C: CryptoSuite>(suite: &C, len: usize) -> Self {
        let encapsulation_key_start = 0;
        let resumption_token_start = encapsulation_key_start + suite.encapsulation_key_len();
        let payload_start = resumption_token_start + RESUMPTION_TOKEN_LEN;

        let sign_tag_start = len.saturating_sub(suite.tag_len());
        let sign_start = sign_tag_start.saturating_sub(suite.remote_sign_len());
        let payload_tag_start = sign_start.saturating_sub(suite.tag_len());

        Self {
            encapsulation_key: encapsulation_key_start..resumption_token_start,
            resumption_token: resumption_token_start..payload_start,
            transcript: 0..payload_start,
            transcript_fallback: payload_start..len,
            payload: payload_start..payload_tag_start,
            payload_encryption: payload_start..sign_start,
            sign: sign_start..len,
            len,
            is_resumption: payload_tag_start >= payload_start,
            is_valid: len == resumption_token_start || payload_tag_start >= payload_start,
        }
    }
}

impl Reply {
    pub fn send<S: CryptoSuite>(suite: &S, is_resumption: bool, payload_len: usize) -> Self {
        let kem_ciphertext_start = 1;
        let payload_start = kem_ciphertext_start + suite.kem_ciphertext_len();
        let payload_tag_start = payload_start + suite.tag_len();
        let sign_start = payload_tag_start + payload_len;
        let sign_tag_start = sign_start + suite.local_sign_len();
        let resume_len = sign_tag_start + suite.tag_len();

        Self {
            kem_ciphertext: kem_ciphertext_start..payload_start,
            transcript: 0..payload_start,
            payload: payload_start..payload_tag_start,
            payload_encryption: payload_start..sign_start,
            sign: sign_start..resume_len,
            len: if is_resumption { resume_len } else { sign_start },
            is_valid: true,
        }
    }

    pub fn recv<S: CryptoSuite>(suite: &S, is_resumption: bool, len: usize) -> Self {
        let kem_ciphertext_start = 1;
        let payload_start = kem_ciphertext_start + suite.kem_ciphertext_len();

        if is_resumption {
            let sign_tag_start = len.saturating_sub(suite.tag_len());
            let sign_start = sign_tag_start.saturating_sub(suite.remote_sign_len());
            let payload_tag_start = sign_start.saturating_sub(suite.tag_len());

            Self {
                kem_ciphertext: kem_ciphertext_start..payload_start,
                transcript: 0..payload_start,
                payload: payload_start..payload_tag_start,
                payload_encryption: payload_start..sign_start,
                sign: sign_start..len,
                len,
                is_valid: payload_tag_start >= payload_start,
            }
        } else {
            let payload_tag_start = len.saturating_sub(suite.tag_len());

            Self {
                kem_ciphertext: kem_ciphertext_start..payload_start,
                transcript: 0..payload_start,
                payload: payload_start..payload_tag_start,
                payload_encryption: payload_start..len,
                sign: len..len,
                len,
                is_valid: payload_tag_start >= payload_start,
            }
        }
    }
}

impl ConfirmAndFinalize {
    pub fn send(tag_len: usize, public_key_len: usize, sign_len: usize, payload_len: usize) -> Self {
        let public_key_start = 0;
        let payload_start = public_key_start + public_key_len;
        let payload_tag_start = payload_start + tag_len;
        let sign_start = payload_tag_start + payload_len;
        let sign_tag_start = sign_start + sign_len;
        let len = sign_tag_start + tag_len;

        Self {
            public_key: public_key_start..payload_start,
            payload: payload_start..payload_tag_start,
            payload_encryption: payload_start..sign_start,
            sign: sign_start..len,
            len,
            is_valid: true,
        }
    }

    pub fn recv(tag_len: usize, public_key_len: usize, sign_len: usize, len: usize) -> Self {
        let public_key_start = 0;
        let payload_start = public_key_start + public_key_len;

        let sign_tag_start = len.saturating_sub(tag_len);
        let sign_start = sign_tag_start.saturating_sub(sign_len);
        let payload_tag_start = sign_start.saturating_sub(tag_len);
        let len = sign_tag_start + tag_len;

        Self {
            public_key: public_key_start..payload_start,
            payload: payload_start..payload_tag_start,
            payload_encryption: payload_start..sign_start,
            sign: sign_start..len,
            len,
            is_valid: payload_tag_start >= payload_start,
        }
    }
}
