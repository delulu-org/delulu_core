//! Native cryptography bridge for CryptoJS and WebCrypto polyfills.
//!
//! Provides hardware-accelerated AES-CBC, AES-ECB, AES-GCM, SHA-1, SHA-256, SHA-512,
//! MD5, and HMAC operations, keeping deobfuscation fast and memory-safe across all operating systems.

use aes::cipher::{
    block_padding::Pkcs7, BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit,
    KeyIvInit,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use rquickjs::{prelude::*, Ctx, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

fn decode_hex(s: &str) -> Vec<u8> {
    hex::decode(s.trim()).unwrap_or_default()
}

fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn prepare_aes_key(key: &[u8]) -> (Vec<u8>, bool) {
    if key.len() == 16 {
        (key.to_vec(), false)
    } else if key.len() == 32 {
        (key.to_vec(), true)
    } else {
        let digest = Sha256::digest(key);
        (digest.to_vec(), true)
    }
}

fn prepare_aes_iv_16(iv: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let len = iv.len().min(16);
    out[..len].copy_from_slice(&iv[..len]);
    out
}

fn prepare_aes_nonce_12(iv: &[u8]) -> [u8; 12] {
    let mut out = [0u8; 12];
    let len = iv.len().min(12);
    out[..len].copy_from_slice(&iv[..len]);
    out
}

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad_len = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.resize(data.len() + pad_len, pad_len as u8);
    out
}

fn pkcs7_unpad(data: &[u8]) -> Option<&[u8]> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let pad_len = *data.last()? as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > data.len() {
        return None;
    }
    for &b in &data[data.len() - pad_len..] {
        if b as usize != pad_len {
            return None;
        }
    }
    Some(&data[..data.len() - pad_len])
}

/// Registers native crypto functions in the QuickJS context.
pub fn register_crypto<'js>(ctx: &Ctx<'js>) -> Result<()> {
    let global = ctx.globals();

    // 1. __crypto_get_random_values_hex(len) -> hex
    global.set(
        "__crypto_get_random_values_hex",
        Func::from(|len: usize| -> String {
            let mut bytes = vec![0u8; len.min(1024)];
            rand::thread_rng().fill_bytes(&mut bytes);
            encode_hex(&bytes)
        }),
    )?;

    // 2. __crypto_digest_hex_raw(algo, data_hex) -> hex
    global.set(
        "__crypto_digest_hex_raw",
        Func::from(|algo: String, data_hex: String| -> String {
            let data = decode_hex(&data_hex);
            let algo_upper = algo.to_uppercase();
            if algo_upper.contains("MD5") {
                let mut hasher = Md5::new();
                hasher.update(&data);
                encode_hex(&hasher.finalize())
            } else if algo_upper.contains("SHA1") || algo_upper == "SHA-1" {
                let mut hasher = Sha1::new();
                hasher.update(&data);
                encode_hex(&hasher.finalize())
            } else if algo_upper.contains("SHA512") || algo_upper == "SHA-512" {
                let mut hasher = Sha512::new();
                hasher.update(&data);
                encode_hex(&hasher.finalize())
            } else {
                // Default: SHA-256
                let mut hasher = Sha256::new();
                hasher.update(&data);
                encode_hex(&hasher.finalize())
            }
        }),
    )?;

    // 3. __crypto_hmac_hex_raw(algo, key_hex, data_hex) -> hex
    global.set(
        "__crypto_hmac_hex_raw",
        Func::from(
            |algo: String, key_hex: String, data_hex: String| -> String {
                let key = decode_hex(&key_hex);
                let data = decode_hex(&data_hex);
                let algo_upper = algo.to_uppercase();

                if algo_upper.contains("MD5") {
                    if let Ok(mut mac) = <HmacMd5 as Mac>::new_from_slice(&key) {
                        mac.update(&data);
                        return encode_hex(&mac.finalize().into_bytes());
                    }
                } else if algo_upper.contains("SHA1") || algo_upper == "SHA-1" {
                    if let Ok(mut mac) = <HmacSha1 as Mac>::new_from_slice(&key) {
                        mac.update(&data);
                        return encode_hex(&mac.finalize().into_bytes());
                    }
                } else if algo_upper.contains("SHA512") || algo_upper == "SHA-512" {
                    if let Ok(mut mac) = <HmacSha512 as Mac>::new_from_slice(&key) {
                        mac.update(&data);
                        return encode_hex(&mac.finalize().into_bytes());
                    }
                } else if let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(&key) {
                    mac.update(&data);
                    return encode_hex(&mac.finalize().into_bytes());
                }
                String::new()
            },
        ),
    )?;

    // 4. __crypto_aes_encrypt_hex(mode, key_hex, iv_hex, data_hex) -> hex
    global.set(
        "__crypto_aes_encrypt_hex",
        Func::from(
            |mode: String, key_hex: String, iv_hex: String, data_hex: String| -> String {
                let key = decode_hex(&key_hex);
                let iv = decode_hex(&iv_hex);
                let data = decode_hex(&data_hex);
                let (key_bytes, is_256) = prepare_aes_key(&key);
                let mode_upper = mode.to_uppercase();

                if mode_upper.contains("ECB") {
                    let padded = pkcs7_pad(&data);
                    let mut ct = Vec::with_capacity(padded.len());
                    if is_256 {
                        if let Ok(cipher) = aes::Aes256::new_from_slice(&key_bytes) {
                            for chunk in padded.chunks_exact(16) {
                                let mut block = *aes::Block::from_slice(chunk);
                                cipher.encrypt_block(&mut block);
                                ct.extend_from_slice(&block);
                            }
                            return encode_hex(&ct);
                        }
                    } else if let Ok(cipher) = aes::Aes128::new_from_slice(&key_bytes) {
                        for chunk in padded.chunks_exact(16) {
                            let mut block = *aes::Block::from_slice(chunk);
                            cipher.encrypt_block(&mut block);
                            ct.extend_from_slice(&block);
                        }
                        return encode_hex(&ct);
                    }
                } else if mode_upper.contains("GCM") {
                    let nonce_bytes = prepare_aes_nonce_12(&iv);
                    let nonce = Nonce::from_slice(&nonce_bytes);
                    if is_256 {
                        if let Ok(cipher) = Aes256Gcm::new_from_slice(&key_bytes) {
                            if let Ok(ciphertext) = cipher.encrypt(nonce, data.as_ref()) {
                                return encode_hex(&ciphertext);
                            }
                        }
                    } else if let Ok(cipher) = Aes128Gcm::new_from_slice(&key_bytes) {
                        if let Ok(ciphertext) = cipher.encrypt(nonce, data.as_ref()) {
                            return encode_hex(&ciphertext);
                        }
                    }
                } else {
                    // CBC mode (default for CryptoJS)
                    let iv_bytes = prepare_aes_iv_16(&iv);
                    if is_256 {
                        if let Ok(cipher) = Aes256CbcEnc::new_from_slices(&key_bytes, &iv_bytes) {
                            let mut buf = vec![0u8; data.len() + 16];
                            if let Ok(ct) = cipher.encrypt_padded_b2b_mut::<Pkcs7>(&data, &mut buf)
                            {
                                return encode_hex(ct);
                            }
                        }
                    } else if let Ok(cipher) = Aes128CbcEnc::new_from_slices(&key_bytes, &iv_bytes)
                    {
                        let mut buf = vec![0u8; data.len() + 16];
                        if let Ok(ct) = cipher.encrypt_padded_b2b_mut::<Pkcs7>(&data, &mut buf) {
                            return encode_hex(ct);
                        }
                    }
                }
                String::new()
            },
        ),
    )?;

    // 5. __crypto_aes_decrypt_hex(mode, key_hex, iv_hex, data_hex) -> hex
    global.set(
        "__crypto_aes_decrypt_hex",
        Func::from(
            |mode: String, key_hex: String, iv_hex: String, data_hex: String| -> String {
                let key = decode_hex(&key_hex);
                let iv = decode_hex(&iv_hex);
                let data = decode_hex(&data_hex);
                let (key_bytes, is_256) = prepare_aes_key(&key);
                let mode_upper = mode.to_uppercase();

                if mode_upper.contains("ECB") {
                    if data.is_empty() || data.len() % 16 != 0 {
                        return String::new();
                    }
                    let mut pt = Vec::with_capacity(data.len());
                    if is_256 {
                        if let Ok(cipher) = aes::Aes256::new_from_slice(&key_bytes) {
                            for chunk in data.chunks_exact(16) {
                                let mut block = *aes::Block::from_slice(chunk);
                                cipher.decrypt_block(&mut block);
                                pt.extend_from_slice(&block);
                            }
                            if let Some(unpadded) = pkcs7_unpad(&pt) {
                                return encode_hex(unpadded);
                            }
                        }
                    } else if let Ok(cipher) = aes::Aes128::new_from_slice(&key_bytes) {
                        for chunk in data.chunks_exact(16) {
                            let mut block = *aes::Block::from_slice(chunk);
                            cipher.decrypt_block(&mut block);
                            pt.extend_from_slice(&block);
                        }
                        if let Some(unpadded) = pkcs7_unpad(&pt) {
                            return encode_hex(unpadded);
                        }
                    }
                } else if mode_upper.contains("GCM") {
                    let nonce_bytes = prepare_aes_nonce_12(&iv);
                    let nonce = Nonce::from_slice(&nonce_bytes);
                    if is_256 {
                        if let Ok(cipher) = Aes256Gcm::new_from_slice(&key_bytes) {
                            if let Ok(plaintext) = cipher.decrypt(nonce, data.as_ref()) {
                                return encode_hex(&plaintext);
                            }
                        }
                    } else if let Ok(cipher) = Aes128Gcm::new_from_slice(&key_bytes) {
                        if let Ok(plaintext) = cipher.decrypt(nonce, data.as_ref()) {
                            return encode_hex(&plaintext);
                        }
                    }
                } else {
                    // CBC mode
                    let iv_bytes = prepare_aes_iv_16(&iv);
                    if is_256 {
                        if let Ok(cipher) = Aes256CbcDec::new_from_slices(&key_bytes, &iv_bytes) {
                            let mut buf = vec![0u8; data.len() + 16];
                            if let Ok(pt) = cipher.decrypt_padded_b2b_mut::<Pkcs7>(&data, &mut buf)
                            {
                                return encode_hex(pt);
                            }
                        }
                    } else if let Ok(cipher) = Aes128CbcDec::new_from_slices(&key_bytes, &iv_bytes)
                    {
                        let mut buf = vec![0u8; data.len() + 16];
                        if let Ok(pt) = cipher.decrypt_padded_b2b_mut::<Pkcs7>(&data, &mut buf) {
                            return encode_hex(pt);
                        }
                    }
                }
                String::new()
            },
        ),
    )?;

    // 6. Base64 & UTF-8 legacy bridges
    global.set(
        "__crypto_base64_encode",
        Func::from(|data_str: String| -> String {
            base64::engine::general_purpose::STANDARD.encode(data_str.as_bytes())
        }),
    )?;

    global.set(
        "__crypto_base64_decode",
        Func::from(|data_str: String| -> String {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data_str)
                .unwrap_or_default();
            String::from_utf8_lossy(&bytes).to_string()
        }),
    )?;

    global.set(
        "__crypto_utf8_to_hex",
        Func::from(|data_str: String| -> String { encode_hex(data_str.as_bytes()) }),
    )?;

    global.set(
        "__crypto_hex_to_utf8",
        Func::from(|hex_str: String| -> String {
            let bytes = decode_hex(&hex_str);
            String::from_utf8_lossy(&bytes).to_string()
        }),
    )?;

    Ok(())
}
