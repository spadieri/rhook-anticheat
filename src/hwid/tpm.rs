// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The TPM's endorsement key, read three ways.
//!
//! The endorsement key (EK) is created from a seed burned into the TPM,
//! and its manufacturer signs a certificate for it. That makes it the
//! strongest hardware identifier on a PC -- and the one spoofers work
//! hardest on, usually by editing what Windows *caches* about it rather
//! than the chip. Three views of the RSA EK's public modulus:
//!
//! - **The chip** -- `TPM2_ReadPublic` on the persistent EK handle
//!   `0x81010001`, sent through TBS.
//! - **The registry cache** -- `Services\TPM\WMI\Endorsement\EkPub`, a
//!   `BCRYPT_RSAPUBLIC_BLOB` Windows writes when it provisions the TPM, and
//!   what most software reads.
//! - **The EK certificate** -- the manufacturer's certificate, cached under
//!   `Endorsement\EKCertStore`, whose subject key is the EK.
//!
//! Which view disagrees tells the story. A cache that differs from a chip
//! and certificate that agree has no honest explanation: Windows writes
//! the cache from the chip. A chip that differs from a cache and
//! certificate that agree is what a TPM reset looks like (a firmware TPM
//! after a CPU or BIOS change) until Windows provisions it again -- and
//! also what an intercepted chip answer looks like, so it is a warning.
//!
//! None of this is attestation. A spoofer that rewrites all three, or a
//! software TPM, passes. Proving the EK is real takes a server that checks
//! the certificate chain up to the manufacturer and has the TPM prove it
//! holds the key -- see `docs/hwid-spoofing.md`.

use windows::Win32::Security::Cryptography::{
    CertCreateCertificateContext, CertFreeCertificateContext, X509_ASN_ENCODING,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SAM_FLAGS, RRF_RT_REG_BINARY, RegCloseKey,
    RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows::Win32::System::TpmBaseServices::{
    TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS,
    TBS_CONTEXT_PARAMS2, TBS_CONTEXT_PARAMS2_0, TBS_CONTEXT_VERSION_TWO, Tbsi_Context_Create,
    Tbsip_Context_Close, Tbsip_Submit_Command,
};
use windows::core::{HSTRING, PWSTR};

const ENDORSEMENT: &str = r"SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement";
/// The RSA EK's persistent handle (TCG EK Credential Profile).
const EK_HANDLE: u32 = 0x8101_0001;
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_NULL: u16 = 0x0010;
/// `TBS_CONTEXT_PARAMS2.includeTpm20`.
const INCLUDE_TPM20: u32 = 1 << 2;
/// `CERT_CERT_PROP_ID`: the element holding the encoded certificate in a
/// serialized store entry.
const CERT_CERT_PROP_ID: u32 = 32;
const BCRYPT_RSAPUBLIC_MAGIC: &[u8; 4] = b"RSA1";

/// A big-endian RSA modulus, leading zeros stripped.
pub type Modulus = Vec<u8>;

fn strip(b: &[u8]) -> Modulus {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[first..].to_vec()
}

// ---- the chip --------------------------------------------------------

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// The RSA modulus in a `TPM2_ReadPublic` response, or why there is none.
pub fn parse_read_public(r: &[u8]) -> Result<Modulus, String> {
    let rc = be32(r, 6).ok_or("short response")?;
    if rc != 0 {
        return Err(format!(
            "TPM returned 0x{rc:X} (no persistent EK at 0x{EK_HANDLE:08X})"
        ));
    }
    // TPM2B_PUBLIC at 10: size, then TPMT_PUBLIC.
    let mut o = 12;
    let kind = be16(r, o).ok_or("short public area")?;
    if kind != TPM_ALG_RSA {
        return Err(format!(
            "the EK at 0x{EK_HANDLE:08X} is not RSA (type 0x{kind:04X})"
        ));
    }
    o += 2 + 2 + 4; // type, nameAlg, objectAttributes
    o += 2 + be16(r, o).ok_or("short authPolicy")? as usize; // TPM2B_DIGEST
    // TPMS_RSA_PARMS: symmetric, scheme, keyBits, exponent.
    let sym = be16(r, o).ok_or("short parameters")?;
    o += 2;
    if sym != TPM_ALG_NULL {
        o += 4; // keyBits, mode
    }
    let scheme = be16(r, o).ok_or("short parameters")?;
    o += 2;
    if scheme != TPM_ALG_NULL {
        o += 2; // hashAlg
    }
    o += 2 + 4; // keyBits, exponent
    let n = be16(r, o).ok_or("short unique")? as usize;
    let m = r.get(o + 2..o + 2 + n).ok_or("modulus out of range")?;
    Ok(strip(m))
}

/// `TPM2_ReadPublic(EK)` through TBS.
pub fn from_chip() -> Result<Modulus, String> {
    let mut cmd = Vec::with_capacity(14);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&14u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_READ_PUBLIC.to_be_bytes());
    cmd.extend_from_slice(&EK_HANDLE.to_be_bytes());

    let params = TBS_CONTEXT_PARAMS2 {
        version: TBS_CONTEXT_VERSION_TWO,
        Anonymous: TBS_CONTEXT_PARAMS2_0 {
            asUINT32: INCLUDE_TPM20,
        },
    };
    let mut ctx: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut out = vec![0u8; 4096];
    let mut len = out.len() as u32;
    // SAFETY: TBS reads `params` as the v2 structure its version names,
    // writes at most `len` bytes of answer, and the context is closed on
    // every path after it was opened.
    unsafe {
        let rc = Tbsi_Context_Create(
            (&params as *const TBS_CONTEXT_PARAMS2).cast::<TBS_CONTEXT_PARAMS>(),
            &mut ctx,
        );
        if rc != 0 {
            return Err(format!("no TPM 2.0 reachable through TBS (0x{rc:08X})"));
        }
        let rc = Tbsip_Submit_Command(
            ctx,
            TBS_COMMAND_LOCALITY_ZERO,
            TBS_COMMAND_PRIORITY_NORMAL,
            &cmd,
            out.as_mut_ptr(),
            &mut len,
        );
        Tbsip_Context_Close(ctx);
        if rc != 0 {
            return Err(format!("TBS refused the command (0x{rc:08X})"));
        }
    }
    out.truncate(len as usize);
    parse_read_public(&out)
}

// ---- the registry cache ---------------------------------------------

fn reg_binary(subkey: &str, value: &str) -> Result<Vec<u8>, String> {
    let (subkey, value) = (HSTRING::from(subkey), HSTRING::from(value));
    let mut size = 0u32;
    // SAFETY: size query, then a buffer of exactly that size.
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            &value,
            RRF_RT_REG_BINARY,
            None,
            None,
            Some(&mut size),
        )
        .ok()
        .map_err(|e| e.message())?;
        let mut buf = vec![0u8; size as usize];
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            &value,
            RRF_RT_REG_BINARY,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .ok()
        .map_err(|e| e.message())?;
        buf.truncate(size as usize);
        Ok(buf)
    }
}

/// The modulus in a `BCRYPT_RSAPUBLIC_BLOB`: a 24-byte header (magic, bit
/// length, exponent and modulus sizes, two unused prime sizes), the
/// exponent, then the modulus, both big-endian.
pub fn parse_bcrypt_rsa(b: &[u8]) -> Result<Modulus, String> {
    if b.len() < 24 || &b[..4] != BCRYPT_RSAPUBLIC_MAGIC {
        return Err("not a BCRYPT_RSAPUBLIC_BLOB".into());
    }
    let le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let (exp, n) = (le(8), le(12));
    let m = b
        .get(24 + exp..24 + exp + n)
        .ok_or("modulus out of range")?;
    Ok(strip(m))
}

pub fn from_registry() -> Result<Modulus, String> {
    let blob = reg_binary(ENDORSEMENT, "EkPub").map_err(|e| format!("EkPub not readable: {e}"))?;
    parse_bcrypt_rsa(&blob)
}

// ---- the EK certificate ---------------------------------------------

/// The DER certificate inside a serialized certificate-store entry: a
/// list of `{ id, encoding, length, data }` elements.
pub fn der_from_serialized(b: &[u8]) -> Option<&[u8]> {
    let mut o = 0;
    while o + 12 <= b.len() {
        let le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let (id, len) = (le(o), le(o + 8) as usize);
        let data = b.get(o + 12..o + 12 + len)?;
        if id == CERT_CERT_PROP_ID {
            return Some(data);
        }
        o += 12 + len;
    }
    None
}

/// DER length at `o`: returns (length, header size).
fn der_len(b: &[u8], o: usize) -> Option<(usize, usize)> {
    let first = *b.get(o)?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let n = (first & 0x7F) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let len = b
        .get(o + 1..o + 1 + n)?
        .iter()
        .fold(0usize, |a, &x| (a << 8) | x as usize);
    Some((len, 1 + n))
}

/// The modulus of a DER `RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }`.
pub fn parse_rsa_public_key(b: &[u8]) -> Option<Modulus> {
    if *b.first()? != 0x30 {
        return None;
    }
    let (_, h) = der_len(b, 1)?;
    let o = 1 + h;
    if *b.get(o)? != 0x02 {
        return None;
    }
    let (n, h) = der_len(b, o + 1)?;
    Some(strip(b.get(o + 1 + h..o + 1 + h + n)?))
}

/// The subject key's modulus of a DER X.509 certificate, if it is RSA.
fn cert_modulus(der: &[u8]) -> Option<Modulus> {
    // SAFETY: the context is only read while alive and freed once.
    unsafe {
        let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der);
        if ctx.is_null() {
            return None;
        }
        let info = (*ctx).pCertInfo;
        let key = &(*info).SubjectPublicKeyInfo.PublicKey;
        let bytes = core::slice::from_raw_parts(key.pbData, key.cbData as usize).to_vec();
        let _ = CertFreeCertificateContext(Some(ctx));
        parse_rsa_public_key(&bytes)
    }
}

/// Every RSA certificate cached in the EK certificate store.
pub fn from_certificates() -> Result<Vec<Modulus>, String> {
    let store = format!(r"{ENDORSEMENT}\EKCertStore\Certificates");
    let mut key = HKEY::default();
    // SAFETY: the key is closed on every path after it was opened; names
    // are read into a buffer whose size travels with it.
    let names = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(store.as_str()),
            None,
            REG_SAM_FLAGS(KEY_READ.0),
            &mut key,
        )
        .ok()
        .map_err(|e| format!("EK certificate store not readable: {}", e.message()))?;
        let mut names = Vec::new();
        for i in 0.. {
            let mut buf = [0u16; 256];
            let mut n = buf.len() as u32;
            let rc = RegEnumKeyExW(
                key,
                i,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut n,
                None,
                None,
                None,
                None,
            );
            if rc.is_err() {
                break;
            }
            names.push(String::from_utf16_lossy(&buf[..n as usize]));
        }
        let _ = RegCloseKey(key);
        names
    };
    Ok(names
        .iter()
        .filter_map(|n| reg_binary(&format!(r"{store}\{n}"), "Blob").ok())
        .filter_map(|blob| der_from_serialized(&blob).and_then(cert_modulus))
        .collect())
}

/// SHA-256 of the modulus as hex, for showing (masked) which key a view
/// holds without printing the key.
pub fn fingerprint(m: &Modulus) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(m)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ReadPublic response for an RSA EK with the default EK template:
    /// AES-128-CFB symmetric, NULL scheme, 2048-bit key, a 4-byte modulus
    /// standing in for the real 256.
    fn response(modulus: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
        p.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA-256
        p.extend_from_slice(&0x0003_00B2u32.to_be_bytes());
        p.extend_from_slice(&32u16.to_be_bytes());
        p.extend_from_slice(&[0xAA; 32]);
        p.extend_from_slice(&0x0006u16.to_be_bytes()); // AES
        p.extend_from_slice(&128u16.to_be_bytes());
        p.extend_from_slice(&0x0043u16.to_be_bytes()); // CFB
        p.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        p.extend_from_slice(&2048u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        p.extend_from_slice(modulus);
        let mut r = Vec::new();
        r.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        r.extend_from_slice(&0u32.to_be_bytes()); // size, unchecked
        r.extend_from_slice(&0u32.to_be_bytes()); // rc
        r.extend_from_slice(&(p.len() as u16).to_be_bytes());
        r.extend_from_slice(&p);
        r
    }

    #[test]
    fn read_public_modulus() {
        assert_eq!(
            parse_read_public(&response(&[0, 0xC1, 2, 3])),
            Ok(vec![0xC1, 2, 3])
        );
    }

    #[test]
    fn read_public_error_code() {
        let mut r = response(&[1]);
        r[6..10].copy_from_slice(&0x18Bu32.to_be_bytes()); // TPM_RC_HANDLE
        assert!(parse_read_public(&r).is_err());
    }

    #[test]
    fn bcrypt_blob() {
        let mut b = Vec::new();
        b.extend_from_slice(BCRYPT_RSAPUBLIC_MAGIC);
        for v in [2048u32, 3, 4, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[1, 0, 1]);
        b.extend_from_slice(&[0xC1, 2, 3, 4]);
        assert_eq!(parse_bcrypt_rsa(&b), Ok(vec![0xC1, 2, 3, 4]));
        assert!(parse_bcrypt_rsa(b"RSA2xxxxxxxxxxxxxxxxxxxxxxxx").is_err());
    }

    #[test]
    fn der_rsa_public_key() {
        // SEQUENCE { INTEGER 0x00C10203, INTEGER 65537 }
        let der = [
            0x30, 0x0B, 0x02, 0x04, 0x00, 0xC1, 0x02, 0x03, 0x02, 0x03, 1, 0, 1,
        ];
        assert_eq!(parse_rsa_public_key(&der), Some(vec![0xC1, 2, 3]));
    }

    #[test]
    fn serialized_store_entry() {
        let mut b = Vec::new();
        for (id, data) in [
            (0x5Cu32, &[0u8, 8, 0, 0][..]),
            (CERT_CERT_PROP_ID, &[0x30, 0][..]),
        ] {
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(data);
        }
        assert_eq!(der_from_serialized(&b), Some(&[0x30, 0][..]));
    }
}
