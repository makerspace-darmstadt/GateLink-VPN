// SPDX-License-Identifier: GPL-3.0-or-later
//! The certificate a connection signs in with: files the profile names, read at every connect (`load`). One file
//! with both (a .p12/.pfx file, or PEM), or the certificate's file and the key's (PEM or DER). The files stay
//! where they are: nothing of them is copied or kept anywhere. Only a passphrase, if the file or the key has one,
//! is kept in the system's keychain like the other secrets.
//!
//! Everything here runs in the app, as the user. The privileged helper never opens a path it was given.

use std::path::Path;

use rustls::pki_types::PrivateKeyDer;
use zeroize::Zeroizing;

use crate::protocol::{CertDer, KeyKind, PrivateKey};

/// The largest file read: a certificate with its chain and key is some kB.
const MAX_FILE: u64 = 1024 * 1024;

/// Where a certificate and its key came from, for the messages.
struct Origin {
    cert: String,
    key: String,
}

impl Origin {
    fn files(cert: &Path, key: &Path) -> Self {
        Self {
            cert: cert.display().to_string(),
            key: key.display().to_string(),
        }
    }

    /// What to do about a certificate or key that can't be used.
    fn again(&self) -> &'static str {
        "choose the certificate and the key that were made together under Sign-in"
    }

    fn cert_unusable(&self, why: &str, help: &str) -> String {
        unusable("certificate", &self.cert, why, help)
    }

    fn key_unusable(&self, why: &str) -> String {
        unusable("private key", &self.key, why, self.again())
    }
}

fn unusable(what: &str, origin: &str, why: &str, help: &str) -> String {
    crate::diag(
        "error",
        &format!("the {what} can't be used"),
        &format!("{origin}: {why}"),
        help,
    )
}

fn read(what: &str, file: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let bad = |why: &str| {
        unusable(
            what,
            &file.display().to_string(),
            why,
            "choose the file again under Sign-in",
        )
    };
    let mut data = Zeroizing::new(Vec::new());
    std::fs::File::open(file)
        .and_then(|f| {
            std::io::Read::read_to_end(&mut std::io::Read::take(f, MAX_FILE + 1), &mut data)
        })
        .map_err(|e| bad(&e.to_string()))?;
    if data.len() as u64 > MAX_FILE {
        return Err(bad("it's larger than 1 MiB"));
    }
    Ok(data)
}

/// What a file holds by way of a private key.
enum KeyFound {
    Plain(PrivateKey),
    /// PKCS#8 under a passphrase (`ENCRYPTED PRIVATE KEY`), DER
    Encrypted(Vec<u8>),
    /// OpenSSL's old PEM encryption (`Proc-Type: 4,ENCRYPTED`), which this app doesn't undo
    Legacy,
    None,
}

/// The private key in `data`: PEM (PKCS#8, PKCS#1 or SEC1), whatever text stands around it, or DER.
fn find_key(data: &[u8]) -> KeyFound {
    let made = |kind, der| PrivateKey::new(kind, der).map_or(KeyFound::None, KeyFound::Plain);
    let text = String::from_utf8_lossy(crate::tls::without_bom(data));
    if text.contains("Proc-Type: 4,ENCRYPTED") {
        return KeyFound::Legacy;
    }
    for block in x509_parser::pem::Pem::iter_from_buffer(text.as_bytes()).filter_map(Result::ok) {
        let kind = match block.label.as_str() {
            "PRIVATE KEY" => KeyKind::Any,
            "RSA PRIVATE KEY" => KeyKind::Rsa,
            "EC PRIVATE KEY" => KeyKind::Ecdsa,
            "ENCRYPTED PRIVATE KEY" => return KeyFound::Encrypted(block.contents),
            _ => continue,
        };
        return made(kind, block.contents);
    }
    // no PEM: DER, if it is a key at all. Which encoding it is can't be told reliably from the bytes: charon's
    // "any" tries them all
    made(KeyKind::Any, data.to_vec())
}

const LEGACY: &str =
    "it is protected with a passphrase in OpenSSL's old format, which this app can't read";
const LEGACY_HELP: &str = "convert it (openssl pkey -in key.pem -aes256 -out key-new.pem), then choose the new file under Sign-in";

/// The public key (SubjectPublicKeyInfo, DER) that belongs to `key`; None when it is no key of a kind this knows.
fn public_of(key: &PrivateKey) -> Option<Vec<u8>> {
    let der = key.expose_der();
    let encodings = [
        (KeyKind::Any, PrivateKeyDer::Pkcs8(der.into())),
        (KeyKind::Ecdsa, PrivateKeyDer::Sec1(der.into())),
        (KeyKind::Rsa, PrivateKeyDer::Pkcs1(der.into())),
    ];
    encodings
        .iter()
        // a DER file is `Any` whatever its encoding
        .filter(|(kind, _)| key.kind() == KeyKind::Any || key.kind() == *kind)
        .find_map(|(_, der)| rustls::crypto::aws_lc_rs::sign::any_supported_type(der).ok())
        .and_then(|signer| signer.public_key().map(|k| k.as_ref().to_vec()))
}

fn public_in(cert: &CertDer) -> Option<Vec<u8>> {
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).ok()?;
    Some(c.tbs_certificate.subject_pki.raw.to_vec())
}

fn certs_in(data: &[u8]) -> Vec<CertDer> {
    crate::tls::certs_from_blob(data)
        .into_iter()
        .filter_map(|c| CertDer::new(c.as_ref().to_vec()).ok())
        .collect()
}

/// ML-DSA-44, -65 and -87 (FIPS 204), as the algorithm of a key and of a certificate's public key.
const ML_DSA: [&str; 3] = [
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
];

/// The ML-DSA algorithm of `key` (PKCS#8), if it is one. This app has no ML-DSA of its own to work out the public
/// key with: strongSwan signs with the key.
fn ml_dsa_of(key: &PrivateKey) -> Option<String> {
    if key.kind() != KeyKind::Any {
        return None;
    }
    let info = pkcs8::PrivateKeyInfoRef::try_from(key.expose_der()).ok()?;
    let oid = info.algorithm.oid.to_string();
    ML_DSA.contains(&oid.as_str()).then_some(oid)
}

fn algorithm_in(cert: &CertDer) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).ok()?;
    Some(
        c.tbs_certificate
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string(),
    )
}

/// Of `certs`, the one `key` belongs to. Refuses a key of an unknown kind and a certificate that isn't valid today.
/// With an ML-DSA key, the first certificate of the same ML-DSA kind is taken: whether the two were made together
/// shows at connect.
fn choose(
    certs: Vec<CertDer>,
    key: PrivateKey,
    o: &Origin,
) -> Result<(CertDer, PrivateKey), String> {
    let mut certs = certs.into_iter();
    let cert = if let Some(public) = public_of(&key) {
        certs.find(|c| public_in(c).as_ref() == Some(&public))
    } else if let Some(algorithm) = ml_dsa_of(&key) {
        certs.find(|c| algorithm_in(c).as_ref() == Some(&algorithm))
    } else {
        return Err(o.key_unusable("it holds no RSA, ECDSA, Ed25519 or ML-DSA private key"));
    }
    .ok_or_else(|| o.key_unusable("it doesn't belong to the certificate"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_der())
        .map_err(|_| o.cert_unusable("it holds no certificate", o.again()))?;
    let validity = parsed.validity();
    if !validity.is_valid() {
        let why = if validity.not_after < x509_parser::time::ASN1Time::now() {
            format!("the certificate expired on {}", validity.not_after)
        } else {
            format!("the certificate is valid only from {}", validity.not_before)
        };
        return Err(o.cert_unusable(
            &why,
            "ask your administrator for a new certificate; if the date is wrong, check this computer's clock",
        ));
    }
    Ok((cert, key))
}

/// Why reading a certificate and its key didn't give them.
#[derive(Debug, PartialEq)]
pub enum LoadError {
    /// the file holds a certificate and no key: the key's file is needed too
    NeedsKey,
    /// the file or the key is protected: the passphrase is needed
    NeedsPassphrase,
    WrongPassphrase,
    /// for the user, as the app's other errors
    Failed(String),
}

impl From<String> for LoadError {
    fn from(e: String) -> Self {
        LoadError::Failed(e)
    }
}

/// Whether `data` is a PKCS#12 file: a SEQUENCE that starts with the version, the INTEGER 3.
fn is_pkcs12(data: &[u8]) -> bool {
    let body = match data {
        [0x30, len, rest @ ..] if *len < 0x80 => rest,
        [0x30, len, rest @ ..] => rest.get(usize::from(len & 0x7f)..).unwrap_or(&[]),
        _ => &[],
    };
    body.starts_with(&[0x02, 0x01, 0x03])
}

/// The key and certificates of a PKCS#12 file.
fn from_pkcs12(
    file: &Path,
    data: &[u8],
    passphrase: Option<&str>,
) -> Result<(Vec<CertDer>, PrivateKey), LoadError> {
    use p12_keystore::error::Error;
    use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
    let bad = |why: &str| {
        unusable(
            "certificate",
            &file.display().to_string(),
            why,
            "ask your administrator for the file again, or export it once more with its private key",
        )
    };
    // one without a passphrase is protected with the empty one
    let store = KeyStore::from_pkcs12(data, passphrase.unwrap_or(""), Pkcs12ImportPolicy::Strict)
        .map_err(|e| match (e, passphrase) {
        (Error::MacError(_) | Error::Pkcs5Error(_) | Error::UnpadError, None) => {
            LoadError::NeedsPassphrase
        }
        (Error::MacError(_) | Error::Pkcs5Error(_) | Error::UnpadError, Some(_)) => {
            LoadError::WrongPassphrase
        }
        (e, _) => LoadError::Failed(bad(&format!("it can't be read ({e})"))),
    })?;
    let (_, chain) = store
        .private_key_chain()
        .ok_or_else(|| bad("it holds no private key with its certificate"))?;
    let key = PrivateKey::new(KeyKind::Any, chain.key().as_der().to_vec())
        .map_err(|_| bad("it holds no private key with its certificate"))?;
    let certs = chain
        .certs()
        .iter()
        .filter_map(|c| CertDer::new(c.as_der().to_vec()).ok())
        .collect();
    Ok((certs, key))
}

/// Take the passphrase off a PKCS#8 key.
fn decrypt(encrypted: &[u8], passphrase: &str, o: &Origin) -> Result<PrivateKey, LoadError> {
    use pkcs8::{EncryptedPrivateKeyInfoRef, Error, pkcs5};
    let bad = |e: &dyn std::fmt::Display| o.key_unusable(&format!("it can't be decrypted ({e})"));
    let info = EncryptedPrivateKeyInfoRef::try_from(encrypted).map_err(|e| bad(&e))?;
    let plain = info.decrypt(passphrase).map_err(|e| match e {
        // a wrong passphrase mostly shows as bad padding, now and then as a key that doesn't parse
        Error::EncryptedPrivateKey(pkcs5::Error::DecryptFailed) | Error::Asn1(_) => {
            LoadError::WrongPassphrase
        }
        e => LoadError::Failed(bad(&e)),
    })?;
    PrivateKey::new(KeyKind::Any, plain.as_bytes().to_vec()).map_err(|_| LoadError::WrongPassphrase)
}

/// The certificate in `cert_file` and its private key: in the same file (a .p12/.pfx file, or PEM with both), or
/// in `key_file` (PEM or DER). Of several certificates, the one the key belongs to is taken. Refuses a certificate
/// that isn't valid today. The errors say what is still needed: the key's file, or the passphrase.
pub fn load(
    cert_file: &Path,
    key_file: Option<&Path>,
    passphrase: Option<&str>,
) -> Result<(CertDer, PrivateKey), LoadError> {
    let o = Origin::files(cert_file, key_file.unwrap_or(cert_file));
    let data = read("certificate", cert_file)?;
    let (certs, key) = if is_pkcs12(&data) {
        from_pkcs12(cert_file, &data, passphrase)?
    } else {
        let certs = certs_in(&data);
        if certs.is_empty() {
            return Err(o
                .cert_unusable(
                    "it holds no certificate",
                    "choose a .p12 or .pfx file, or your certificate as a PEM or DER file, under Sign-in",
                )
                .into());
        }
        let key_data;
        let found = match key_file {
            Some(f) => {
                key_data = read("private key", f)?;
                find_key(&key_data)
            }
            None => find_key(&data),
        };
        let key = match (found, passphrase) {
            (KeyFound::Plain(key), _) => key,
            (KeyFound::Encrypted(_), None) => return Err(LoadError::NeedsPassphrase),
            (KeyFound::Encrypted(der), Some(passphrase)) => decrypt(&der, passphrase, &o)?,
            (KeyFound::Legacy, _) => {
                return Err(unusable("private key", &o.key, LEGACY, LEGACY_HELP).into());
            }
            (KeyFound::None, _) if key_file.is_none() => return Err(LoadError::NeedsKey),
            (KeyFound::None, _) => return Err(o.key_unusable("it holds no private key").into()),
        };
        (certs, key)
    };
    Ok(choose(certs, key, &o)?)
}

/// `load` at connect, when nobody can be asked: what is still needed is an error for the user. An empty
/// `passphrase` is none.
pub fn load_to_connect(
    cert_file: &Path,
    key_file: Option<&Path>,
    passphrase: &str,
) -> Result<(CertDer, PrivateKey), String> {
    let protected = key_file.unwrap_or(cert_file).display().to_string();
    let again = "choose the file again under Sign-in and enter its passphrase";
    load(
        cert_file,
        key_file,
        (!passphrase.is_empty()).then_some(passphrase),
    )
    .map_err(|e| match e {
        LoadError::NeedsKey => unusable(
            "certificate",
            &cert_file.display().to_string(),
            "it holds no private key",
            "choose the private key's file under Sign-in too",
        ),
        LoadError::NeedsPassphrase => unusable(
            "private key",
            &protected,
            "it is protected with a passphrase, and none is kept for it",
            again,
        ),
        LoadError::WrongPassphrase => unusable(
            "private key",
            &protected,
            "the passphrase kept for it doesn't fit",
            again,
        ),
        LoadError::Failed(e) => e,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Made for these tests with openssl and used nowhere else: `ec` (P-384, PKCS#8; `ec-sec1.key` and `ec.der*`
    /// are the same pair in other encodings), `rsa` (2048 bit, PKCS#1), `expired.pem` (for the `ec` key),
    /// `other.key` (belongs to no certificate), `bundle.pem` (the rsa certificate, the ec certificate, the ec key).
    fn file(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/client")
            .join(name)
    }

    /// The certificate and key of two files without a passphrase.
    fn pair(cert: &str, key: &str) -> Result<(CertDer, PrivateKey), String> {
        load_to_connect(&file(cert), Some(&file(key)), "")
    }

    fn subject(cert: &CertDer) -> String {
        let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).unwrap();
        c.subject().to_string()
    }

    #[test]
    fn every_key_encoding_is_read() {
        for (cert, key, kind) in [
            ("ec.pem", "ec.key", KeyKind::Any),
            ("ec.pem", "ec-sec1.key", KeyKind::Ecdsa),
            ("ec.pem", "ec.der.key", KeyKind::Any),
            ("ec.der", "ec.der.key", KeyKind::Any),
            ("ec.pem", "ec-sec1.der.key", KeyKind::Any),
            ("rsa.pem", "rsa.key", KeyKind::Rsa),
        ] {
            let (_, k) = pair(cert, key).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(k.kind(), kind, "{key}");
        }
    }

    /// `mldsa65` is an ML-DSA-65 pair, `mldsa87.key` an ML-DSA-87 key without a certificate.
    #[test]
    fn an_ml_dsa_key_goes_with_a_certificate_of_its_kind() {
        let (cert, key) = pair("mldsa65.pem", "mldsa65.key").unwrap();
        assert_eq!(subject(&cert), "CN=mldsa test");
        assert_eq!(key.kind(), KeyKind::Any);
        for (cert, key) in [("mldsa65.pem", "mldsa87.key"), ("ec.pem", "mldsa65.key")] {
            let e = pair(cert, key).unwrap_err();
            assert!(e.contains("doesn't belong to the certificate"), "{e}");
        }
        let e = pair("mldsa65.pem", "ec.key").unwrap_err();
        assert!(e.contains("doesn't belong to the certificate"), "{e}");
    }

    #[test]
    fn one_file_may_hold_both_and_the_keys_certificate_is_taken() {
        let (cert, _) = pair("bundle.pem", "bundle.pem").unwrap();
        assert_eq!(subject(&cert), "CN=alice test");
        let (cert, _) = load(&file("bundle.pem"), None, None).unwrap();
        assert_eq!(subject(&cert), "CN=alice test");
    }

    #[test]
    fn what_cannot_work_is_refused_with_the_reason() {
        let e = |cert: &str, key: &str| pair(cert, key).unwrap_err();
        assert!(e("ec.pem", "other.key").contains("doesn't belong to the certificate"));
        assert!(e("ec.pem", "rsa.key").contains("doesn't belong to the certificate"));
        assert!(e("ec.pem", "encrypted.key").contains("none is kept for it"));
        assert!(e("expired.pem", "ec.key").contains("expired on"));
        assert!(e("ec.key", "ec.key").contains("holds no certificate"));
        assert!(e("ec.pem", "ec.pem").contains("holds no private key"));
        assert!(
            e("ec.pem", "ec.der").contains("holds no RSA, ECDSA, Ed25519 or ML-DSA private key")
        );
        assert!(e("missing.pem", "ec.key").contains("the certificate can't be used"));
        assert!(e("ec.pem", "missing.key").contains("the private key can't be used"));
    }

    /// `encrypted.key`: the `ec` key under the passphrase "test". The .p12 files: `ec` ("test"; `ec-nopass`: none),
    /// `rsa-legacy` (3DES and RC2 as older systems write them, "test"), `rsa-extra` (the rsa pair and the
    /// unrelated ec certificate, "pässwörd").
    #[test]
    fn protected_files_are_read_with_their_passphrase() {
        let ok = |file: &str, key: Option<&str>, pass: Option<&str>, subject: &str| {
            let key = key.map(self::file);
            let (cert, _) = load(&self::file(file), key.as_deref(), pass)
                .unwrap_or_else(|e| panic!("{file}: {e:?}"));
            assert_eq!(self::subject(&cert), subject, "{file}");
        };
        ok("bundle.pem", None, None, "CN=alice test");
        ok("ec.pem", Some("ec.key"), None, "CN=alice test");
        ok("ec.der", Some("ec-sec1.der.key"), None, "CN=alice test");
        ok("rsa.pem", Some("rsa.key"), None, "CN=rsa test");
        ok(
            "ec.pem",
            Some("encrypted.key"),
            Some("test"),
            "CN=alice test",
        );
        ok("ec.p12", None, Some("test"), "CN=alice test");
        ok("ec-nopass.p12", None, None, "CN=alice test");
        ok("rsa-legacy.p12", None, Some("test"), "CN=rsa test");
        ok("rsa-extra.p12", None, Some("pässwörd"), "CN=rsa test");
    }

    #[test]
    fn a_load_says_what_it_still_needs() {
        let e = |file: &str, key: Option<&str>, pass: Option<&str>| {
            let key = key.map(self::file);
            load(&self::file(file), key.as_deref(), pass).unwrap_err()
        };
        assert_eq!(e("ec.pem", None, None), LoadError::NeedsKey);
        assert_eq!(
            e("ec.pem", Some("encrypted.key"), None),
            LoadError::NeedsPassphrase
        );
        assert_eq!(
            e("ec.pem", Some("encrypted.key"), Some("wrong")),
            LoadError::WrongPassphrase
        );
        for p12 in ["ec.p12", "rsa-legacy.p12", "rsa-extra.p12"] {
            assert_eq!(e(p12, None, None), LoadError::NeedsPassphrase, "{p12}");
            assert_eq!(
                e(p12, None, Some("wrong")),
                LoadError::WrongPassphrase,
                "{p12}"
            );
        }
        let failed = |file: &str, key: Option<&str>, why: &str| match e(file, key, Some("test")) {
            LoadError::Failed(e) => assert!(e.contains(why), "{file}: {e}"),
            e => panic!("{file}: {e:?}"),
        };
        failed("ec.key", None, "holds no certificate");
        failed("ec.pem", Some("ec.pem"), "holds no private key");
        failed(
            "ec.pem",
            Some("other.key"),
            "doesn't belong to the certificate",
        );
        failed("expired.pem", Some("ec.key"), "expired on");
        failed("missing.p12", None, "can't be used");
        // at connect nobody can be asked
        let e = |file: &str, key: Option<&str>, pass: &str| {
            let key = key.map(self::file);
            load_to_connect(&self::file(file), key.as_deref(), pass).unwrap_err()
        };
        assert!(e("ec.pem", None, "").contains("choose the private key's file"));
        assert!(e("ec.p12", None, "").contains("none is kept for it"));
        assert!(e("ec.p12", None, "wrong").contains("doesn't fit"));
        assert!(load_to_connect(&file("ec.p12"), None, "test").is_ok());
    }

    #[test]
    fn a_pem_file_may_have_text_around_its_blocks() {
        // as `openssl pkcs12 -in x.p12 -nodes -out x.pem` writes it
        let read = |name: &str| std::fs::read_to_string(file(name)).unwrap();
        let bag = "Bag Attributes\n    localKeyID: 01 02\nsubject=CN = alice test\n";
        let both = format!("{bag}{}{bag}{}", read("ec.pem"), read("ec.key"));
        let path = std::env::temp_dir().join(format!("gatelinkvpn-bag-{}.pem", std::process::id()));
        std::fs::write(&path, both).unwrap();
        let loaded = load(&path, None, None);
        // a certificate alone, after a byte order mark: the key's file is still asked for
        std::fs::write(&path, format!("\u{feff}{}", read("ec.pem"))).unwrap();
        let alone = load(&path, None, None);
        let _ = std::fs::remove_file(&path);
        assert_eq!(subject(&loaded.unwrap().0), "CN=alice test");
        assert_eq!(alone.unwrap_err(), LoadError::NeedsKey);
    }

    #[test]
    fn a_key_with_a_legacy_passphrase_is_recognised() {
        let pem = b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(find_key(pem), KeyFound::Legacy));
    }
}
