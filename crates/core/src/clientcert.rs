// SPDX-License-Identifier: GPL-3.0-or-later
//! The certificate a connection signs in with. Two ways to have one:
//!
//! - imported (`import`): read once from a .p12/.pfx file or PEM/DER files, a passphrase taken off, and kept as
//!   PEM text in the system's keychain like the other secrets (`from_imported` reads it back at connect);
//! - two files the profile names (`load`), read at every connect; the key must have no passphrase.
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
    imported: bool,
}

impl Origin {
    fn files(cert: &Path, key: &Path) -> Self {
        Self {
            cert: cert.display().to_string(),
            key: key.display().to_string(),
            imported: false,
        }
    }

    fn imported() -> Self {
        Self {
            cert: "the imported certificate".into(),
            key: "the imported private key".into(),
            imported: true,
        }
    }

    /// What to do about a certificate or key that can't be used.
    fn again(&self) -> &'static str {
        if self.imported {
            "import the certificate again under Sign-in → Import…"
        } else {
            "choose the certificate and the key that were made together under Sign-in, or import them there"
        }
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

/// The private key in `data`: PEM (PKCS#8, PKCS#1 or SEC1) or DER.
fn find_key(data: &[u8]) -> KeyFound {
    let made = |kind, der| PrivateKey::new(kind, der).map_or(KeyFound::None, KeyFound::Plain);
    if !data.starts_with(b"-----BEGIN") {
        // which encoding it is can't be told reliably from the bytes: charon's "any" tries them all
        return made(KeyKind::Any, data.to_vec());
    }
    let text = String::from_utf8_lossy(data);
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
    KeyFound::None
}

const LEGACY: &str =
    "it is protected with a passphrase in OpenSSL's old format, which this app can't read";
const LEGACY_HELP: &str = "convert it (openssl pkey -in key.pem -aes256 -out key-new.pem), then import the new file under Sign-in";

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

/// The certificate in `cert_file` and its private key in `key_file` (which may be the same file). Of several
/// certificates, the one the key belongs to is taken. Refuses a certificate that isn't valid today.
pub fn load(cert_file: &Path, key_file: &Path) -> Result<(CertDer, PrivateKey), String> {
    let o = Origin::files(cert_file, key_file);
    let certs = certs_in(&read("certificate", cert_file)?);
    if certs.is_empty() {
        return Err(o.cert_unusable(
            "it holds no certificate",
            "choose your certificate as a PEM or DER file under Sign-in → Certificate File, or import a .p12 or \
             .pfx file with Import…",
        ));
    }
    let key = match find_key(&read("private key", key_file)?) {
        KeyFound::Plain(key) => key,
        KeyFound::Encrypted(_) => {
            return Err(unusable(
                "private key",
                &o.key,
                "it is protected with a passphrase, which can't be asked for at every connect",
                "import it under Sign-in → Import…: the passphrase is asked for once, and the key is then kept in \
                 the system's keychain",
            ));
        }
        KeyFound::Legacy => return Err(unusable("private key", &o.key, LEGACY, LEGACY_HELP)),
        KeyFound::None => return Err(o.key_unusable("it holds no private key")),
    };
    choose(certs, key, &o)
}

/// Why an import didn't give a certificate.
#[derive(Debug, PartialEq)]
pub enum ImportError {
    /// the file holds a certificate and no key: the key's file is needed too
    NeedsKey,
    /// the file or the key is protected: ask for the passphrase and try again with it
    NeedsPassphrase,
    WrongPassphrase,
    /// for the user, as the app's other errors
    Failed(String),
}

impl From<String> for ImportError {
    fn from(e: String) -> Self {
        ImportError::Failed(e)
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
) -> Result<(Vec<CertDer>, PrivateKey), ImportError> {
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
            ImportError::NeedsPassphrase
        }
        (Error::MacError(_) | Error::Pkcs5Error(_) | Error::UnpadError, Some(_)) => {
            ImportError::WrongPassphrase
        }
        (e, _) => ImportError::Failed(bad(&format!("it can't be read ({e})"))),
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
fn decrypt(encrypted: &[u8], passphrase: &str, o: &Origin) -> Result<PrivateKey, ImportError> {
    use pkcs8::{EncryptedPrivateKeyInfoRef, Error, pkcs5};
    let bad = |e: &dyn std::fmt::Display| o.key_unusable(&format!("it can't be decrypted ({e})"));
    let info = EncryptedPrivateKeyInfoRef::try_from(encrypted).map_err(|e| bad(&e))?;
    let plain = info.decrypt(passphrase).map_err(|e| match e {
        // a wrong passphrase mostly shows as bad padding, now and then as a key that doesn't parse
        Error::EncryptedPrivateKey(pkcs5::Error::DecryptFailed) | Error::Asn1(_) => {
            ImportError::WrongPassphrase
        }
        e => ImportError::Failed(bad(&e)),
    })?;
    PrivateKey::new(KeyKind::Any, plain.as_bytes().to_vec())
        .map_err(|_| ImportError::WrongPassphrase)
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = data_encoding::BASE64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Read a certificate and its private key for keeping: from `file` alone (a .p12/.pfx file, or PEM with both),
/// or the key from `key_file`. Returns them as PEM text, the key without a passphrase: a secret, to be kept in the
/// system's keychain. The errors say what is still needed: the key's file, or the passphrase.
pub fn import(
    file: &Path,
    key_file: Option<&Path>,
    passphrase: Option<&str>,
) -> Result<String, ImportError> {
    let o = Origin::files(file, key_file.unwrap_or(file));
    let data = read("certificate", file)?;
    let (certs, key) = if is_pkcs12(&data) {
        from_pkcs12(file, &data, passphrase)?
    } else {
        let certs = certs_in(&data);
        if certs.is_empty() {
            return Err(o
                .cert_unusable(
                    "it holds no certificate",
                    "choose a .p12 or .pfx file, or your certificate as a PEM or DER file",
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
            (KeyFound::Encrypted(_), None) => return Err(ImportError::NeedsPassphrase),
            (KeyFound::Encrypted(der), Some(passphrase)) => decrypt(&der, passphrase, &o)?,
            (KeyFound::Legacy, _) => {
                return Err(unusable("private key", &o.key, LEGACY, LEGACY_HELP).into());
            }
            (KeyFound::None, _) if key_file.is_none() => return Err(ImportError::NeedsKey),
            (KeyFound::None, _) => return Err(o.key_unusable("it holds no private key").into()),
        };
        (certs, key)
    };
    let (cert, key) = choose(certs, key, &o)?;
    let label = match key.kind() {
        KeyKind::Any => "PRIVATE KEY",
        KeyKind::Rsa => "RSA PRIVATE KEY",
        KeyKind::Ecdsa => "EC PRIVATE KEY",
    };
    Ok(pem("CERTIFICATE", cert.as_der()) + &pem(label, key.expose_der()))
}

/// The certificate and key of `imported`, what `import` returned and the keychain kept.
pub fn from_imported(imported: &str) -> Result<(CertDer, PrivateKey), String> {
    let o = Origin::imported();
    let certs = certs_in(imported.as_bytes());
    match find_key(imported.as_bytes()) {
        KeyFound::Plain(key) if !certs.is_empty() => choose(certs, key, &o),
        _ => Err(o.cert_unusable("what the keychain holds can't be read", o.again())),
    }
}

/// Whose certificate `imported` is and until when, for the form: `CN=jane, valid until 2027-12-07`.
pub fn describe(imported: &str) -> Option<String> {
    let cert = certs_in(imported.as_bytes()).into_iter().next()?;
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).ok()?;
    let end = c.validity().not_after.to_datetime();
    Some(format!(
        "{}, valid until {}-{:02}-{:02}",
        c.subject(),
        end.year(),
        end.month() as u8,
        end.day()
    ))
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
            let (_, k) = load(&file(cert), &file(key)).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(k.kind(), kind, "{key}");
        }
    }

    /// `mldsa65` is an ML-DSA-65 pair, `mldsa87.key` an ML-DSA-87 key without a certificate.
    #[test]
    fn an_ml_dsa_key_goes_with_a_certificate_of_its_kind() {
        let (cert, key) = load(&file("mldsa65.pem"), &file("mldsa65.key")).unwrap();
        assert_eq!(subject(&cert), "CN=mldsa test");
        assert_eq!(key.kind(), KeyKind::Any);
        for (cert, key) in [("mldsa65.pem", "mldsa87.key"), ("ec.pem", "mldsa65.key")] {
            let e = load(&file(cert), &file(key)).unwrap_err();
            assert!(e.contains("doesn't belong to the certificate"), "{e}");
        }
        let e = load(&file("mldsa65.pem"), &file("ec.key")).unwrap_err();
        assert!(e.contains("doesn't belong to the certificate"), "{e}");
        // imported, it reads back
        let text = import(&file("mldsa65.pem"), Some(&file("mldsa65.key")), None).unwrap();
        let (cert, _) = from_imported(&text).unwrap();
        assert_eq!(subject(&cert), "CN=mldsa test");
    }

    #[test]
    fn one_file_may_hold_both_and_the_keys_certificate_is_taken() {
        let (cert, _) = load(&file("bundle.pem"), &file("bundle.pem")).unwrap();
        assert_eq!(subject(&cert), "CN=alice test");
    }

    #[test]
    fn what_cannot_work_is_refused_with_the_reason() {
        let e = |cert: &str, key: &str| load(&file(cert), &file(key)).unwrap_err();
        assert!(e("ec.pem", "other.key").contains("doesn't belong to the certificate"));
        assert!(e("ec.pem", "rsa.key").contains("doesn't belong to the certificate"));
        assert!(e("ec.pem", "encrypted.key").contains("Sign-in → Import…"));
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
    fn an_import_takes_the_passphrase_off_and_reads_back() {
        let ok = |file: &str, key: Option<&str>, pass: Option<&str>, subject: &str| {
            let key = key.map(self::file);
            let pem = import(&self::file(file), key.as_deref(), pass)
                .unwrap_or_else(|e| panic!("{file}: {e:?}"));
            assert!(!pem.contains("ENCRYPTED"), "{file}");
            let (cert, _) = from_imported(&pem).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert_eq!(self::subject(&cert), subject, "{file}");
            assert!(
                describe(&pem)
                    .unwrap()
                    .starts_with(&format!("{subject}, valid until 2"))
            );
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
    fn an_import_says_what_it_still_needs() {
        let e = |file: &str, key: Option<&str>, pass: Option<&str>| {
            let key = key.map(self::file);
            import(&self::file(file), key.as_deref(), pass).unwrap_err()
        };
        assert_eq!(e("ec.pem", None, None), ImportError::NeedsKey);
        assert_eq!(
            e("ec.pem", Some("encrypted.key"), None),
            ImportError::NeedsPassphrase
        );
        assert_eq!(
            e("ec.pem", Some("encrypted.key"), Some("wrong")),
            ImportError::WrongPassphrase
        );
        for p12 in ["ec.p12", "rsa-legacy.p12", "rsa-extra.p12"] {
            assert_eq!(e(p12, None, None), ImportError::NeedsPassphrase, "{p12}");
            assert_eq!(
                e(p12, None, Some("wrong")),
                ImportError::WrongPassphrase,
                "{p12}"
            );
        }
        let failed = |file: &str, key: Option<&str>, why: &str| match e(file, key, Some("test")) {
            ImportError::Failed(e) => assert!(e.contains(why), "{file}: {e}"),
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
        assert!(from_imported("").is_err() && describe("").is_none());
        assert!(from_imported(&std::fs::read_to_string(file("ec.pem")).unwrap()).is_err());
    }

    #[test]
    fn a_key_with_a_legacy_passphrase_is_recognised() {
        let pem = b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(find_key(pem), KeyFound::Legacy));
    }
}
