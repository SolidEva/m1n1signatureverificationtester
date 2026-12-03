use std::string::FromUtf8Error;

use base64::prelude::*;

use ed25519_dalek::{Verifier, pkcs8::DecodePublicKey};

const PUBKEY: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEApt4nGotsx74W+CMm5YXPyjCqZf4Bc7Phg7hCFuXnML0=
-----END PUBLIC KEY-----";

#[derive(Debug)]
pub enum Error {
    Ed25519Error(ed25519_dalek::ed25519::Error),
    BadEd25519Signature(ed25519_dalek::pkcs8::spki::Error),
    BadPublicKeyUtf8EncodingError(FromUtf8Error),
    BadPublicKeyBase64EncodingError(base64::DecodeError),
    RsaSignatureFileError(rsa::signature::Error),
    BadSignature(rsa::Error),
    Unknown,
}
impl std::error::Error for Error {}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl From<FromUtf8Error> for Error {
    fn from(err: FromUtf8Error) -> Error {
        Error::BadPublicKeyUtf8EncodingError(err)
    }
}

impl From<base64::DecodeError> for Error {
    fn from(err: base64::DecodeError) -> Error {
        Error::BadPublicKeyBase64EncodingError(err)
    }
}

impl From<ed25519_dalek::ed25519::Error> for Error {
    fn from(err: ed25519_dalek::ed25519::Error) -> Error {
        Error::Ed25519Error(err)
    }
}

impl From<ed25519_dalek::pkcs8::spki::Error> for Error {
    fn from(err: ed25519_dalek::pkcs8::spki::Error) -> Error {
        Error::BadEd25519Signature(err)
    }
}

fn verify_signature(image_buf: &Vec<u8>, sig_buf: &[u8], pubkey: &str) -> Result<(), Error> {
    assert!(!pubkey.is_empty());
    println!("b64 decode and such: {}", pubkey);
    let b64 = BASE64_STANDARD.decode(pubkey.trim())?;
    println!("utf decode and such {:?}", b64);
    let utf8 = String::from_utf8(b64)?;
    println!("rsa public key decode and such");
    println!("{}", utf8);
    let key = ed25519_dalek::VerifyingKey::from_public_key_pem(&utf8)?;
    println!("do rest of verify");
    let signature = ed25519_dalek::Signature::from_slice(sig_buf)?;
    key.verify(image_buf, &signature)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    #[test]
    fn test_verify_signature() -> Result<(), anyhow::Error> {
        let image_buf: Vec<u8> = fs::read("./src/testimage")?;
        let sig_buf = fs::read("./src/testimage.sig")?;
        verify_signature(&image_buf, &sig_buf, &BASE64_STANDARD.encode(PUBKEY))?;
        Ok(())
    }

    #[test]
    fn test_verify_signature_from_cli_base64() -> Result<(), anyhow::Error> {
        // MUST USE --wrap=0 or the base64 crate will choke on the newlines and blow the stack
        let res = Command::new("base64")
            .arg("--wrap=0")
            .arg("./src/pub.pem")
            .output()?;
        let pubkey_base64 = String::from_utf8(res.stdout)?;

        let image_buf: Vec<u8> = fs::read("./src/testimage")?;
        let sig_buf = fs::read("./src/testimage.sig")?;
        println!("call verify");
        verify_signature(&image_buf, &sig_buf, &pubkey_base64)?;
        Ok(())
    }
}
