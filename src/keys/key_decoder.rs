// implem a trait that will take &'a[u8] and give key type, key bytes, comment

use std::fmt::Error;

pub struct DssKeyStructure<'a> {
    pub p: &'a [u8],
    pub q: &'a [u8],
    pub g: &'a [u8],
    pub y: &'a [u8],
    pub x: &'a [u8],
}

pub struct EcdsaKeyStructure<'a> {
    pub ecdsa_curve_name: &'a [u8],
    pub Q: &'a [u8],
    pub d: &'a [u8],
}

pub struct EdKeyStructure<'a> {
    pub enc_a: &'a [u8],
    pub k_and_enc_a: &'a [u8],
}

pub struct RsaKeyStructure<'a> {
    pub n: &'a [u8],
    pub e: &'a [u8],
    pub d: &'a [u8],
    pub iqmp: &'a [u8],
    pub p: &'a [u8],
    pub q: &'a [u8],
}

pub enum KeyStructure<'a> {
    Dss(DssKeyStructure<'a>),
    Ecdsa(EcdsaKeyStructure<'a>),
    Ed(EdKeyStructure<'a>),
    Rsa(RsaKeyStructure<'a>),
}

pub enum SshKeyAlgorithms {
    SshDss,
    EcdsaSha2Nistp256,
    EcdsaSha2Nistp384,
    EcdsaSha2Nistp521,
    SshEd25519,
    SshEd448,
    SshRsa,
}

impl SshKeyAlgorithms {
    pub fn as_str(self) -> &'static str {
        match self {
            SshKeyAlgorithms::SshDss => "ssh-dss",
            SshKeyAlgorithms::EcdsaSha2Nistp256 => "ecdsa-sha2-nistp256",
            SshKeyAlgorithms::EcdsaSha2Nistp384 => "ecdsa-sha2-nistp384",
            SshKeyAlgorithms::EcdsaSha2Nistp521 => "ecdsa-sha2-nistp521",
            SshKeyAlgorithms::SshEd25519 => "ssh-ed25519",
            SshKeyAlgorithms::SshEd448 => "ssh-ed448",
            SshKeyAlgorithms::SshRsa => "ssh-rsa",
        }
    }
}

pub trait KeyDecoder<'a> {
    fn decode_key(bytes: &'a [u8]) -> Result<(SshKeyAlgorithms, KeyStructure, &'a [u8]), Error>;
}
