#![allow(non_camel_case_types)]

use std::f32::consts::E;
use std::fmt::Error;
use std::{convert::TryFrom, io::Read};

use crate::{constraints, reader::Reader};

#[repr(u8)]
pub enum ClientMessageType {
    SSH_AGENTC_REQUEST_IDENTITIES = 11,
    SSH_AGENTC_SIGN_REQUEST = 13,
    SSH_AGENTC_ADD_IDENTITY = 17,
    SSH_AGENTC_REMOVE_IDENTITY = 18,
    SSH_AGENTC_REMOVE_ALL_IDENTITIES = 19,
    SSH_AGENTC_ADD_SMARTCARD_KEY = 20,
    SSH_AGENTC_REMOVE_SMARTCARD_KEY = 21,
    SSH_AGENTC_LOCK = 22,
    SSH_AGENTC_UNLOCK = 23,
    SSH_AGENTC_ADD_ID_CONSTRAINED = 25,
    SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED = 26,
    SSH_AGENTC_EXTENSION = 27,
}

impl TryFrom<u8> for ClientMessageType {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        use ClientMessageType::*;
        match value {
            11 => Ok(SSH_AGENTC_REQUEST_IDENTITIES),
            13 => Ok(SSH_AGENTC_SIGN_REQUEST),
            17 => Ok(SSH_AGENTC_ADD_IDENTITY),
            18 => Ok(SSH_AGENTC_REMOVE_IDENTITY),
            19 => Ok(SSH_AGENTC_REMOVE_ALL_IDENTITIES),
            20 => Ok(SSH_AGENTC_ADD_SMARTCARD_KEY),
            21 => Ok(SSH_AGENTC_REMOVE_SMARTCARD_KEY),
            22 => Ok(SSH_AGENTC_LOCK),
            23 => Ok(SSH_AGENTC_UNLOCK),
            25 => Ok(SSH_AGENTC_ADD_ID_CONSTRAINED),
            26 => Ok(SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED),
            27 => Ok(SSH_AGENTC_EXTENSION),
            _ => Err(Error),
        }
    }
}

pub struct SSH_AGENTC_REQUEST_IDENTITIESContent;

pub struct SSH_AGENTC_REMOVE_ALL_IDENTITIESContent;

pub struct DssKeyStructure<'a> {
    p: &'a [u8],
    q: &'a [u8],
    g: &'a [u8],
    y: &'a [u8],
    x: &'a [u8],
}

pub struct EcdsaKeyStructure<'a> {
    ecdsa_curve_name: &'a [u8],
    Q: &'a [u8],
    d: &'a [u8],
}

pub struct EdKeyStructure<'a> {
    enc_a: &'a [u8],
    k_and_enc_a: &'a [u8],
}

pub struct RsaKeyStructure<'a> {
    n: &'a [u8],
    e: &'a [u8],
    d: &'a [u8],
    iqmp: &'a [u8],
    p: &'a [u8],
    q: &'a [u8],
}

pub enum KeyStructure<'a> {
    Dss(DssKeyStructure<'a>),
    Ecdsa(EcdsaKeyStructure<'a>),
    Ed(EdKeyStructure<'a>),
    Rsa(RsaKeyStructure<'a>),
}

pub struct SSH_AGENTC_ADD_IDENTITYContent<'a> {
    key_type: &'a [u8],
    key_data: KeyStructure<'a>,
    comment: &'a [u8],
}

pub struct SSH_AGENTC_ADD_ID_CONSTRAINEDContent<'a> {
    key_type: &'a [u8],
    key_data: KeyStructure<'a>,
    comment: &'a [u8],
    constraints: Vec<constraints::ConstraintStructure<'a>>,
}

pub struct SSH_AGENTC_ADD_SMARTCARD_KEYContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8],
}

pub struct SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINEDContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8],
    constraints: Vec<constraints::ConstraintStructure<'a>>,
}

pub struct SSH_AGENTC_REMOVE_IDENTITYContent<'a> {
    key_blob: &'a [u8],
}

pub struct SSH_AGENTC_REMOVE_SMARTCARD_KEYContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8],
}

pub struct SSH_AGENTC_SIGN_REQUESTContent<'a> {
    key_blob: &'a [u8],
    data: &'a [u8],
    flags: u32,
}

pub struct SSH_AGENTC_LOCKContent<'a> {
    passphrase: &'a [u8],
}

pub struct SSH_AGENTC_UNLOCKContent<'a> {
    passphrase: &'a [u8],
}

pub enum ClientMessage<'a> {
    RequestIdentities(SSH_AGENTC_REQUEST_IDENTITIESContent),
    SignRequest(SSH_AGENTC_SIGN_REQUESTContent<'a>),
    AddIdentity(SSH_AGENTC_ADD_IDENTITYContent<'a>),
    RemoveIdentity(SSH_AGENTC_REMOVE_IDENTITYContent<'a>),
    RemoveAllIdentities(SSH_AGENTC_REMOVE_ALL_IDENTITIESContent),
    AddSmartcardKey(SSH_AGENTC_ADD_SMARTCARD_KEYContent<'a>),
    RemoveSmartcardKey(SSH_AGENTC_REMOVE_SMARTCARD_KEYContent<'a>),
    Lock(SSH_AGENTC_LOCKContent<'a>),
    Unlock(SSH_AGENTC_UNLOCKContent<'a>),
    AddIdConstrained(SSH_AGENTC_ADD_ID_CONSTRAINEDContent<'a>),
    AddSmartcardKeyConstrained(SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINEDContent<'a>),
}

enum SshKeyAlgorithms {
    SshDss,
    EcdsaSha2Nistp256,
    EcdsaSha2Nistp384,
    EcdsaSha2Nistp521,
    SshEd25519,
    SshEd448,
    SshRsa,
}

impl SshKeyAlgorithms {
    fn as_str(self) -> &'static str {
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

pub fn parse_client_message<'a>(buffer: &'a [u8]) -> Result<ClientMessage<'a>, Error> {
    let mut r = Reader::new(buffer);
    let length = r.read_u32()? as usize;
    if length != r.size() {
        return Err(Error);
    }
    let r#type = r.read_u8()?;
    use ClientMessageType::*;
    let parsed = match ClientMessageType::try_from(r#type)? {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            ClientMessage::RequestIdentities(SSH_AGENTC_REQUEST_IDENTITIESContent {})
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = r.read_string()?;
            let data = r.read_string()?;
            let flags = r.read_u32()?;
            ClientMessage::SignRequest(SSH_AGENTC_SIGN_REQUESTContent {
                key_blob,
                data,
                flags,
            })
        }
        SSH_AGENTC_ADD_IDENTITY => {
            let key_type = r.read_string()?;

            let key_data = match str::from_utf8(key_type).map_err(|_| Error)? {
                "ssh-dss" => {
                    let p = r.read_mpint()?;
                    let q = r.read_mpint()?;
                    let g = r.read_mpint()?;
                    let y = r.read_mpint()?;
                    let x = r.read_mpint()?;
                    Ok(KeyStructure::Dss(DssKeyStructure { p, q, g, y, x }))
                }
                "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
                    let ecdsa_curve_name = r.read_string()?;
                    let Q = r.read_string()?;
                    let d = r.read_mpint()?;
                    Ok(KeyStructure::Ecdsa(EcdsaKeyStructure {
                        ecdsa_curve_name,
                        Q,
                        d,
                    }))
                }
                "ssh-ed25519" | "ssh-ed448" => {
                    let enc_a = r.read_string()?;
                    let k_and_enc_a = r.read_string()?;
                    Ok(KeyStructure::Ed(EdKeyStructure { enc_a, k_and_enc_a }))
                }
                "ssh-rsa" => {
                    let n = r.read_mpint()?;
                    let e = r.read_mpint()?;
                    let d = r.read_mpint()?;
                    let iqmp = r.read_mpint()?;
                    let p = r.read_mpint()?;
                    let q = r.read_mpint()?;
                    Ok(KeyStructure::Rsa(RsaKeyStructure {
                        n,
                        e,
                        d,
                        iqmp,
                        p,
                        q,
                    }))
                }
                _ => Err(Error),
            }?;

            let comment = r.read_string()?;
            ClientMessage::AddIdentity(SSH_AGENTC_ADD_IDENTITYContent {
                key_type,
                key_data,
                comment,
            })
        }
        SSH_AGENTC_REMOVE_IDENTITY => {
            let key_blob = r.read_string()?;
            ClientMessage::RemoveIdentity(SSH_AGENTC_REMOVE_IDENTITYContent { key_blob })
        }
        SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
            ClientMessage::RemoveAllIdentities(SSH_AGENTC_REMOVE_ALL_IDENTITIESContent {})
        }
        SSH_AGENTC_ADD_SMARTCARD_KEY => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            ClientMessage::AddSmartcardKey(SSH_AGENTC_ADD_SMARTCARD_KEYContent { token_id, pin })
        }
        SSH_AGENTC_REMOVE_SMARTCARD_KEY => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            ClientMessage::RemoveSmartcardKey(SSH_AGENTC_REMOVE_SMARTCARD_KEYContent {
                token_id,
                pin,
            })
        }
        SSH_AGENTC_LOCK => {
            let passphrase = r.read_string()?;
            ClientMessage::Lock(SSH_AGENTC_LOCKContent { passphrase })
        }
        SSH_AGENTC_UNLOCK => {
            let passphrase = r.read_string()?;
            ClientMessage::Unlock(SSH_AGENTC_UNLOCKContent { passphrase })
        }
        SSH_AGENTC_ADD_ID_CONSTRAINED => {
            let key_type = r.read_string()?;
            let key_data = match str::from_utf8(key_type).map_err(|_| Error)? {
                "ssh-dss" => {
                    let p = r.read_mpint()?;
                    let q = r.read_mpint()?;
                    let g = r.read_mpint()?;
                    let y = r.read_mpint()?;
                    let x = r.read_mpint()?;
                    Ok(KeyStructure::Dss(DssKeyStructure { p, q, g, y, x }))
                }
                "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
                    let ecdsa_curve_name = r.read_string()?;
                    let Q = r.read_string()?;
                    let d = r.read_mpint()?;
                    Ok(KeyStructure::Ecdsa(EcdsaKeyStructure {
                        ecdsa_curve_name,
                        Q,
                        d,
                    }))
                }
                "ssh-ed25519" | "ssh-ed448" => {
                    let enc_a = r.read_string()?;
                    let k_and_enc_a = r.read_string()?;
                    Ok(KeyStructure::Ed(EdKeyStructure { enc_a, k_and_enc_a }))
                }
                "ssh-rsa" => {
                    let n = r.read_mpint()?;
                    let e = r.read_mpint()?;
                    let d = r.read_mpint()?;
                    let iqmp = r.read_mpint()?;
                    let p = r.read_mpint()?;
                    let q = r.read_mpint()?;
                    Ok(KeyStructure::Rsa(RsaKeyStructure {
                        n,
                        e,
                        d,
                        iqmp,
                        p,
                        q,
                    }))
                }
                _ => Err(Error),
            }?;
            let comment = r.read_string()?;
            let mut constraints = vec![];
            while let Ok(constraint_type) = r.read_u8() {
                let constraint = match constraints::Constraints::try_from(constraint_type)? {
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_LIFETIME => {
                        let seconds = r.read_u32()?;
                        constraints::ConstraintStructure::Lifetime(
                            constraints::LifetimeConstraint { seconds },
                        )
                    }
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_CONFIRM => {
                        constraints::ConstraintStructure::Confirm(constraints::ConfirmConstraint {})
                    }
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_EXTENSION => {
                        let extension_name = r.read_string()?;
                        let extension_specific_details = r.read_string()?;
                        constraints::ConstraintStructure::Extension(
                            constraints::ExtensionConstraint {
                                extension_name,
                                extension_specific_details,
                            },
                        )
                    }
                };
                constraints.push(constraint);
            }
            ClientMessage::AddIdConstrained(SSH_AGENTC_ADD_ID_CONSTRAINEDContent {
                key_type,
                key_data,
                comment,
                constraints,
            })
        }
        SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            let mut constraints = vec![];
            while let Ok(constraint_type) = r.read_u8() {
                let constraint = match constraints::Constraints::try_from(constraint_type)? {
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_LIFETIME => {
                        let seconds = r.read_u32()?;
                        constraints::ConstraintStructure::Lifetime(
                            constraints::LifetimeConstraint { seconds },
                        )
                    }
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_CONFIRM => {
                        constraints::ConstraintStructure::Confirm(constraints::ConfirmConstraint {})
                    }
                    constraints::Constraints::SSH_AGENT_CONSTRAIN_EXTENSION => {
                        let extension_name = r.read_string()?;
                        let extension_specific_details = r.read_string()?;
                        constraints::ConstraintStructure::Extension(
                            constraints::ExtensionConstraint {
                                extension_name,
                                extension_specific_details,
                            },
                        )
                    }
                };
                constraints.push(constraint);
            }
            ClientMessage::AddSmartcardKeyConstrained(
                SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINEDContent {
                    token_id,
                    pin,
                    constraints,
                },
            )
        }
        SSH_AGENTC_EXTENSION => return Err(Error),
    };
    Ok(parsed)
}

#[repr(u8)]
pub enum ServerMessageType {
    SSH_AGENT_FAILURE = 5,
    SSH_AGENT_SUCCESS = 6,
    SSH_AGENT_IDENTITIES_ANSWER = 12,
    SSH_AGENT_SIGN_RESPONSE = 14,
    SSH_AGENT_EXTENSION_FAILURE = 28,
    SSH_AGENT_EXTENSION_RESPONSE = 29,
}

impl TryFrom<u8> for ServerMessageType {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        use ServerMessageType::*;
        match value {
            5 => Ok(SSH_AGENT_FAILURE),
            6 => Ok(SSH_AGENT_SUCCESS),
            12 => Ok(SSH_AGENT_IDENTITIES_ANSWER),
            14 => Ok(SSH_AGENT_SIGN_RESPONSE),
            28 => Ok(SSH_AGENT_EXTENSION_FAILURE),
            29 => Ok(SSH_AGENT_EXTENSION_RESPONSE),
            _ => Err(Error),
        }
    }
}

pub struct SSH_AGENT_FAILUREContent;

pub struct SSH_AGENT_SUCCESSContent;

pub struct SSH_AGENT_IDENTITIES_ANSWER_KEY<'a> {
    key_blob: &'a [u8],
    comment: &'a [u8],
}

pub struct SSH_AGENT_IDENTITIES_ANSWERContent<'a> {
    nkeys: u32,
    keys: Vec<SSH_AGENT_IDENTITIES_ANSWER_KEY<'a>>,
}

pub struct SSH_AGENT_SIGN_RESPONSEContent<'a> {
    signature: &'a [u8],
}

pub struct SSH_AGENT_EXTENSION_FAILUREContent;

pub struct SSH_AGENT_EXTENSION_RESPONSEContent<'a> {
    query: &'a [u8], // always "query"
    supported_extension_types: Vec<&'a [u8]>,
}

pub enum ServerMessage<'a> {
    Failure(SSH_AGENT_FAILUREContent),
    Success(SSH_AGENT_SUCCESSContent),
    IdentitiesAnswer(SSH_AGENT_IDENTITIES_ANSWERContent<'a>),
    SignResponse(SSH_AGENT_SIGN_RESPONSEContent<'a>),
    ExtensionFailure(SSH_AGENT_EXTENSION_FAILUREContent),
    ExtensionResponse(SSH_AGENT_EXTENSION_RESPONSEContent<'a>),
}

pub fn parse_server_message<'a>(buffer: &'a [u8]) -> Result<ServerMessage<'a>, Error> {
    let mut r = Reader::new(buffer);
    let length = r.read_u32()? as usize;
    if length != r.size() {
        return Err(Error);
    }
    let r#type = r.read_u8()?;
    use ServerMessageType::*;
    let parsed = match ServerMessageType::try_from(r#type)? {
        SSH_AGENT_FAILURE => ServerMessage::Failure(SSH_AGENT_FAILUREContent {}),
        SSH_AGENT_SUCCESS => ServerMessage::Success(SSH_AGENT_SUCCESSContent {}),
        SSH_AGENT_IDENTITIES_ANSWER => {
            let nkeys = r.read_u32()?;
            let mut keys = vec![];
            for _ in 0..nkeys {
                let key_blob = r.read_string()?;
                let comment = r.read_string()?;
                let key = SSH_AGENT_IDENTITIES_ANSWER_KEY { key_blob, comment };
                keys.push(key);
            }
            ServerMessage::IdentitiesAnswer(SSH_AGENT_IDENTITIES_ANSWERContent { nkeys, keys })
        }
        SSH_AGENT_SIGN_RESPONSE => {
            let signature = r.read_string()?;
            ServerMessage::SignResponse(SSH_AGENT_SIGN_RESPONSEContent { signature })
        }
        SSH_AGENT_EXTENSION_FAILURE => {
            ServerMessage::ExtensionFailure(SSH_AGENT_EXTENSION_FAILUREContent {})
        }
        SSH_AGENT_EXTENSION_RESPONSE => {
            let query = r.read_string()?;
            let mut supported_extension_types = vec![];
            while let Ok(supported_extension) = r.read_string() {
                supported_extension_types.push(supported_extension);
            }
            ServerMessage::ExtensionResponse(SSH_AGENT_EXTENSION_RESPONSEContent {
                query,
                supported_extension_types,
            })
        }
    };
    Ok(parsed)
}
