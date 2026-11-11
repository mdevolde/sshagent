use std::convert::TryFrom;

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
    SSH_AGENTC_EXTENSION = 27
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
            _ => Err(""),
        }
    }
}

pub struct SSH_AGENTC_REQUEST_IDENTITIESContent;

pub struct SSH_AGENTC_REMOVE_ALL_IDENTITIESContent;

pub struct SSH_AGENTC_ADD_IDENTITYContent<'a> {
    key_type: &'a [u8],
    key_data: &'a [u8],
    comment: &'a [u8],
}

pub struct SSH_AGENTC_ADD_ID_CONSTRAINEDContent<'a> {
    key_type: &'a [u8],
    key_data: &'a [u8],
    comment: &'a [u8],
    constraints: &'a [u8],
}

pub struct SSH_AGENTC_ADD_SMARTCARD_KEYContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8],
}

pub struct SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINEDContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8],
    constraints: &'a [u8],
}

pub struct SSH_AGENTC_REMOVE_IDENTITYContent<'a> {
    key_blob: &'a [u8]
}

pub struct SSH_AGENTC_REMOVE_SMARTCARD_KEYContent<'a> {
    token_id: &'a [u8],
    pin: &'a [u8]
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

fn parse_message<'a>(buffer: &'a [u8]) -> Result<_, &str> {
    let r = Reader::new(buffer);
    let length = r.read_u32()? as usize;
    if length != r.size() {
        return Err("Error")
    }
    let r#type = r.read_u8()?;
    use ClientMessageType::*;
    let parsed = match ClientMessageType::try_from(r#type)? {
        SSH_AGENTC_REQUEST_IDENTITIES => SSH_AGENTC_REQUEST_IDENTITIESContent{},
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = r.read_string()?;
            let data = r.read_string()?;
            let flags = r.read_u32()?;
            ClientMessage::SSH_AGENTC_SIGN_REQUEST(SSH_AGENTC_SIGN_REQUESTContent{
                key_blob,
                data,
                flags
            })
        },
        SSH_AGENTC_ADD_IDENTITY => {
            let key_type = r.read_string()?;
            let key_data  = r.read_string()?; // TODO: read key data by key type
            let comment = r.read_string()?;
            ClientMessage::SSH_AGENTC_ADD_IDENTITY(SSH_AGENTC_ADD_IDENTITYContent{
                key_type,
                key_data,
                comment,
            })
        },
        SSH_AGENTC_REMOVE_IDENTITY => {
            let key_blob = r.read_string()?;
            ClientMessage::SSH_AGENTC_REMOVE_IDENTITY(SSH_AGENTC_REMOVE_IDENTITYContent{
                key_blob,
            })
        },
        SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
            ClientMessage::SSH_AGENTC_REMOVE_ALL_IDENTITIES(SSH_AGENTC_REMOVE_ALL_IDENTITIESContent{})
        },
        SSH_AGENTC_ADD_SMARTCARD_KEY => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            ClientMessage::SSH_AGENTC_ADD_SMARTCARD_KEY(SSH_AGENTC_ADD_SMARTCARD_KEYContent{
                token_id,
                pin,
            })
        },
        SSH_AGENTC_REMOVE_SMARTCARD_KEY => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            ClientMessage::SSH_AGENTC_REMOVE_SMARTCARD_KEY(SSH_AGENTC_REMOVE_SMARTCARD_KEYContent{
                token_id,
                pin,
            })
        },
        SSH_AGENTC_LOCK => {
            let passphrase = r.read_string()?;
            ClientMessage::SSH_AGENTC_LOCK(SSH_AGENTC_LOCKContent{
                passphrase
            })
        },
        SSH_AGENTC_UNLOCK => {
            let passphrase = r.read_string()?;
            ClientMessage::SSH_AGENTC_UNLOCK(SSH_AGENTC_UNLOCKContent{
                passphrase
            })
        },
        SSH_AGENTC_ADD_ID_CONSTRAINED => {
            let key_type = r.read_string()?;
            let key_data  = r.read_string()?; // TODO: read key data by key type
            let comment = r.read_string()?;
            let constraints = r.read_string()?; // TODO: implement constraints
            ClientMessage::SSH_AGENTC_ADD_ID_CONSTRAINED(SSH_AGENTC_ADD_ID_CONSTRAINEDContent{
                key_type,
                key_data,
                comment,
                constraints,
            })
        },
        SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
            let token_id = r.read_string()?;
            let pin = r.read_string()?;
            let constraints = r.read_string()?; // TODO: implement constraints
            ClientMessage::SSH_AGENTC_ADD_SMARTCARD_KEY(SSH_AGENTC_ADD_SMARTCARD_KEYContent{
                token_id,
                pin,
            })
        },
        SSH_AGENTC_EXTENSION => return Err("Not implemented"),
    };
    Ok(())
}
