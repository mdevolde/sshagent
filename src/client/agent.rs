use crate::keys::key_decoder::KeyDecoder;
use crate::messages::{ClientMessage, SSH_AGENTC_ADD_IDENTITYContent};
use std::fmt::Error;
use std::marker::PhantomData;

pub struct Client<D> {
    _marker: PhantomData<D>,
}

impl<'a, D: KeyDecoder<'a>> Client<D> {
    fn add_identity(self, private_key: &'a [u8]) -> Result<&'a [u8], Error> {
        let (key_type, key_data, comment) = D::decode_key(private_key)?;
        let message = ClientMessage::AddIdentity(SSH_AGENTC_ADD_IDENTITYContent {
            key_type: key_type.as_str().as_bytes(),
            key_data: key_data,
            comment: comment,
        });

        Ok(())
    }
}
