use std::fmt::Error;

pub enum Constraints {
    SSH_AGENT_CONSTRAIN_LIFETIME = 1,
    SSH_AGENT_CONSTRAIN_CONFIRM = 2,
    SSH_AGENT_CONSTRAIN_EXTENSION = 255,
}

impl TryFrom<u8> for Constraints {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        use Constraints::*;
        match value {
            1 => Ok(SSH_AGENT_CONSTRAIN_LIFETIME),
            2 => Ok(SSH_AGENT_CONSTRAIN_CONFIRM),
            255 => Ok(SSH_AGENT_CONSTRAIN_EXTENSION),
            _ => Err(Error),
        }
    }
}

pub struct LifetimeConstraint {
    pub seconds: u32,
}

pub struct ConfirmConstraint;

pub struct ExtensionConstraint<'a> {
    pub extension_name: &'a [u8],
    pub extension_specific_details: &'a [u8],
}

pub enum ConstraintStructure<'a> {
    Lifetime(LifetimeConstraint),
    Confirm(ConfirmConstraint),
    Extension(ExtensionConstraint<'a>),
}
