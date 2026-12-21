use std::{fmt, str::FromStr};

use rand::RngExt;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct PalId([u8; 16]);

impl PalId {
    pub fn new() -> Self {
        let mut bytes = [0; 16];
        rand::rng().fill(&mut bytes);
        Self(bytes)
    }

    pub fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl Default for PalId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PalId")
            .field(&self.to_string())
            .finish()
    }
}

impl fmt::Display for PalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

impl FromStr for PalId {
    type Err = hex::FromHexError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 16];
        hex::decode_to_slice(value, &mut bytes)?;
        Ok(Self(bytes))
    }
}

impl Serialize for PalId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PalId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pal_id_string_and_postcard_round_trip() {
        let id = PalId::new();
        assert_eq!(id.to_string().parse::<PalId>().unwrap(), id);
        assert_eq!(
            postcard::from_bytes::<PalId>(&postcard::to_allocvec(&id).unwrap()).unwrap(),
            id
        );
    }

    #[test]
    fn pal_id_rejects_malformed_hex() {
        assert!("not-an-id".parse::<PalId>().is_err());
        assert!("01".parse::<PalId>().is_err());
    }
}
