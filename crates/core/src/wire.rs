use anyhow::{Context, Result, bail};
use iroh::endpoint::{RecvStream, SendStream};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const MAX_FRAME_LEN: usize = 64 * 1024;

pub(crate) fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let bytes = postcard::to_allocvec(message).context("failed to serialize protocol frame")?;
    validate(&bytes)?;
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    validate(bytes)?;
    postcard::from_bytes(bytes).context("failed to deserialize protocol frame")
}

pub(crate) async fn send<T: Serialize>(send: &mut SendStream, message: &T) -> Result<()> {
    let bytes = encode(message)?;
    let length = u32::try_from(bytes.len()).context("protocol frame length overflow")?;
    send.write_all(&length.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

pub(crate) async fn receive<T: DeserializeOwned>(receive: &mut RecvStream) -> Result<T> {
    let mut length_bytes = [0; 4];
    receive
        .read_exact(&mut length_bytes)
        .await
        .context("failed to read protocol frame length")?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_LEN {
        bail!("protocol frame length is invalid");
    }
    let mut bytes = vec![0; length];
    receive
        .read_exact(&mut bytes)
        .await
        .context("failed to read protocol frame payload")?;
    decode(&bytes)
}

fn validate(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_LEN {
        bail!("protocol frame is empty or too large");
    }
    Ok(())
}
