use std::io::{self, Read, Write};

pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Stdout = 0x01,
    Stderr = 0x02,
    Stdin = 0x03,
    Exit = 0x04,
    Error = 0x05,
    Control = 0x06,
    Ping = 0x07,
    Event = 0x08,
    Window = 0x09,
    Meta = 0x0A,
}

impl TryFrom<u8> for FrameType {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, FrameError> {
        match value {
            0x01 => Ok(Self::Stdout),
            0x02 => Ok(Self::Stderr),
            0x03 => Ok(Self::Stdin),
            0x04 => Ok(Self::Exit),
            0x05 => Ok(Self::Error),
            0x06 => Ok(Self::Control),
            0x07 => Ok(Self::Ping),
            0x08 => Ok(Self::Event),
            0x09 => Ok(Self::Window),
            0x0A => Ok(Self::Meta),
            other => Err(FrameError::UnknownType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(frame_type: FrameType, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            frame_type,
            payload: payload.into(),
        }
    }

    pub fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame payload exceeds 64 KiB",
            ));
        }
        writer.write_all(&[self.frame_type as u8])?;
        writer.write_all(&(self.payload.len() as u32).to_be_bytes())?;
        writer.write_all(&self.payload)?;
        writer.flush()
    }

    pub fn decode<R: Read>(reader: &mut R) -> Result<Option<Self>, FrameError> {
        let mut header = [0_u8; 5];
        let mut first = [0_u8; 1];
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => header[0] = first[0],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                return Frame::decode(reader);
            }
            Err(err) => return Err(FrameError::Io(err)),
        }
        reader
            .read_exact(&mut header[1..])
            .map_err(FrameError::Io)?;
        let frame_type = FrameType::try_from(header[0])?;
        let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if length > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(length));
        }
        let mut payload = vec![0; length];
        reader.read_exact(&mut payload).map_err(FrameError::Io)?;
        Ok(Some(Self {
            frame_type,
            payload,
        }))
    }
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    UnknownType(u8),
    PayloadTooLarge(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(formatter, "{err}"),
            Self::UnknownType(kind) => write!(formatter, "unknown frame type {kind:#04x}"),
            Self::PayloadTooLarge(length) => {
                write!(
                    formatter,
                    "frame payload of {length} bytes exceeds the limit"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frames_round_trip_and_eof_is_distinct() {
        let mut bytes = Vec::new();
        Frame::new(FrameType::Stdout, b"hello".to_vec())
            .encode(&mut bytes)
            .expect("encode");
        let mut reader = Cursor::new(bytes);
        let frame = Frame::decode(&mut reader).expect("decode").expect("frame");
        assert_eq!(frame.frame_type, FrameType::Stdout);
        assert_eq!(frame.payload, b"hello");
        assert!(Frame::decode(&mut reader).expect("eof").is_none());
    }

    #[test]
    fn rejects_oversized_or_unknown_frames() {
        let mut bytes = vec![0x01];
        bytes.extend_from_slice(&((MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
        let err = Frame::decode(&mut Cursor::new(bytes)).expect_err("oversized");
        assert!(err.to_string().contains("exceeds"));

        let bytes = [0x7F, 0, 0, 0, 0];
        let err = Frame::decode(&mut Cursor::new(bytes)).expect_err("unknown");
        assert!(err.to_string().contains("unknown frame type"));
    }
}
