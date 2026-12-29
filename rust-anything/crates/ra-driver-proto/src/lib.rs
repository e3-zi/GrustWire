//! Binary wire codec for the legacy kernel telemetry protocol (`gwdrv.sys`).
//!
//! Confirmed via Ghidra 12.1.4 + REA MCP:
//! - IOCTL `0x0012e002`: Session handshake (`FUN_140009258`, `FUN_14000b860`)
//! - IOCTL `0x00126006`: Inverted-call event batch stream (`FUN_140009670`, `FUN_14000bbac`)
//! - Event record TLV serializer (`FUN_14000a6c4`, magic `0x48` / `'H'`, field magic `0x56` / `'V'`)

use ra_models::{ProcessCreateEvent, ProcessExitEvent};

/// Device path exposed by `gwdrv.sys`.
pub const DEVICE_PATH: &str = r"\\.\GlassWireGeneric";
/// Device SDDL ACL enforced by `gwdrv.sys` (`SYSTEM` and `Administrators` only).
pub const DEVICE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// IOCTL code for session handshake (`CTL_CODE(0x12, 0x800, METHOD_OUT_DIRECT, FILE_READ|FILE_WRITE)`).
pub const IOCTL_HANDSHAKE: u32 = 0x0012_e002;
/// IOCTL code for inverted-call event read (`CTL_CODE(0x12, 0x801, METHOD_OUT_DIRECT, FILE_READ)`).
pub const IOCTL_READ_EVENTS: u32 = 0x0012_6006;

/// Client handshake request magic (`0x18dfac3000000000`).
pub const HANDSHAKE_REQ_MAGIC: u64 = 0x18df_ac30_0000_0000;
/// Driver response magic shared by handshake and event batch headers (`0x098c54a000000000`).
pub const DRIVER_RESP_MAGIC: u64 = 0x098c_54a0_0000_0000;

/// Expected driver protocol version (`10`).
pub const PROTOCOL_VERSION: u32 = 10;
/// Expected driver protocol build number (`10011` / `0x271b`).
pub const PROTOCOL_BUILD: u32 = 10_011;
/// Default max event batch chunk size returned by driver (`16384` / `0x4000`).
pub const MAX_CHUNK_BYTES: u32 = 0x4000;
/// Default queue depth when `session_options.max_queue_depth <= 0` (`2048` / `0x800`).
pub const DEFAULT_QUEUE_DEPTH: i32 = 0x800;

/// NTSTATUS returned by `FUN_14000bbac` when more queued events remain.
pub const STATUS_MORE_ENTRIES: u32 = 0x0000_0105;
/// NTSTATUS returned by `FUN_14000bbac` when the event queue is empty.
pub const STATUS_PENDING: u32 = 0x0000_0103;
/// NTSTATUS returned when output buffer is too small for the next record.
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;

/// Event record magic byte (`'H'`).
pub const RECORD_MAGIC: u8 = 0x48;
/// Field value TLV magic byte (`'V'`).
pub const FIELD_MAGIC: u8 = 0x56;

/// Minimum handshake request buffer length checked by `FUN_140009258`.
pub const HANDSHAKE_REQ_MIN_LEN: usize = 0x21; // 33 bytes
/// Exact handshake response buffer length.
pub const HANDSHAKE_RESP_LEN: usize = 0x1c; // 28 bytes
/// Event batch header length (`magic: u64`, `session_id: u32`, `event_count: u32`).
pub const BATCH_HEADER_LEN: usize = 16;
/// Minimum remaining buffer required by `FUN_14000bbac` after magic + session_id (12 B).
pub const MIN_BATCH_BODY_LEN: usize = 0x15; // 21 bytes
/// Event record header length (`magic: u8`, `total_bytes: u64`, `event_id: u32`, `field_count: u32`).
pub const RECORD_HEADER_LEN: usize = 17;
/// Field TLV header length (`magic: u8`, `total_bytes: u64`, `value_type: u32`).
pub const FIELD_HEADER_LEN: usize = 13;

/// Process create event ID (`0x0d`).
pub const EVENT_PROCESS_CREATE: u32 = 0x0d;
/// Process exit event ID (`0x0e`).
pub const EVENT_PROCESS_EXIT: u32 = 0x0e;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    BufferTooSmall { needed: usize, got: usize },
    InvalidMagic { expected: u64, got: u64 },
    InvalidRecordMagic(u8),
    InvalidFieldMagic(u8),
    InvalidMode(i32),
    InvalidValueType(u32),
    LengthMismatch { declared: usize, actual: usize },
    InvalidUtf16,
    UnsupportedEventType(u32),
}

impl core::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for ProtoError {}

/// 9-byte session options block at `handshake_req + 0x18` (`FUN_14000b860`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionOptions {
    /// Subscription mode (`0..4`; `1` = lightweight, `2` = full capture).
    pub mode: i32,
    pub flags: u8,
    /// Queue depth limit (driver defaults to `2048` when `<= 0`).
    pub max_queue_depth: i32,
}

impl SessionOptions {
    pub fn normalized(&self) -> Result<Self, ProtoError> {
        if !(0..4).contains(&self.mode) {
            return Err(ProtoError::InvalidMode(self.mode));
        }
        let max_queue_depth = if self.max_queue_depth <= 0 {
            DEFAULT_QUEUE_DEPTH
        } else {
            self.max_queue_depth
        };
        Ok(Self {
            mode: self.mode,
            flags: self.flags,
            max_queue_depth,
        })
    }
}

/// IOCTL `0x0012e002` handshake request (`>= 33` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeRequest {
    pub field_08: u64,
    pub field_10: u64,
    pub options: SessionOptions,
}

impl HandshakeRequest {
    pub fn encode(&self) -> Result<[u8; HANDSHAKE_REQ_MIN_LEN], ProtoError> {
        let opts = self.options.normalized()?;
        let mut buf = [0u8; HANDSHAKE_REQ_MIN_LEN];
        buf[0x00..0x08].copy_from_slice(&HANDSHAKE_REQ_MAGIC.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&self.field_08.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&self.field_10.to_le_bytes());
        buf[0x18..0x1c].copy_from_slice(&opts.mode.to_le_bytes());
        buf[0x1c] = opts.flags;
        buf[0x1d..0x21].copy_from_slice(&opts.max_queue_depth.to_le_bytes());
        Ok(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < HANDSHAKE_REQ_MIN_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: HANDSHAKE_REQ_MIN_LEN,
                got: buf.len(),
            });
        }
        let magic = u64::from_le_bytes(buf[0x00..0x08].try_into().unwrap());
        if magic != HANDSHAKE_REQ_MAGIC {
            return Err(ProtoError::InvalidMagic {
                expected: HANDSHAKE_REQ_MAGIC,
                got: magic,
            });
        }
        let mode = i32::from_le_bytes(buf[0x18..0x1c].try_into().unwrap());
        let options = SessionOptions {
            mode,
            flags: buf[0x1c],
            max_queue_depth: i32::from_le_bytes(buf[0x1d..0x21].try_into().unwrap()),
        }
        .normalized()?;
        Ok(Self {
            field_08: u64::from_le_bytes(buf[0x08..0x10].try_into().unwrap()),
            field_10: u64::from_le_bytes(buf[0x10..0x18].try_into().unwrap()),
            options,
        })
    }
}

/// IOCTL `0x0012e002` handshake response (`28` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub version: u32,
    pub reserved: u32,
    pub build: u32,
    pub max_chunk: u32,
    pub session_id: u32,
}

impl HandshakeResponse {
    pub fn new(session_id: u16) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            reserved: 0,
            build: PROTOCOL_BUILD,
            max_chunk: MAX_CHUNK_BYTES,
            session_id: u32::from(session_id),
        }
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_RESP_LEN] {
        let mut buf = [0u8; HANDSHAKE_RESP_LEN];
        buf[0x00..0x08].copy_from_slice(&DRIVER_RESP_MAGIC.to_le_bytes());
        buf[0x08..0x0c].copy_from_slice(&self.version.to_le_bytes());
        buf[0x0c..0x10].copy_from_slice(&self.reserved.to_le_bytes());
        buf[0x10..0x14].copy_from_slice(&self.build.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&self.max_chunk.to_le_bytes());
        buf[0x18..0x1c].copy_from_slice(&self.session_id.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < HANDSHAKE_RESP_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: HANDSHAKE_RESP_LEN,
                got: buf.len(),
            });
        }
        let magic = u64::from_le_bytes(buf[0x00..0x08].try_into().unwrap());
        if magic != DRIVER_RESP_MAGIC {
            return Err(ProtoError::InvalidMagic {
                expected: DRIVER_RESP_MAGIC,
                got: magic,
            });
        }
        Ok(Self {
            version: u32::from_le_bytes(buf[0x08..0x0c].try_into().unwrap()),
            reserved: u32::from_le_bytes(buf[0x0c..0x10].try_into().unwrap()),
            build: u32::from_le_bytes(buf[0x10..0x14].try_into().unwrap()),
            max_chunk: u32::from_le_bytes(buf[0x14..0x18].try_into().unwrap()),
            session_id: u32::from_le_bytes(buf[0x18..0x1c].try_into().unwrap()),
        })
    }
}

/// Tagged TLV field value matching `FUN_14000a6c4` (`value_type` `0..=10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Null,              // type 0
    I8(i8),            // type 1
    I16(i16),          // type 2
    I32(i32),          // type 3
    I64(i64),          // type 4
    U8(u8),            // type 5 (used for bool/u8 in FUN_14000ab50)
    U16(u16),          // type 6
    U32(u32),          // type 7
    U64(u64),          // type 8 (FUN_14000ab44)
    Bytes(Vec<u8>),    // type 9 (UTF-16LE strings or raw bytes, FUN_14000ab1c)
    Bytes16([u8; 16]), // type 10 (IPv6 / GUID)
}

impl FieldValue {
    pub fn value_type(&self) -> u32 {
        match self {
            FieldValue::Null => 0,
            FieldValue::I8(_) => 1,
            FieldValue::I16(_) => 2,
            FieldValue::I32(_) => 3,
            FieldValue::I64(_) => 4,
            FieldValue::U8(_) => 5,
            FieldValue::U16(_) => 6,
            FieldValue::U32(_) => 7,
            FieldValue::U64(_) => 8,
            FieldValue::Bytes(_) => 9,
            FieldValue::Bytes16(_) => 10,
        }
    }

    pub fn encoded_len(&self) -> usize {
        FIELD_HEADER_LEN
            + match self {
                FieldValue::Null => 0,
                FieldValue::I8(_) | FieldValue::U8(_) => 1,
                FieldValue::I16(_) | FieldValue::U16(_) => 2,
                FieldValue::I32(_) | FieldValue::U32(_) => 4,
                FieldValue::I64(_) | FieldValue::U64(_) => 8,
                FieldValue::Bytes(b) => b.len(),
                FieldValue::Bytes16(_) => 16,
            }
    }

    pub fn utf16le(s: &str) -> Self {
        let mut bytes = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        FieldValue::Bytes(bytes)
    }

    pub fn as_utf16le_string(&self) -> Result<String, ProtoError> {
        match self {
            FieldValue::Bytes(b) => {
                if b.len() % 2 != 0 {
                    return Err(ProtoError::InvalidUtf16);
                }
                let units: Vec<u16> = b
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16(&units).map_err(|_| ProtoError::InvalidUtf16)
            }
            FieldValue::Null => Ok(String::new()),
            other => Err(ProtoError::InvalidValueType(other.value_type())),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let total = self.encoded_len() as u64;
        out.push(FIELD_MAGIC);
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&self.value_type().to_le_bytes());
        match self {
            FieldValue::Null => {}
            FieldValue::I8(v) => out.push(*v as u8),
            FieldValue::I16(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::I32(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::I64(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::U8(v) => out.push(*v),
            FieldValue::U16(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::U32(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::U64(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::Bytes(b) => out.extend_from_slice(b),
            FieldValue::Bytes16(b) => out.extend_from_slice(b),
        }
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), ProtoError> {
        if buf.len() < FIELD_HEADER_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: FIELD_HEADER_LEN,
                got: buf.len(),
            });
        }
        if buf[0] != FIELD_MAGIC {
            return Err(ProtoError::InvalidFieldMagic(buf[0]));
        }
        let total = u64::from_le_bytes(buf[1..9].try_into().unwrap()) as usize;
        if buf.len() < total || total < FIELD_HEADER_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: total,
                got: buf.len(),
            });
        }
        let vtype = u32::from_le_bytes(buf[9..13].try_into().unwrap());
        let payload = &buf[FIELD_HEADER_LEN..total];
        let val = match vtype {
            0 => FieldValue::Null,
            1 if payload.len() == 1 => FieldValue::I8(payload[0] as i8),
            2 if payload.len() == 2 => {
                FieldValue::I16(i16::from_le_bytes(payload.try_into().unwrap()))
            }
            3 if payload.len() == 4 => {
                FieldValue::I32(i32::from_le_bytes(payload.try_into().unwrap()))
            }
            4 if payload.len() == 8 => {
                FieldValue::I64(i64::from_le_bytes(payload.try_into().unwrap()))
            }
            5 if payload.len() == 1 => FieldValue::U8(payload[0]),
            6 if payload.len() == 2 => {
                FieldValue::U16(u16::from_le_bytes(payload.try_into().unwrap()))
            }
            7 if payload.len() == 4 => {
                FieldValue::U32(u32::from_le_bytes(payload.try_into().unwrap()))
            }
            8 if payload.len() == 8 => {
                FieldValue::U64(u64::from_le_bytes(payload.try_into().unwrap()))
            }
            9 => FieldValue::Bytes(payload.to_vec()),
            10 if payload.len() == 16 => FieldValue::Bytes16(payload.try_into().unwrap()),
            _ => return Err(ProtoError::InvalidValueType(vtype)),
        };
        Ok((val, total))
    }
}

/// Returns the confirmed field count for each `gwdrv.sys` event ID (`FUN_14000a594`).
pub fn expected_field_count(event_id: u32) -> Option<usize> {
    match event_id {
        1 | 7 => Some(15),
        2 | 8 | 14 => Some(1),
        3 | 4 | 5 | 6 | 9 | 10 | 11 | 12 => Some(3),
        13 => Some(11),
        _ => None,
    }
}

/// A serialized event record inside an IOCTL `0x00126006` batch (`FUN_14000a6c4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub event_id: u32,
    pub fields: Vec<FieldValue>,
}

impl EventRecord {
    pub fn encoded_len(&self) -> usize {
        RECORD_HEADER_LEN + self.fields.iter().map(|f| f.encoded_len()).sum::<usize>()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let total = self.encoded_len() as u64;
        out.push(RECORD_MAGIC);
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&self.event_id.to_le_bytes());
        out.extend_from_slice(&(self.fields.len() as u32).to_le_bytes());
        for f in &self.fields {
            f.encode_into(out);
        }
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), ProtoError> {
        if buf.len() < RECORD_HEADER_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: RECORD_HEADER_LEN,
                got: buf.len(),
            });
        }
        if buf[0] != RECORD_MAGIC {
            return Err(ProtoError::InvalidRecordMagic(buf[0]));
        }
        let total = u64::from_le_bytes(buf[1..9].try_into().unwrap()) as usize;
        if buf.len() < total || total < RECORD_HEADER_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: total,
                got: buf.len(),
            });
        }
        let event_id = u32::from_le_bytes(buf[9..13].try_into().unwrap());
        let field_count = u32::from_le_bytes(buf[13..17].try_into().unwrap()) as usize;
        let mut off = RECORD_HEADER_LEN;
        let mut fields = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            let (fv, used) = FieldValue::decode(&buf[off..total])?;
            off += used;
            fields.push(fv);
        }
        if off != total {
            return Err(ProtoError::LengthMismatch {
                declared: total,
                actual: off,
            });
        }
        Ok((Self { event_id, fields }, total))
    }

    /// Encode a `ProcessCreateEvent` into `gwdrv.sys` event `0x0d` (11 fields).
    pub fn from_process_create(ev: &ProcessCreateEvent) -> Self {
        Self {
            event_id: EVENT_PROCESS_CREATE,
            fields: vec![
                FieldValue::U64(ev.pid),
                FieldValue::U8(ev.flag_0),
                FieldValue::U8(ev.flag_1),
                FieldValue::U64(ev.parent_pid),
                FieldValue::U64(ev.creator_pid),
                FieldValue::utf16le(&ev.image_path),
                FieldValue::utf16le(&ev.command_line),
                FieldValue::Null,
                FieldValue::Null,
                FieldValue::Null,
                FieldValue::Null,
            ],
        }
    }

    /// Decode a `ProcessCreateEvent` from `gwdrv.sys` event `0x0d`.
    pub fn to_process_create(&self) -> Result<ProcessCreateEvent, ProtoError> {
        if self.event_id != EVENT_PROCESS_CREATE || self.fields.len() < 7 {
            return Err(ProtoError::UnsupportedEventType(self.event_id));
        }
        let get_u64 = |i: usize| match &self.fields[i] {
            FieldValue::U64(v) => Ok(*v),
            other => Err(ProtoError::InvalidValueType(other.value_type())),
        };
        let get_u8 = |i: usize| match &self.fields[i] {
            FieldValue::U8(v) => Ok(*v),
            other => Err(ProtoError::InvalidValueType(other.value_type())),
        };
        Ok(ProcessCreateEvent {
            pid: get_u64(0)?,
            flag_0: get_u8(1)?,
            flag_1: get_u8(2)?,
            parent_pid: get_u64(3)?,
            creator_pid: get_u64(4)?,
            image_path: self.fields[5].as_utf16le_string()?,
            command_line: self.fields[6].as_utf16le_string()?,
        })
    }

    /// Encode a `ProcessExitEvent` into `gwdrv.sys` event `0x0e` (1 field).
    pub fn from_process_exit(ev: &ProcessExitEvent) -> Self {
        Self {
            event_id: EVENT_PROCESS_EXIT,
            fields: vec![FieldValue::U64(ev.pid)],
        }
    }

    /// Decode a `ProcessExitEvent` from `gwdrv.sys` event `0x0e`.
    pub fn to_process_exit(&self) -> Result<ProcessExitEvent, ProtoError> {
        if self.event_id != EVENT_PROCESS_EXIT || self.fields.is_empty() {
            return Err(ProtoError::UnsupportedEventType(self.event_id));
        }
        match &self.fields[0] {
            FieldValue::U64(pid) => Ok(ProcessExitEvent { pid: *pid }),
            other => Err(ProtoError::InvalidValueType(other.value_type())),
        }
    }
}

/// Decoded IOCTL `0x00126006` event batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventBatch {
    pub session_id: u32,
    pub records: Vec<EventRecord>,
}

/// Packs queued records into a fixed-capacity buffer matching `FUN_14000bbac` semantics.
/// Returns `(encoded_bytes, ntstatus, remaining_records)`.
pub fn pack_event_batch(
    session_id: u32,
    queue: &mut Vec<EventRecord>,
    max_buf_bytes: usize,
) -> (Vec<u8>, u32) {
    if max_buf_bytes < 12 + MIN_BATCH_BODY_LEN {
        return (Vec::new(), STATUS_BUFFER_TOO_SMALL);
    }
    let mut out = Vec::with_capacity(max_buf_bytes.min(MAX_CHUNK_BYTES as usize));
    out.extend_from_slice(&DRIVER_RESP_MAGIC.to_le_bytes());
    out.extend_from_slice(&session_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // event_count placeholder

    let mut count = 0u32;
    let mut status = 0u32;
    while !queue.is_empty() {
        let next_len = queue[0].encoded_len();
        if out.len() + next_len > max_buf_bytes {
            status = if count > 0 {
                STATUS_MORE_ENTRIES
            } else {
                STATUS_BUFFER_TOO_SMALL
            };
            break;
        }
        let rec = queue.remove(0);
        rec.encode_into(&mut out);
        count += 1;
    }

    if count == 0 && status == 0 {
        return (Vec::new(), STATUS_PENDING);
    }
    if count == 0 {
        return (Vec::new(), status);
    }
    out[12..16].copy_from_slice(&count.to_le_bytes());
    (out, status)
}

/// Decodes an IOCTL `0x00126006` response buffer into an `EventBatch`.
pub fn decode_event_batch(buf: &[u8]) -> Result<EventBatch, ProtoError> {
    if buf.len() < BATCH_HEADER_LEN {
        return Err(ProtoError::BufferTooSmall {
            needed: BATCH_HEADER_LEN,
            got: buf.len(),
        });
    }
    let magic = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    if magic != DRIVER_RESP_MAGIC {
        return Err(ProtoError::InvalidMagic {
            expected: DRIVER_RESP_MAGIC,
            got: magic,
        });
    }
    let session_id = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    let event_count = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    let mut off = BATCH_HEADER_LEN;
    let mut records = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        let (rec, used) = EventRecord::decode(&buf[off..])?;
        off += used;
        records.push(rec);
    }
    Ok(EventBatch {
        session_id,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_roundtrip_and_default_queue_depth() {
        let req = HandshakeRequest {
            field_08: 0x1122_3344_5566_7788,
            field_10: 0x99aa_bbcc_ddee_ff00,
            options: SessionOptions {
                mode: 2,
                flags: 1,
                max_queue_depth: 0, // should normalize to 0x800 (2048)
            },
        };
        let bytes = req.encode().unwrap();
        assert_eq!(bytes.len(), HANDSHAKE_REQ_MIN_LEN);
        let decoded = HandshakeRequest::decode(&bytes).unwrap();
        assert_eq!(decoded.options.mode, 2);
        assert_eq!(decoded.options.max_queue_depth, DEFAULT_QUEUE_DEPTH);

        let resp = HandshakeResponse::new(42);
        let rbytes = resp.encode();
        assert_eq!(rbytes.len(), HANDSHAKE_RESP_LEN);
        assert_eq!(HandshakeResponse::decode(&rbytes).unwrap(), resp);
    }

    #[test]
    fn process_create_and_exit_roundtrip() {
        let create = ProcessCreateEvent {
            pid: 4242,
            flag_0: 1,
            flag_1: 0,
            parent_pid: 1000,
            creator_pid: 1000,
            image_path: r"\Device\HarddiskVolume3\Windows\System32\curl.exe".into(),
            command_line: "curl https://example.com".into(),
        };
        let rec = EventRecord::from_process_create(&create);
        assert_eq!(rec.event_id, EVENT_PROCESS_CREATE);
        assert_eq!(rec.fields.len(), expected_field_count(0x0d).unwrap());

        let mut buf = Vec::new();
        rec.encode_into(&mut buf);
        assert_eq!(buf[0], RECORD_MAGIC);
        let (dec, used) = EventRecord::decode(&buf).unwrap();
        assert_eq!(used, buf.len());
        assert_eq!(dec.to_process_create().unwrap(), create);

        let exit = ProcessExitEvent { pid: 4242 };
        let erec = EventRecord::from_process_exit(&exit);
        let mut ebuf = Vec::new();
        erec.encode_into(&mut ebuf);
        let (edec, _) = EventRecord::decode(&ebuf).unwrap();
        assert_eq!(edec.to_process_exit().unwrap(), exit);
    }

    #[test]
    fn batch_pack_respects_status_more_entries() {
        let mut queue = vec![
            EventRecord::from_process_exit(&ProcessExitEvent { pid: 1 }),
            EventRecord::from_process_exit(&ProcessExitEvent { pid: 2 }),
        ];
        // Size allows header (16) + 1 exit record (17 + 21 = 38) = 54 bytes, not 2 (92 bytes).
        let (batch_bytes, status) = pack_event_batch(7, &mut queue, 64);
        assert_eq!(status, STATUS_MORE_ENTRIES);
        assert_eq!(queue.len(), 1);
        let decoded = decode_event_batch(&batch_bytes).unwrap();
        assert_eq!(decoded.session_id, 7);
        assert_eq!(decoded.records.len(), 1);
        assert_eq!(decoded.records[0].to_process_exit().unwrap().pid, 1);

        let (batch_bytes2, status2) = pack_event_batch(7, &mut queue, 128);
        assert_eq!(status2, 0);
        assert!(queue.is_empty());
        let decoded2 = decode_event_batch(&batch_bytes2).unwrap();
        assert_eq!(decoded2.records[0].to_process_exit().unwrap().pid, 2);

        let (_, status3) = pack_event_batch(7, &mut queue, 128);
        assert_eq!(status3, STATUS_PENDING);
    }
}
