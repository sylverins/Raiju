#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TimestampPrecision {
    Microseconds,
    Nanoseconds,
}

pub enum PacketDiagnostic {
    ReportedLengthSmallerThanCaptured,
}

pub struct PacketTimestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

pub struct PacketRecord {
    pub timestamp: PacketTimestamp,
    pub reported_length: u32,
    pub bytes: Vec<u8>,
    pub diagnostics: Vec<PacketDiagnostic>,
}

pub struct CaptureMetadata {
    pub timestamp_precision: TimestampPrecision,
}
