use raiju_core::{PacketTimestamp, TimestampPrecision};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum TimeDisplayPrecision {
    #[default]
    Automatic,
    Microseconds,
    Nanoseconds,
}

impl TimeDisplayPrecision {
    pub(crate) fn resolve(self, capture_precision: TimestampPrecision) -> TimestampPrecision {
        match self {
            Self::Automatic => capture_precision,
            Self::Microseconds => TimestampPrecision::Microseconds,
            Self::Nanoseconds => TimestampPrecision::Nanoseconds,
        }
    }
}

pub(crate) fn format_relative_time(
    timestamp: &PacketTimestamp,
    origin: &PacketTimestamp,
    precision: &TimestampPrecision,
) -> String {
    let packet_ns =
        i128::from(timestamp.seconds) * 1_000_000_000 + i128::from(timestamp.nanoseconds);
    let origin_ns = i128::from(origin.seconds) * 1_000_000_000 + i128::from(origin.nanoseconds);
    let delta_ns = packet_ns - origin_ns;
    let sign = if delta_ns < 0 { "-" } else { "" };
    let positive_magnitude = delta_ns.abs();
    let seconds = positive_magnitude / 1_000_000_000;
    let fraction_ns = positive_magnitude % 1_000_000_000;

    match precision {
        TimestampPrecision::Microseconds => {
            let fraction_us = fraction_ns / 1_000;
            format!("{sign}{seconds}.{fraction_us:06}")
        }
        TimestampPrecision::Nanoseconds => {
            format!("{sign}{seconds}.{fraction_ns:09}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_negative_subsecond_delta() {
        let first_timestamp = PacketTimestamp {
            seconds: 12,
            nanoseconds: 500_000_000,
        };
        let second_timestamp = PacketTimestamp {
            seconds: 12,
            nanoseconds: 250_000_000,
        };

        let formatted = format_relative_time(
            &second_timestamp,
            &first_timestamp,
            &TimestampPrecision::Microseconds,
        );
        assert_eq!(formatted, "-0.250000");
    }

    #[test]
    fn formats_delta_across_second_boundary() {
        let packet = PacketTimestamp {
            seconds: 13,
            nanoseconds: 0,
        };
        let origin = PacketTimestamp {
            seconds: 12,
            nanoseconds: 750_000_000,
        };

        let formatted = format_relative_time(&packet, &origin, &TimestampPrecision::Microseconds);
        assert_eq!(formatted, "0.250000");
    }

    #[test]
    fn formats_one_nanosecond_delta() {
        let packet = PacketTimestamp {
            seconds: 12,
            nanoseconds: 1,
        };
        let origin = PacketTimestamp {
            seconds: 12,
            nanoseconds: 0,
        };

        let formatted = format_relative_time(&packet, &origin, &TimestampPrecision::Nanoseconds);
        assert_eq!(formatted, "0.000000001");
    }
}
