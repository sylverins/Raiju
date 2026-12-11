#[derive(Debug, PartialEq, Eq)]
pub struct DnsHeader {
    pub transaction_id: u16,
    pub flags: u16,
    pub question_count: u16,
    pub answer_count: u16,
    pub authority_count: u16,
    pub additional_count: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DnsParseError {
    TruncatedHeader,
    TruncatedQuestion,
    InvalidLabelLength,
    InvalidCompressionPointer,
    CompressionChainTooLong,
    NameTooLong,
    TruncatedAnswer,
    InvalidTxtData,
    InvalidAddressLength,
    InvalidNameData,
    InvalidMxData,
}

impl DnsHeader {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn response_code(&self) -> u16 {
        self.flags & 0x000f
    }
}

pub fn parse_dns_header(bytes: &[u8]) -> Result<DnsHeader, DnsParseError> {
    if bytes.len() < 12 {
        return Err(DnsParseError::TruncatedHeader);
    }

    let transaction_id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let question_count = u16::from_be_bytes([bytes[4], bytes[5]]);
    let answer_count = u16::from_be_bytes([bytes[6], bytes[7]]);
    let authority_count = u16::from_be_bytes([bytes[8], bytes[9]]);
    let additional_count = u16::from_be_bytes([bytes[10], bytes[11]]);

    Ok(DnsHeader {
        transaction_id,
        flags,
        question_count,
        answer_count,
        authority_count,
        additional_count,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
    pub byte_range: std::ops::Range<usize>,
}

pub fn parse_dns_questions(bytes: &[u8]) -> Result<Vec<DnsQuestion>, DnsParseError> {
    let header = parse_dns_header(bytes)?;
    let mut cursor = 12;
    let mut questions = Vec::new();
    for _ in 0..header.question_count {
        let (question, next_offset) = parse_dns_question_at(bytes, cursor)?;
        questions.push(question);
        cursor = next_offset;
    }
    Ok(questions)
}

fn parse_dns_question_at(
    bytes: &[u8],
    start: usize,
) -> Result<(DnsQuestion, usize), DnsParseError> {
    let (labels, fields_start) = parse_dns_name(bytes, start)?;
    let end = fields_start + 4;
    let fields = bytes
        .get(fields_start..end)
        .ok_or(DnsParseError::TruncatedQuestion)?;

    Ok((
        DnsQuestion {
            labels,
            qtype: u16::from_be_bytes([fields[0], fields[1]]),
            qclass: u16::from_be_bytes([fields[2], fields[3]]),
            byte_range: start..end,
        },
        end,
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub enum DnsNameData {
    Target(Vec<Vec<u8>>),
    MailExchange {
        preference: u16,
        exchange: Vec<Vec<u8>>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsAnswer<'a> {
    pub labels: Vec<Vec<u8>>,
    pub record_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub fixed_fields_range: std::ops::Range<usize>,
    pub rdata: &'a [u8],
    pub name_data: Result<Option<DnsNameData>, DnsParseError>,
}

impl DnsAnswer<'_> {
    pub fn ip_address(&self) -> Result<Option<std::net::IpAddr>, DnsParseError> {
        match (self.record_type, self.class) {
            (1, 1) => {
                let octets: [u8; 4] = self
                    .rdata
                    .try_into()
                    .map_err(|_| DnsParseError::InvalidAddressLength)?;
                Ok(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets))))
            }
            (28, 1) => {
                let octets: [u8; 16] = self
                    .rdata
                    .try_into()
                    .map_err(|_| DnsParseError::InvalidAddressLength)?;
                Ok(Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))))
            }
            _ => Ok(None),
        }
    }
}

fn parse_dns_answer_at(
    bytes: &[u8],
    answer_start: usize,
) -> Result<(DnsAnswer<'_>, usize), DnsParseError> {
    let (labels, fields_start) = parse_dns_name(bytes, answer_start)?;
    let rdata_start = fields_start + 10;
    let fields = bytes
        .get(fields_start..rdata_start)
        .ok_or(DnsParseError::TruncatedAnswer)?;
    let record_type = u16::from_be_bytes([fields[0], fields[1]]);
    let class = u16::from_be_bytes([fields[2], fields[3]]);
    let ttl = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
    let rdlength = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
    let next_offset = rdata_start + rdlength;
    let rdata = bytes
        .get(rdata_start..next_offset)
        .ok_or(DnsParseError::TruncatedAnswer)?;
    let message_through_rdata = &bytes[..next_offset];
    let name_data = match record_type {
        2 | 5 | 12 => parse_dns_name_rdata(message_through_rdata, rdata_start)
            .map(DnsNameData::Target)
            .map(Some),
        15 => parse_dns_mx_rdata(message_through_rdata, rdata_start).map(Some),
        _ => Ok(None),
    };

    Ok((
        DnsAnswer {
            labels,
            record_type,
            class,
            ttl,
            fixed_fields_range: fields_start..rdata_start,
            rdata,
            name_data,
        },
        next_offset,
    ))
}

fn parse_dns_name_rdata(
    message_through_rdata: &[u8],
    rdata_start: usize,
) -> Result<Vec<Vec<u8>>, DnsParseError> {
    let (labels, end) = parse_dns_name(message_through_rdata, rdata_start)
        .map_err(|_| DnsParseError::InvalidNameData)?;
    if end != message_through_rdata.len() {
        return Err(DnsParseError::InvalidNameData);
    }

    Ok(labels)
}

fn parse_dns_mx_rdata(
    message_through_rdata: &[u8],
    rdata_start: usize,
) -> Result<DnsNameData, DnsParseError> {
    let exchange_start = rdata_start + 2;
    let preference = message_through_rdata
        .get(rdata_start..exchange_start)
        .ok_or(DnsParseError::InvalidMxData)?;
    let preference = u16::from_be_bytes([preference[0], preference[1]]);
    let exchange = parse_dns_name_rdata(message_through_rdata, exchange_start)
        .map_err(|_| DnsParseError::InvalidMxData)?;

    Ok(DnsNameData::MailExchange {
        preference,
        exchange,
    })
}

pub fn parse_dns_answers(bytes: &[u8]) -> Result<Vec<DnsAnswer<'_>>, DnsParseError> {
    let header = parse_dns_header(bytes)?;
    let mut cursor = 12;

    for _ in 0..header.question_count {
        cursor = parse_dns_question_at(bytes, cursor)?.1;
    }

    let mut answers = Vec::new();
    for _ in 0..header.answer_count {
        let (answer, next_offset) = parse_dns_answer_at(bytes, cursor)?;
        answers.push(answer);
        cursor = next_offset;
    }

    Ok(answers)
}

pub fn parse_dns_txt_rdata(mut rdata: &[u8]) -> Result<Vec<&[u8]>, DnsParseError> {
    if rdata.is_empty() {
        return Err(DnsParseError::InvalidTxtData);
    }

    let mut strings = Vec::new();

    while let Some((&length, rest)) = rdata.split_first() {
        let (text, remaining) = rest
            .split_at_checked(usize::from(length))
            .ok_or(DnsParseError::InvalidTxtData)?;

        strings.push(text);
        rdata = remaining;
    }

    Ok(strings)
}

fn parse_dns_name(bytes: &[u8], name_start: usize) -> Result<(Vec<Vec<u8>>, usize), DnsParseError> {
    let mut cursor = name_start;
    let mut labels = Vec::new();
    let mut resume_at = None;
    let mut expanded_len = 1;
    let mut pointer_hops = 0;

    loop {
        let length_pos = cursor;
        let length = *bytes.get(cursor).ok_or(DnsParseError::TruncatedQuestion)?;
        cursor += 1;

        if length == 0 {
            break;
        }
        if length & 0xC0 == 0xC0 {
            let second = *bytes.get(cursor).ok_or(DnsParseError::TruncatedQuestion)?;
            let target = usize::from(u16::from_be_bytes([length & 0x3F, second]));

            if target < 12 || target >= length_pos {
                return Err(DnsParseError::InvalidCompressionPointer);
            }

            pointer_hops += 1;
            if pointer_hops > 32 {
                return Err(DnsParseError::CompressionChainTooLong);
            }

            resume_at.get_or_insert(cursor + 1);
            cursor = target;
            continue;
        }

        if length > 63 {
            return Err(DnsParseError::InvalidLabelLength);
        }

        let end = cursor + usize::from(length);
        expanded_len += 1 + usize::from(length);
        if expanded_len > 255 {
            return Err(DnsParseError::NameTooLong);
        }

        let label = bytes
            .get(cursor..end)
            .ok_or(DnsParseError::TruncatedQuestion)?;
        labels.push(label.to_vec());
        cursor = end;
    }

    Ok((labels, resume_at.unwrap_or(cursor)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_query_from_response() {
        let query_bytes = [
            0x10, 0x32, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let response_bytes = [
            0x10, 0x32, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];

        let query = parse_dns_header(&query_bytes).expect("query header should parse");
        let response = parse_dns_header(&response_bytes).expect("response header should parse");

        assert_eq!(query.transaction_id, 0x1032);
        assert_eq!(response.transaction_id, query.transaction_id);
        assert!(!query.is_response());
        assert!(response.is_response());
        assert_eq!(query.answer_count, 0);
        assert_eq!(response.answer_count, 1);

        assert_eq!(response.response_code(), 0);

        let mut nxdomai_bytes = response_bytes;
        nxdomai_bytes[3] = 0x83;
        let nxdomain = parse_dns_header(&nxdomai_bytes).expect("NXDOMAIN header should parse");
        assert_eq!(nxdomain.response_code(), 3);
    }

    #[test]
    fn reads_both_questions_before_the_answer() {
        let mut message = vec![0x10, 0x32, 0x81, 0x80, 0, 2, 0, 1, 0, 0, 0, 0];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        message.extend_from_slice(b"\x03www\xc0\x0c\x00\x10\x00\x01");
        let questions_end = message.len();
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);

        let questions = parse_dns_questions(&message).expect("read both questions");
        assert_eq!(questions.len(), 2);
        assert_eq!(
            questions[0].labels,
            vec![b"example".to_vec(), b"com".to_vec()]
        );
        assert_eq!((questions[0].qtype, questions[0].qclass), (1, 1,));
        assert_eq!(
            questions[1].labels,
            vec![b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
        );
        assert_eq!((questions[1].qtype, questions[1].qclass), (16, 1));
        assert_eq!(
            parse_dns_answers(&message).unwrap()[0].rdata,
            &[192, 0, 2, 1]
        );
        assert_eq!(questions[0].byte_range, 12..29);
        assert_eq!(questions[1].byte_range, 29..39);

        message.truncate(questions_end - 1);
        assert_eq!(
            parse_dns_questions(&message),
            Err(DnsParseError::TruncatedQuestion)
        );
    }

    #[test]
    fn follows_compressed_name_and_resumes_after_pointer() {
        let mut message = vec![0; 12];
        message.extend_from_slice(b"\x06google\x03com\x00");

        let pointer_start = message.len();
        message.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10]);

        let (labels, next) =
            parse_dns_name(&message, pointer_start).expect("compressed name should parse");

        assert_eq!(labels, vec![b"google".to_vec(), b"com".to_vec()]);
        assert_eq!(next, pointer_start + 2);

        message[pointer_start + 1] = u8::try_from(pointer_start).unwrap();
        assert_eq!(
            parse_dns_name(&message, pointer_start),
            Err(DnsParseError::InvalidCompressionPointer)
        );
    }

    #[test]
    fn reads_txt_strings_within_rdata() {
        let rdata = b"\x03abc\x02de";
        let strings = parse_dns_txt_rdata(rdata).expect("both TXT string should fit");

        assert_eq!(strings, vec![&b"abc"[..], &b"de"[..]]);

        let truncated = &rdata[..rdata.len() - 1];
        assert_eq!(
            parse_dns_txt_rdata(truncated),
            Err(DnsParseError::InvalidTxtData)
        );
    }

    #[test]
    fn reads_compressed_ns_cname_and_ptr_targets() {
        let mut message = vec![0x10, 0x32, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        for record_type in [2, 5, 12] {
            message.extend_from_slice(&[0xc0, 0x0c, 0, record_type, 0, 1, 0, 0, 0, 60, 0, 6]);
            message.extend_from_slice(b"\x03www\xc0\x0c");
        }

        let answers = parse_dns_answers(&message).expect("decode all three answers");
        assert_eq!(answers.len(), 3);

        let expected = Ok(Some(DnsNameData::Target(vec![
            b"www".to_vec(),
            b"example".to_vec(),
            b"com".to_vec(),
        ])));
        for answer in &answers {
            assert_eq!(answer.name_data, expected);
        }
    }

    #[test]
    fn cname_target_cannot_read_the_next_answer() {
        let mut message = vec![0x10, 0x32, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0];
        message.extend_from_slice(&[0, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4]);
        message.extend_from_slice(b"\x03www"); // Missing name terminator.
        message.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);

        let answers = parse_dns_answers(&message).expect("read both answer records");
        assert_eq!(answers[0].name_data, Err(DnsParseError::InvalidNameData));
        assert_eq!(answers[1].rdata, &[192, 0, 2, 1]);
    }

    #[test]
    fn reads_mx_preference_and_compressed_exchange() {
        let mut message = vec![0x10, 0x32, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x0f\x00\x01");
        message.extend_from_slice(&[0xc0, 0x0c, 0, 15, 0, 1, 0, 0, 0, 60, 0, 9]);
        message.extend_from_slice(b"\x01\x2c\x04mail\xc0\x0c");

        let answers = parse_dns_answers(&message).expect("read MX answer");
        assert_eq!(
            answers[0].name_data,
            Ok(Some(DnsNameData::MailExchange {
                preference: 300,
                exchange: vec![b"mail".to_vec(), b"example".to_vec(), b"com".to_vec()]
            }))
        );
    }

    #[test]
    fn mx_fields_cannot_read_the_next_answer() {
        for rdata in [&b"\x01"[..], &b"\x01\x2c\x04mail"[..]] {
            let mut message = vec![0x10, 0x32, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0];
            let rdlength = u8::try_from(rdata.len()).expect("small fixture");
            message.extend_from_slice(&[0, 0, 15, 0, 1, 0, 0, 0, 60, 0, rdlength]);
            message.extend_from_slice(rdata);
            message.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);

            let answers = parse_dns_answers(&message).expect("read both answer records");
            assert_eq!(answers[0].name_data, Err(DnsParseError::InvalidMxData));
            assert_eq!(answers[1].rdata, &[192, 0, 2, 1]);
        }
    }

    #[test]
    fn reads_all_answers_and_rejects_truncated_second_answer() {
        let mut message = vec![
            0x10, 0x32, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x10\x00\x01");

        message.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 1, 14, 0, 6]);

        message.extend_from_slice(b"\x05hello");

        message.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);

        message.extend_from_slice(&[192, 0, 2, 1]);

        let answers = parse_dns_answers(&message).expect("both answers should parse");

        assert_eq!(answers.len(), 2);
        let first = &answers[0];
        assert_eq!(first.labels, vec![b"example".to_vec(), b"com".to_vec()]);
        assert_eq!(first.record_type, 16);
        assert_eq!(first.class, 1);
        assert_eq!(first.ttl, 270);
        assert_eq!(first.rdata, b"\x05hello");
        assert_eq!(answers[1].record_type, 1);
        assert_eq!(answers[1].rdata, &[192, 0, 2, 1]);
        assert_eq!(first.fixed_fields_range, 31..41);
        assert_eq!(answers[1].fixed_fields_range, 49..59);

        message.pop();
        assert_eq!(
            parse_dns_answers(&message),
            Err(DnsParseError::TruncatedAnswer)
        );
    }
}
