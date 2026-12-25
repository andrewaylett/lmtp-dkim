//! A DNS server for tests, answering on a local port.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::thread::spawn;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, TXT};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

/// The records for each name, in lower case. [`None`] is for names that get an
/// error if there's no record of the right type.
type Zone = HashMap<Name, Vec<Option<RData>>>;

/// Serve records until the process exits.
///
/// Each has a name, a type and its data, all as text. If the type is `TIMEOUT`,
/// lookups that would otherwise find nothing fail instead.
pub(crate) fn serve(records: &[Vec<String>]) -> SocketAddr {
    let mut zone = Zone::new();
    for record in records {
        let [name, record_type, data @ ..] = record.as_slice() else {
            unreachable!("{record:?} is too short");
        };
        let records = zone.entry(name_from(name)).or_default();
        records.push(parse_data(record_type, data));
    }
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind DNS server");
    let address = socket.local_addr().expect("DNS server address");
    spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok((length, client)) = socket.recv_from(&mut buffer) {
            let query = Message::from_vec(&buffer[..length]).expect("valid query");
            let response = respond(&zone, query).to_vec().expect("valid response");
            socket.send_to(&response, client).expect("send response");
        }
    });
    address
}

/// Unlike hickory's own parser, this accepts names that a hostname couldn't be.
fn name_from(text: &str) -> Name {
    let labels = text.split_terminator('.').map(str::as_bytes);
    // Some names in the test suite are too long to exist.
    Name::from_labels(labels).unwrap_or_default().to_lowercase()
}

fn parse_data(record_type: &str, data: &[String]) -> Option<RData> {
    Some(match (record_type, data) {
        ("TIMEOUT", []) => return None,
        ("TXT", strings) => {
            let mut encoded: Vec<Vec<u8>> = Vec::new();
            for string in strings {
                let bytes: Result<Vec<u8>, _> = string.chars().map(u8::try_from).collect();
                let bytes = bytes.expect("each character is a byte");
                // The first may be empty, and each holds at most 255 bytes.
                let (first, rest) = bytes.split_at(bytes.len().min(255));
                encoded.push(first.to_vec());
                encoded.extend(rest.chunks(255).map(<[u8]>::to_vec));
            }
            RData::TXT(TXT::try_new(encoded.iter().map(Vec::as_slice)).expect("valid TXT"))
        }
        ("A", [address]) => RData::A(A(address.parse().expect("IPv4 address"))),
        ("AAAA", [address]) => RData::AAAA(AAAA(address.parse().expect("IPv6 address"))),
        ("CNAME", [name]) => RData::CNAME(CNAME(name_from(name))),
        ("PTR", [name]) => RData::PTR(PTR(name_from(name))),
        ("MX", [preference, name]) => {
            let preference = preference.parse().expect("preference");
            RData::MX(MX::new(preference, name_from(name)))
        }
        _ => unreachable!("unexpected {record_type} record: {data:?}"),
    })
}

fn respond(zone: &Zone, query: Message) -> Message {
    let mut name = query.queries[0].name().clone();
    let wanted = query.queries[0].query_type();
    let mut response = query.into_response();
    // Follow aliases, but not in circles.
    for _ in 0..8 {
        let Some(records) = zone.get(&name.to_lowercase()) else {
            response.metadata.response_code = ResponseCode::NXDomain;
            return response;
        };
        let mut alias = None;
        let mut found = false;
        for data in records.iter().flatten() {
            if data.record_type() == wanted {
                found = true;
            } else if let RData::CNAME(target) = data {
                alias = Some(target.0.clone());
            } else {
                continue;
            }
            response.add_answer(Record::from_rdata(name.clone(), 60, data.clone()));
        }
        match alias {
            _ if found => return response,
            Some(target) if wanted != RecordType::CNAME => name = target,
            _ => {
                if records.contains(&None) {
                    response.metadata.response_code = ResponseCode::ServFail;
                }
                return response;
            }
        }
    }
    response.metadata.response_code = ResponseCode::ServFail;
    response
}
