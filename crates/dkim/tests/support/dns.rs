//! A DNS server for tests, answering TXT queries on a local port.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::thread::spawn;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::TXT;
use hickory_resolver::proto::rr::{RData, Record};

/// Serve TXT records, given as name and value, until the process exits.
///
/// Names under `servfail.test` get an error, and any others don't exist.
pub(crate) fn serve(records: &[(&str, &str)]) -> SocketAddr {
    let records: HashMap<_, _> = records
        .iter()
        .map(|(name, value)| (format!("{name}."), (*value).to_owned()))
        .collect();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind DNS server");
    let address = socket.local_addr().expect("DNS server address");
    spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok((length, client)) = socket.recv_from(&mut buffer) {
            let query = Message::from_vec(&buffer[..length]).expect("valid query");
            let response = respond(&records, query).to_vec().expect("valid response");
            socket.send_to(&response, client).expect("send response");
        }
    });
    address
}

fn respond(records: &HashMap<String, String>, query: Message) -> Message {
    let name = query.queries[0].name().clone();
    let key = name.to_string().to_ascii_lowercase();
    let mut response = query.into_response();
    if let Some(value) = records.get(&key) {
        // A string within a TXT record holds at most 255 bytes.
        let strings = value.as_bytes().chunks(255);
        let txt = TXT::try_new(strings).expect("valid TXT");
        response.add_answer(Record::from_rdata(name, 60, RData::TXT(txt)));
    } else if key.ends_with(".servfail.test.") {
        response.metadata.response_code = ResponseCode::ServFail;
    } else {
        response.metadata.response_code = ResponseCode::NXDomain;
    }
    response
}
