//! Properties that hold for any message, address or set of results.

#[cfg(test)]
mod properties {
    use bytes::Bytes;
    use email_primitives::{AuthenticationResults, EmailAddress, Message, MethodResult};
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;

    fn method_result() -> impl Strategy<Value = MethodResult> {
        (
            "[a-z]{1,8}",
            "[a-z]{1,9}",
            option::of("[ -~]{0,120}"),
            vec(("[a-z]{1,6}\\.[a-z]{1,8}", "[ -~]{0,80}"), 0..4),
        )
            .prop_map(|(method, result, reason, properties)| {
                let mut built = MethodResult::new(&method, &result);
                built.reason = reason;
                for (name, value) in properties {
                    built = built.with_property(&name, value);
                }
                built
            })
    }

    proptest! {
        /// RFC 8601 §2.2: what we write in a header field, we can read back.
        #[test]
        fn authentication_results_round_trip(
            authserv_id in "[ -~]{1,40}",
            results in vec(method_result(), 0..4),
        ) {
            let mut written = AuthenticationResults::new(authserv_id);
            written.results = results;
            let text = written.to_string();
            let read = AuthenticationResults::parse(&text);
            prop_assert_eq!(read.ok(), Some(written), "{:?}", text);
        }

        /// RFC 5322 §3.4.1: a quoted local part survives being written out.
        #[test]
        fn address_round_trip(local in "[ -~]{1,30}", domain in "[a-z]{1,10}(\\.[a-z]{1,10}){1,3}") {
            let quoted = local.replace('\\', "\\\\").replace('"', "\\\"");
            let address = EmailAddress::parse(&format!("\"{quoted}\"@{domain}"));
            if let Ok(address) = address {
                let read = EmailAddress::parse(&address.to_string());
                prop_assert_eq!(read.ok(), Some(address));
            }
        }

        /// Passing a message on mustn't change it, or its signatures would break.
        #[test]
        fn message_is_written_as_it_was_read(
            headers in vec(("[!-9;-~]{1,20}", "( [ -~]{0,30})(\r\n[ \t][ -~]{0,30}){0,3}"), 0..8),
            body in vec(any::<u8>(), 0..500),
        ) {
            let mut wire = Vec::new();
            for (name, value) in &headers {
                wire.extend_from_slice(format!("{name}:{value}\r\n").as_bytes());
            }
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(&body);
            let wire = Bytes::from(wire);
            let message = Message::parse(&wire).expect("message");
            prop_assert_eq!(message.headers.len(), headers.len());
            prop_assert_eq!(message.body.as_bytes(), &body);
            prop_assert_eq!(message.wire_len(), wire.len());
            prop_assert_eq!(message.to_bytes(), wire);
        }
    }
}
