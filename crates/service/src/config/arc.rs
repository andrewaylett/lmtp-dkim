use super::default_signed_headers;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// ARC signing configuration (inbound mode).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ArcConfig {
    /// `d=` domain for ARC-Seal and ARC-Message-Signature.
    pub domain: String,

    /// `s=` selector.
    pub selector: String,

    /// Path to the PEM-encoded private key file.
    ///
    /// Accepted formats: PKCS#8 RSA or Ed25519. Ed25519 is recommended.
    pub key_file: PathBuf,

    /// The authentication service identifier to use in
    /// `Authentication-Results` and `ARC-Authentication-Results`. Typically the
    /// MX hostname.
    pub authserv_id: String,

    /// Identifiers of servers whose `Authentication-Results` we pass on, for
    /// checks that we don't make ourselves.
    ///
    /// They must delete any such headers that were there when the message
    /// arrived, or anyone could forge them. Defaults to `authserv_id`.
    #[serde(default)]
    pub trusted_authserv_ids: Option<Vec<String>>,

    /// Header fields to sign in `ARC-Message-Signature`. Must include `From`.
    /// Any DKIM signatures are signed too.
    #[serde(default = "default_signed_headers")]
    pub signed_headers: Vec<String>,
}
