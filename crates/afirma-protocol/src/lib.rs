//! Web invocation protocol of AutoFirma: `afirma://` requests, intermediate server mode,
//! local WebSocket server and response encoding.

pub mod cipher;
pub mod data;
pub mod dispatcher;
pub mod errors;
pub mod servlet;
pub mod url;
pub mod version;

pub use errors::ProtocolError;
pub use version::ProtocolVersion;
pub mod tls;
pub mod ws;
