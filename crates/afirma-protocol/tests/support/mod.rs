#![allow(dead_code)]
use afirma_keystore::{pkcs12::Pkcs12Store, KeyEntry, KeyStore};
use afirma_protocol::dispatcher::{FileRequest, Interaction, KeyStoreProvider};
use afirma_protocol::{errors, ProtocolError};
use std::sync::Mutex;

pub const P12: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../afirma-signers/tests/data/user.p12"
);

/// Headless interaction: picks the first certificate, records saved files.
#[derive(Default)]
pub struct TestUi {
    pub saved: Mutex<Vec<(FileRequest, Vec<u8>)>>,
    pub to_load: Mutex<Vec<(String, Vec<u8>)>>,
}

impl Interaction for TestUi {
    fn select_certificate(&self, entries: &[KeyEntry], _: bool) -> Result<KeyEntry, ProtocolError> {
        entries
            .first()
            .cloned()
            .ok_or_else(|| ProtocolError::new(errors::CANCELLED))
    }
    fn load_files(&self, _: &FileRequest) -> Result<Vec<(String, Vec<u8>)>, ProtocolError> {
        let v = std::mem::take(&mut *self.to_load.lock().unwrap());
        if v.is_empty() {
            Err(ProtocolError::new(errors::CANCELLED))
        } else {
            Ok(v)
        }
    }
    fn save_file(&self, req: &FileRequest, data: &[u8]) -> Result<(), ProtocolError> {
        self.saved
            .lock()
            .unwrap()
            .push((req.clone(), data.to_vec()));
        Ok(())
    }
}

pub struct TestStores;

impl KeyStoreProvider for TestStores {
    fn open(&self, _: Option<&str>, _: Option<&str>) -> Result<Box<dyn KeyStore>, ProtocolError> {
        Ok(Box::new(
            Pkcs12Store::open(P12, "1234").map_err(|e| errors::from_core(&e))?,
        ))
    }
}
