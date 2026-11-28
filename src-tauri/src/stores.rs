//! Keystore provider of the desktop app: store from the request, else the configured default.

use crate::ui::DesktopUi;
use afirma_keystore::system::{self, StoreKind};
use afirma_keystore::KeyStore;
use afirma_protocol::dispatcher::KeyStoreProvider;
use afirma_protocol::{errors, ProtocolError};
use std::sync::Arc;

pub struct DesktopStores {
    pub ui: Arc<DesktopUi>,
    /// Store used when the page does not ask for one (`defaultKeystore` preference).
    pub default: Option<StoreKind>,
}

impl KeyStoreProvider for DesktopStores {
    fn open(
        &self,
        name: Option<&str>,
        lib: Option<&str>,
    ) -> Result<Box<dyn KeyStore>, ProtocolError> {
        let kind = match name {
            Some(n) => StoreKind::parse(Some(n), lib).map_err(|e| errors::from_core(&e))?,
            None => self.default.clone().unwrap_or_else(StoreKind::os_default),
        };
        let ui = self.ui.clone();
        let ask = move |k: &StoreKind| -> Option<String> {
            let what = match k {
                StoreKind::Pkcs12(p) => format!("Contrasena del almacen {}", p.display()),
                _ => "PIN del dispositivo".to_string(),
            };
            ui.password("Autofirma", &what)
        };
        system::open(&kind, &ask).map_err(|e| errors::from_core(&e))
    }
}
