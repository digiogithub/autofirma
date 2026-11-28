#[cfg(feature = "tauri-app")]
fn main() {
    autofirma_tauri::run();
}

#[cfg(not(feature = "tauri-app"))]
fn main() {
    println!(
        "autofirma-tauri: binario base compilado sin runtime Tauri (habilita --features tauri-app para app completa)."
    );
}
