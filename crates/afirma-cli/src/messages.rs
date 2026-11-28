//! Messages of the original CLI (`commandlinemessages_es_ES.properties` and observed output),
//! kept verbatim. Help texts are captured from the original 1.9 jar.

pub const INPUT_NOT_FOUND: &str = "El fichero de entrada no existe: %0";
pub const UNKNOWN_COMMAND: &str = "Comando no reconocido: %0";
pub const NEED_ALIAS_OR_FILTER: &str =
    "Se tiene que especificar un alias o un filtro para la seleccion del certificado de firma";
pub const NO_OUTPUT: &str = "No se ha indicado un fichero de salida";
pub const CANT_WRITE_OUTPUT: &str = "No se ha podido escribir en el fichero de salida: %0";
pub const SUCCESS: &str = "La operacion ha terminado correctamente ";
pub const SIGN_ERROR: &str = "Error en la operacion de firma: %0";
pub const UNKNOWN_PARAM: &str = "No se reconoce el parametro %0";
pub const DUPLICATED_PARAM: &str = "Parametro duplicado: %0";
pub const ALIAS_FILTER_EXCLUSIVE: &str = "Las opciones '-alias' y '-filter' son excluyentes";
pub const UNSUPPORTED_FORMAT: &str = "Formato de firma no soportado: %0";
pub const NO_INPUT: &str = "No se ha especificado un fichero de entrada";
pub const UNKNOWN_STORE: &str = "Tipo de almacen desconocido: %0";
pub const STORE_UNAVAILABLE: &str = "El almacen de claves seleccionado no esta disponible: %0";
pub const NO_CERT_FOR_FILTER: &str =
    "No se han encontrado certificados que se ajusten al filtro establecido";
pub const MANY_CERTS_FOR_FILTER: &str =
    "Se ha encontrado mas de un certificado a partir del fitro establecido";
pub const ALIAS_NOT_FOUND: &str =
    "No se hay ninguna entrada en el almacen con el alias indicado: %0";
pub const BAD_P12_PASSWORD: &str = "La contrasena del almacen PKCS#12 / PFX no es valida";
pub const NO_BATCH_URLS: &str = "No se ha indicado la URL de postfirma o la URL de prefirma";
pub const INVALID_URL: &str = "La direccion indicada ('%0') debe ser una URL valida: %1";
pub const NO_GUI: &str =
    "La seleccion grafica no esta disponible en el modo de linea de comandos de esta aplicacion";

pub fn fmt(template: &str, args: &[&str]) -> String {
    let mut s = template.to_string();
    for (i, a) in args.iter().enumerate() {
        s = s.replace(&format!("%{i}"), a);
    }
    s
}

pub const HELP_GENERAL: &str = include_str!("../resources/help_general.txt");

pub fn help(cmd: &str) -> &'static str {
    match cmd {
        "sign" => include_str!("../resources/help_sign.txt"),
        "cosign" => include_str!("../resources/help_cosign.txt"),
        "countersign" => include_str!("../resources/help_countersign.txt"),
        "listaliases" => include_str!("../resources/help_listaliases.txt"),
        "verify" => include_str!("../resources/help_verify.txt"),
        "batchsign" => include_str!("../resources/help_batchsign.txt"),
        _ => HELP_GENERAL,
    }
}
