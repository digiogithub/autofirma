//! Messages of the original CLI (`commandlinemessages_es_ES.properties`), kept verbatim.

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
pub const USE_HELP: &str = "Utilice \"%0 cmd -help\" para ver la sintaxis del comando \"cmd\"";
pub const UNSUPPORTED_FORMAT: &str = "Formato de firma no soportado: %0";
pub const NO_INPUT: &str = "No se ha especificado un fichero de entrada";
pub const UNKNOWN_STORE: &str = "Tipo de almacen desconocido: %0";
pub const STORE_UNAVAILABLE: &str = "El almacen de claves seleccionado no esta disponible: %0";
pub const CANT_OPEN_STORE: &str = "No se ha podido abrir el almacen de claves:";
pub const NO_CERT_FOR_FILTER: &str = "No se han encontrado certificados que se ajusten al filtro establecido";
pub const MANY_CERTS_FOR_FILTER: &str = "Se ha encontrado mas de un certificado a partir del fitro establecido";
pub const ALIAS_NOT_FOUND: &str = "No se ha encontrado ninguna entrada en el almacen con el alias '%0', puede listar las entradas actuales con el comando \"listaliases\"";
pub const UNSUPPORTED_COMMAND: &str = "Comando no soportado: %0";

pub fn fmt(template: &str, args: &[&str]) -> String {
    let mut s = template.to_string();
    for (i, a) in args.iter().enumerate() {
        s = s.replace(&format!("%{i}"), a);
    }
    s
}

pub const GENERAL_HELP: &str = "Sintaxis: autofirma cmd [opciones...]

Comandos cmd:

  sign\t\t (firma de fichero)
  cosign\t (cofirma de fichero)
  countersign\t (contrafirma de fichero)
  listaliases\t (lista los alias disponibles en el almacen)
  verify\t (abre un panel con la informacion de validacion de una firma o certificado)
  batchsign\t (firma/multifirma de lotes de ficheros)
";

pub const SIGN_HELP: &str = "Sintaxis: autofirma %0 [opciones...]

Opciones:
  -i inputfile\t\t (Ruta del fichero de entrada)
  -o outputfile\t\t (Ruta del fichero de salida)
  -algorithm algo\t (Algoritmo de firma)
  \t sha1\t\t (Firma con algoritmo de huella SHA-1 (No recomendado))
  \t sha256\t\t (Firma con algoritmo de huella SHA-256)
  \t sha384\t\t (Firma con algoritmo de huella SHA-384)
  \t sha512\t\t (Firma con algoritmo de huella SHA-512 (Por defecto))
  -format\t\t (Establece el formato de firma)
  \t auto\t\t (Seleccion de formato en base al fichero de entrada)
  \t cades\t\t (Formato CAdES)
  \t pades\t\t (Formato PAdES)
  \t xades\t\t (Formato XAdES)
  \t facturae\t (Firma de factura electronica)
  -config extraParams\t (Properties en texto plano con la configuracion de la operacion)
  -store\t\t (Establece el almacen de claves. Por defecto, el del sistema)
  \t auto\t\t (Almacen de claves del sistema)
  \t pkcs12:p12file\t (Almacen PKCS#12. \"p12file\" es la ruta del almacen)
  \t pkcs11:p11file\t (Almacen PKCS#11. \"p11file\" es la ruta del controlador)
  -password password\t (Establece la contrasena del almacen)
  -alias alias\t\t (Alias del certificado de firma)
  -filter filter\t (Filtro para seleccionar el certificado de firma)
  -xml\t\t\t (Formatea la respuesta como XML)
";
