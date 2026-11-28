//! `autofirma` command line, compatible with the CLI of the original `autofirma.jar`
//! (`sign`, `cosign`, `countersign`, `listaliases`, `verify`, `batchsign`), plus:
//!
//! - directory input for `sign`/`cosign`/`countersign` (`-i dir -o outdir [-r]`),
//! - JSON batches in `batchsign`,
//! - `protocol <afirma://...>`: runs a web invocation headless and prints the response.
//!
//! Like the original, every message goes to stdout and errors exit with code 255.

mod messages;

use afirma_core::filters::CertFilter;
use afirma_core::{b64, Error, ExtraParams, Properties, SignatureAlgorithm};
use afirma_keystore::system::{self, StoreKind};
use afirma_keystore::{KeyEntry, KeyStore};
use afirma_signers::{format as ops, CounterSignTarget, SignFormat};
use messages::fmt;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Sign,
    Cosign,
    Countersign,
    ListAliases,
    Verify,
    BatchSign,
    Protocol,
}

impl Command {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "sign" => Self::Sign,
            "cosign" => Self::Cosign,
            "countersign" => Self::Countersign,
            "listaliases" => Self::ListAliases,
            "verify" => Self::Verify,
            "batchsign" => Self::BatchSign,
            "protocol" => Self::Protocol,
            _ => return None,
        })
    }
}

const VALUE_OPTIONS: &[&str] = &[
    "-i",
    "-o",
    "-algorithm",
    "-format",
    "-config",
    "-store",
    "-password",
    "-alias",
    "-filter",
    "-operation",
    "-preurl",
    "-posturl",
    "-hformat",
    "-halgorithm",
];
const FLAG_OPTIONS: &[&str] = &["-gui", "-certgui", "-xml", "-help", "-r"];

struct Args {
    values: HashMap<String, String>,
    flags: Vec<String>,
    free: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Self, String> {
        let mut values = HashMap::new();
        let mut flags = Vec::new();
        let mut free = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let a = raw[i].as_str();
            if VALUE_OPTIONS.contains(&a) {
                let v = raw
                    .get(i + 1)
                    .ok_or_else(|| fmt(messages::UNKNOWN_PARAM, &[a]))?;
                if values.insert(a.to_string(), v.clone()).is_some() {
                    return Err(fmt(messages::DUPLICATED_PARAM, &[a]));
                }
                i += 2;
            } else if FLAG_OPTIONS.contains(&a) {
                flags.push(a.to_string());
                i += 1;
            } else if a.starts_with("afirma://") {
                free.push(a.to_string());
                i += 1;
            } else {
                return Err(fmt(messages::UNKNOWN_PARAM, &[a]));
            }
        }
        Ok(Self {
            values,
            flags,
            free,
        })
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (out, ok) = match run(&raw) {
        Ok(o) => (o, true),
        Err(e) => (e, false),
    };
    if !out.is_empty() {
        println!("{out}");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(255)
    }
}

fn run(raw: &[String]) -> Result<String, String> {
    let Some(cmd_name) = raw.first() else {
        return Err(messages::HELP_GENERAL.trim_end().to_string());
    };
    if cmd_name == "--version" {
        return Ok(format!("autofirma {}", env!("CARGO_PKG_VERSION")));
    }
    let Some(cmd) = Command::parse(cmd_name) else {
        return Err(format!(
            "{}\n{}",
            fmt(messages::UNKNOWN_COMMAND, &[cmd_name]),
            messages::HELP_GENERAL.trim_end()
        ));
    };
    let args = Args::parse(&raw[1..])
        .map_err(|e| format!("{e}\n{}", messages::help(cmd_name).trim_end()))?;
    if args.flag("-help") {
        return Ok(messages::help(cmd_name).trim_end().to_string());
    }
    if args.flag("-gui") || args.flag("-certgui") {
        return Err(messages::NO_GUI.to_string());
    }
    let with_help = |e: String| format!("{e}\n{}", messages::help(cmd_name).trim_end());
    match cmd {
        Command::Sign | Command::Cosign | Command::Countersign => {
            sign_command(cmd, &args, with_help)
        }
        Command::ListAliases => list_aliases(&args),
        Command::Verify => verify(&args),
        Command::BatchSign => batch_sign(&args, with_help),
        Command::Protocol => protocol(&args),
    }
}

fn store_kind(args: &Args) -> Result<StoreKind, String> {
    let store = args.get("-store").unwrap_or("auto");
    let lower = store.to_ascii_lowercase();
    let (name, lib) = match lower.split_once(':') {
        Some((n, _)) => (n.to_string(), Some(store[n.len() + 1..].to_string())),
        None => (lower.clone(), None),
    };
    let kind = match name.as_str() {
        "auto" => StoreKind::os_default(),
        "windows" => StoreKind::Windows,
        "mac" => StoreKind::Apple,
        "mozilla" => StoreKind::Mozilla,
        "dni" | "dnie" => StoreKind::Dnie,
        "pkcs12" => StoreKind::Pkcs12(PathBuf::from(lib.unwrap_or_default())),
        "pkcs11" => StoreKind::Pkcs11(PathBuf::from(lib.unwrap_or_default())),
        _ => return Err(fmt(messages::UNKNOWN_STORE, &[store])),
    };
    if let StoreKind::Pkcs12(p) | StoreKind::Pkcs11(p) = &kind {
        if !p.is_file() {
            return Err(fmt(messages::INPUT_NOT_FOUND, &[&p.display().to_string()]));
        }
    }
    Ok(kind)
}

fn open_store(args: &Args) -> Result<Box<dyn KeyStore>, String> {
    let kind = store_kind(args)?;
    let password = args.get("-password").map(str::to_string);
    let pw = move |_: &StoreKind| password.clone().or(Some(String::new()));
    system::open(&kind, &pw).map_err(|e| match (e, &kind) {
        (Error::KeystoreLocked, StoreKind::Pkcs12(_)) => messages::BAD_P12_PASSWORD.to_string(),
        (e, _) => format!(
            "{}: {e}",
            fmt(
                messages::STORE_UNAVAILABLE,
                &[args.get("-store").unwrap_or("auto")]
            )
        ),
    })
}

fn select_key(args: &Args, store: &dyn KeyStore) -> Result<KeyEntry, String> {
    match (args.get("-alias"), args.get("-filter")) {
        (Some(_), Some(_)) => Err(messages::ALIAS_FILTER_EXCLUSIVE.into()),
        (None, None) => Err(messages::NEED_ALIAS_OR_FILTER.into()),
        (Some(a), None) => store
            .entry(a)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| fmt(messages::ALIAS_NOT_FOUND, &[a])),
        (None, Some(f)) => {
            let filter = CertFilter::from_value(f);
            let mut m: Vec<KeyEntry> = store
                .entries()
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|e| filter.matches(e.certificate()))
                .collect();
            match m.len() {
                0 => Err(messages::NO_CERT_FOR_FILTER.into()),
                1 => Ok(m.remove(0)),
                _ => Err(messages::MANY_CERTS_FOR_FILTER.into()),
            }
        }
    }
}

fn parse_config(text: Option<&str>) -> ExtraParams {
    text.map(|t| Properties::parse(&t.replace("\\n", "\n")))
        .unwrap_or_default()
}

fn parse_algorithm(args: &Args) -> Result<SignatureAlgorithm, String> {
    SignatureAlgorithm::parse(args.get("-algorithm").unwrap_or("sha512")).map_err(|e| e.to_string())
}

fn resolve_format(cmd: Command, name: &str, data: &[u8]) -> Result<SignFormat, String> {
    if name.eq_ignore_ascii_case("auto") {
        return match cmd {
            Command::Sign => Ok(SignFormat::auto_for_data(data)),
            _ => SignFormat::detect_signature(data)
                .ok_or_else(|| fmt(messages::UNSUPPORTED_FORMAT, &[name])),
        };
    }
    SignFormat::parse(name).map_err(|_| fmt(messages::UNSUPPORTED_FORMAT, &[name]))
}

fn do_sign(
    cmd: Command,
    format: SignFormat,
    data: &[u8],
    entry: &KeyEntry,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>, String> {
    let key = entry.key.as_ref();
    match cmd {
        Command::Sign => ops::sign(format, data, key, algo, params),
        Command::Cosign => ops::cosign(format, data, None, key, algo, params),
        _ => ops::countersign(
            format,
            data,
            CounterSignTarget::from_param(params.get("target")),
            key,
            algo,
            params,
        ),
    }
    .map_err(|e| fmt(messages::SIGN_ERROR, &[&e.to_string()]))
}

fn sign_command(
    cmd: Command,
    args: &Args,
    with_help: impl Fn(String) -> String,
) -> Result<String, String> {
    let input = args
        .get("-i")
        .ok_or_else(|| with_help(messages::NO_INPUT.into()))?;
    let xml = args.flag("-xml");
    let output = args.get("-o");
    if output.is_none() && !xml {
        return Err(with_help(messages::NO_OUTPUT.into()));
    }
    let in_path = Path::new(input);
    if !in_path.exists() {
        return Err(fmt(messages::INPUT_NOT_FOUND, &[input]));
    }
    let store = open_store(args)?;
    let entry = select_key(args, store.as_ref())?;
    let algo = parse_algorithm(args)?;
    let params = parse_config(args.get("-config"));
    let format_name = args.get("-format").unwrap_or("auto");
    if in_path.is_dir() {
        let out_dir = PathBuf::from(output.ok_or_else(|| with_help(messages::NO_OUTPUT.into()))?);
        return sign_directory(
            cmd,
            in_path,
            &out_dir,
            args.flag("-r"),
            format_name,
            &entry,
            algo,
            &params,
        );
    }
    let data = std::fs::read(input).map_err(|_| fmt(messages::INPUT_NOT_FOUND, &[input]))?;
    let format = resolve_format(cmd, format_name, &data)?;
    let result = do_sign(cmd, format, &data, &entry, algo, &params)?;
    if let Some(o) = output {
        std::fs::write(o, &result).map_err(|_| fmt(messages::CANT_WRITE_OUTPUT, &[o]))?;
    }
    if xml {
        return Ok(format!(
            "<afirma><result>true</result><response><msg>{}</msg><sign>{}</sign></response></afirma>",
            messages::SUCCESS,
            b64::encode(&result)
        ));
    }
    Ok(messages::SUCCESS.to_string())
}

/// Massive operation over a directory, with the output naming of `DirectorySignatureHelper`.
#[allow(clippy::too_many_arguments)]
fn sign_directory(
    cmd: Command,
    dir: &Path,
    out_dir: &Path,
    recursive: bool,
    format_name: &str,
    entry: &KeyEntry,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<String, String> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            if p.is_dir() {
                if recursive {
                    stack.push(p);
                }
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    let infix = match cmd {
        Command::Sign => "signed",
        Command::Cosign => "cosign",
        _ => "countersign",
    };
    let mut log = Vec::new();
    let mut failures = 0;
    for f in files {
        let rel = f.strip_prefix(dir).unwrap_or(&f);
        let r = (|| -> Result<PathBuf, String> {
            let data = std::fs::read(&f).map_err(|e| e.to_string())?;
            let format = resolve_format(cmd, format_name, &data)?;
            let sig = do_sign(cmd, format, &data, entry, algo, params)?;
            let name = rel.file_name().unwrap().to_string_lossy();
            let out_name = match format {
                SignFormat::Pades => format!("{}.{infix}.pdf", name.trim_end_matches(".pdf")),
                f => format!("{name}.{infix}.{}", f.signed_extension()),
            };
            let target = out_dir
                .join(rel.parent().unwrap_or(Path::new("")))
                .join(out_name);
            std::fs::create_dir_all(target.parent().unwrap()).map_err(|e| e.to_string())?;
            std::fs::write(&target, sig).map_err(|e| e.to_string())?;
            Ok(target)
        })();
        match r {
            Ok(t) => log.push(format!("{} - OK - {}", rel.display(), t.display())),
            Err(e) => {
                failures += 1;
                log.push(format!("{} - KO - {e}", rel.display()));
            }
        }
    }
    let text = log.join("\n");
    let _ = std::fs::write(out_dir.join("result.log"), format!("{text}\n"));
    if failures > 0 {
        Err(text)
    } else {
        Ok(format!("{text}\n{}", messages::SUCCESS))
    }
}

fn list_aliases(args: &Args) -> Result<String, String> {
    let store = open_store(args)?;
    let entries = store.entries().map_err(|e| e.to_string())?;
    if args.flag("-xml") {
        let aliases: String = entries
            .iter()
            .map(|e| format!("<alias>{}</alias>", e.alias))
            .collect();
        return Ok(format!(
            "<afirma><result>ok</result><response>{aliases}</response></afirma>"
        ));
    }
    let mut s: String = entries.iter().map(|e| format!("{}\n", e.alias)).collect();
    // The original prints an empty line after the list.
    if s.ends_with('\n') {
        s.pop();
    }
    Ok(format!("{s}\n"))
}

fn verify(args: &Args) -> Result<String, String> {
    let input = args.get("-i").ok_or(messages::NO_INPUT)?;
    let data = std::fs::read(input).map_err(|_| fmt(messages::INPUT_NOT_FOUND, &[input]))?;
    let report = afirma_signers::verify::verify(&data, None).map_err(|e| match e {
        Error::InvalidSignature(m) => m,
        other => other.to_string(),
    })?;
    if report.is_valid() {
        if report.incomplete {
            return Ok(format!(
                "{}\nFirma valida",
                afirma_signers::verify::MSG_INCOMPLETE
            ));
        }
        return Ok("Firma valida".to_string());
    }
    let reason = report
        .signers
        .iter()
        .find_map(|s| match &s.validity {
            afirma_signers::verify::Validity::Invalid(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_default();
    Err(format!("Firma no valida: {reason}"))
}

fn batch_sign(args: &Args, with_help: impl Fn(String) -> String) -> Result<String, String> {
    let input = args
        .get("-i")
        .ok_or_else(|| with_help(messages::NO_INPUT.into()))?;
    let (pre, post) = match (args.get("-preurl"), args.get("-posturl")) {
        (Some(a), Some(b)) => (a, b),
        _ => return Err(with_help(messages::NO_BATCH_URLS.into())),
    };
    for u in [pre, post] {
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err(fmt(messages::INVALID_URL, &[u, "protocolo no soportado"]));
        }
    }
    let raw = std::fs::read(input).map_err(|_| fmt(messages::INPUT_NOT_FOUND, &[input]))?;
    let text = String::from_utf8_lossy(&raw).trim().to_string();
    let definition = if text.starts_with('{') || text.starts_with('<') {
        raw.clone()
    } else {
        b64::decode(&text).map_err(|e| e.to_string())?
    };
    if definition.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err("Los lotes XML no estan soportados; use un lote JSON".into());
    }
    let store = open_store(args)?;
    let entry = select_key(args, store.as_ref())?;
    let result = afirma_batch::client::sign_batch(&definition, pre, post, entry.key.as_ref())
        .map_err(|e| fmt(messages::SIGN_ERROR, &[&e.to_string()]))?;
    if let Some(o) = args.get("-o") {
        std::fs::write(o, &result).map_err(|_| fmt(messages::CANT_WRITE_OUTPUT, &[o]))?;
    }
    if args.flag("-xml") {
        return Ok(format!(
            "<afirma><result>true</result><response><msg>{}</msg><sign>{}</sign></response></afirma>",
            messages::SUCCESS,
            b64::encode(result.as_bytes())
        ));
    }
    Ok(if args.get("-o").is_some() {
        messages::SUCCESS.to_string()
    } else {
        result
    })
}

/// Headless interaction for `protocol`: certificate from `-alias`/`-filter`/single entry,
/// files read from / written to the paths given in the request.
struct CliUi {
    alias: Option<String>,
    filter: Option<String>,
    output: Option<PathBuf>,
}

impl afirma_protocol::dispatcher::Interaction for CliUi {
    fn select_certificate(
        &self,
        entries: &[KeyEntry],
        _: bool,
    ) -> Result<KeyEntry, afirma_protocol::ProtocolError> {
        use afirma_protocol::{errors, ProtocolError};
        let pick = |v: Vec<&KeyEntry>| match v.len() {
            1 => Ok(v[0].clone()),
            0 => Err(ProtocolError::new(errors::NO_CERTS_SIGNING)),
            _ => Err(ProtocolError::with_detail(
                errors::CANCELLED,
                messages::MANY_CERTS_FOR_FILTER,
            )),
        };
        match (&self.alias, &self.filter) {
            (Some(a), _) => pick(entries.iter().filter(|e| &e.alias == a).collect()),
            (None, Some(f)) => {
                let filter = CertFilter::from_value(f);
                pick(
                    entries
                        .iter()
                        .filter(|e| filter.matches(e.certificate()))
                        .collect(),
                )
            }
            (None, None) => pick(entries.iter().collect()),
        }
    }

    fn load_files(
        &self,
        _: &afirma_protocol::dispatcher::FileRequest,
    ) -> Result<Vec<(String, Vec<u8>)>, afirma_protocol::ProtocolError> {
        Err(afirma_protocol::ProtocolError::new(
            afirma_protocol::errors::CANCELLED,
        ))
    }

    fn save_file(
        &self,
        req: &afirma_protocol::dispatcher::FileRequest,
        data: &[u8],
    ) -> Result<(), afirma_protocol::ProtocolError> {
        let path = self
            .output
            .clone()
            .or_else(|| req.filename.as_ref().map(PathBuf::from))
            .ok_or_else(|| {
                afirma_protocol::ProtocolError::new(afirma_protocol::errors::CANCELLED)
            })?;
        std::fs::write(path, data).map_err(|e| {
            afirma_protocol::ProtocolError::with_detail(
                afirma_protocol::errors::CANT_SAVE_FILE,
                e.to_string(),
            )
        })
    }
}

struct CliStores {
    kind: StoreKind,
    password: Option<String>,
}

impl afirma_protocol::dispatcher::KeyStoreProvider for CliStores {
    fn open(
        &self,
        name: Option<&str>,
        lib: Option<&str>,
    ) -> Result<Box<dyn KeyStore>, afirma_protocol::ProtocolError> {
        let kind = match name {
            Some(n) => StoreKind::parse(Some(n), lib)
                .map_err(|e| afirma_protocol::errors::from_core(&e))?,
            None => self.kind.clone(),
        };
        let pw = self.password.clone();
        system::open(&kind, &move |_| pw.clone().or(Some(String::new())))
            .map_err(|e| afirma_protocol::errors::from_core(&e))
    }
}

fn protocol(args: &Args) -> Result<String, String> {
    let url = args
        .free
        .first()
        .ok_or("Indique la URL afirma:// a procesar")?;
    let ui = Arc::new(CliUi {
        alias: args.get("-alias").map(str::to_string),
        filter: args.get("-filter").map(str::to_string),
        output: args.get("-o").map(PathBuf::from),
    });
    let stores = Arc::new(CliStores {
        kind: store_kind(args)?,
        password: args.get("-password").map(str::to_string),
    });
    let d = afirma_protocol::dispatcher::Dispatcher::new(ui, stores);
    let req = afirma_protocol::url::parse(url).map_err(|e| e.to_string())?;
    let channel = if req.get("stservlet").is_some() && req.get("id").is_some() {
        afirma_protocol::dispatcher::Channel::Servlet
    } else {
        afirma_protocol::dispatcher::Channel::Local
    };
    let version =
        afirma_protocol::ProtocolVersion::parse(req.get("v").or(req.get("ver")).unwrap_or("4"))
            .with_jvc(req.get("jvc").and_then(|j| j.parse().ok()).unwrap_or(4));
    let out = d.handle(url, channel, version);
    if out.starts_with("err-") || out.starts_with("SAF_") || out == "CANCEL" {
        Err(out)
    } else {
        Ok(out)
    }
}
