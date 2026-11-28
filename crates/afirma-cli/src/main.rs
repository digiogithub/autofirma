//! `autofirma` command line, compatible with the CLI of the original `autofirma.jar`.

mod messages;

use afirma_core::{b64, ExtraParams, Properties, SignatureAlgorithm};
use afirma_keystore::{pkcs12::Pkcs12Store, KeyEntry, KeyStore};
use afirma_signers::{format as fmtops, CounterSignTarget, SignFormat};
use messages::fmt;
use std::collections::HashMap;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Sign,
    Cosign,
    Countersign,
    ListAliases,
    Verify,
    BatchSign,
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
            _ => return None,
        })
    }
}

const VALUE_OPTIONS: &[&str] = &[
    "-i", "-o", "-algorithm", "-format", "-config", "-store", "-password", "-alias", "-filter",
    "-operation", "-preurl", "-posturl", "-hformat", "-halgorithm",
];
const FLAG_OPTIONS: &[&str] = &["-gui", "-certgui", "-xml", "-help", "-r"];

struct Args {
    values: HashMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Self, String> {
        let mut values = HashMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let a = raw[i].as_str();
            if VALUE_OPTIONS.contains(&a) {
                let v = raw.get(i + 1).ok_or_else(|| fmt(messages::UNKNOWN_PARAM, &[a]))?;
                if values.insert(a.to_string(), v.clone()).is_some() {
                    return Err(fmt(messages::DUPLICATED_PARAM, &[a]));
                }
                i += 2;
            } else if FLAG_OPTIONS.contains(&a) {
                flags.push(a.to_string());
                i += 1;
            } else {
                return Err(fmt(messages::UNKNOWN_PARAM, &[a]));
            }
        }
        Ok(Self { values, flags })
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

/// Error printed to stderr, exit code -1.
struct CliError(String);

impl<T: Into<String>> From<T> for CliError {
    fn from(s: T) -> Self {
        CliError(s.into())
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match run(&raw) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::SUCCESS
        }
        Err(CliError(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(255)
        }
    }
}

fn run(raw: &[String]) -> Result<String, CliError> {
    let Some(cmd_name) = raw.first() else {
        return Ok(messages::GENERAL_HELP.to_string());
    };
    if cmd_name == "-help" {
        return Ok(messages::GENERAL_HELP.to_string());
    }
    let Some(cmd) = Command::parse(cmd_name) else {
        return Err(format!(
            "{}\n{}",
            fmt(messages::UNKNOWN_COMMAND, &[cmd_name]),
            messages::GENERAL_HELP
        )
        .into());
    };
    let args = Args::parse(&raw[1..])?;
    if args.flag("-help") {
        return Ok(fmt(messages::SIGN_HELP, &[cmd_name]));
    }
    match cmd {
        Command::Sign | Command::Cosign | Command::Countersign => sign_command(cmd, &args),
        Command::ListAliases => list_aliases(&args),
        Command::Verify => verify(&args),
        Command::BatchSign => Err(fmt(messages::UNSUPPORTED_COMMAND, &[cmd_name]).into()),
    }
}

fn open_store(args: &Args) -> Result<Box<dyn KeyStore>, CliError> {
    let store = args.get("-store").unwrap_or("auto");
    let password = args.get("-password").unwrap_or("");
    let lower = store.to_ascii_lowercase();
    if let Some(path) = lower.strip_prefix("pkcs12:").map(|_| &store[7..]) {
        let s = Pkcs12Store::open(path, password)
            .map_err(|e| format!("{} {e}", messages::CANT_OPEN_STORE))?;
        return Ok(Box::new(s));
    }
    match lower.as_str() {
        "auto" | "windows" | "mac" | "mozilla" | "dni" | "dnie" => {
            Err(fmt(messages::STORE_UNAVAILABLE, &[store]).into())
        }
        _ if lower.starts_with("pkcs11:") => Err(fmt(messages::STORE_UNAVAILABLE, &[store]).into()),
        _ => Err(fmt(messages::UNKNOWN_STORE, &[store]).into()),
    }
}

fn select_key(args: &Args, store: &dyn KeyStore) -> Result<KeyEntry, CliError> {
    let alias = args.get("-alias");
    let filter = args.get("-filter");
    match (alias, filter) {
        (Some(_), Some(_)) => Err(messages::ALIAS_FILTER_EXCLUSIVE.into()),
        (None, None) => Err(messages::NEED_ALIAS_OR_FILTER.into()),
        (Some(a), None) => store
            .entry(a)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| fmt(messages::ALIAS_NOT_FOUND, &[a]).into()),
        (None, Some(_f)) => {
            // Certificate filters arrive in milestone 2; until then a filter selects the
            // only entry of the store.
            let mut entries = store.entries().map_err(|e| e.to_string())?;
            match entries.len() {
                0 => Err(messages::NO_CERT_FOR_FILTER.into()),
                1 => Ok(entries.remove(0)),
                _ => Err(messages::MANY_CERTS_FOR_FILTER.into()),
            }
        }
    }
}

fn parse_config(text: Option<&str>) -> ExtraParams {
    match text {
        None => Properties::new(),
        Some(t) => Properties::parse(&t.replace("\\n", "\n")),
    }
}

fn parse_algorithm(args: &Args) -> Result<SignatureAlgorithm, CliError> {
    let a = args.get("-algorithm").unwrap_or("sha512");
    SignatureAlgorithm::parse(a).map_err(|e| e.to_string().into())
}

fn sign_command(cmd: Command, args: &Args) -> Result<String, CliError> {
    let input = args.get("-i").ok_or(messages::NO_INPUT)?;
    let data = std::fs::read(input).map_err(|_| fmt(messages::INPUT_NOT_FOUND, &[input]))?;
    let xml = args.flag("-xml");
    let output = args.get("-o");
    if output.is_none() && !xml {
        return Err(messages::NO_OUTPUT.into());
    }
    let store = open_store(args)?;
    let entry = select_key(args, store.as_ref())?;
    let algo = parse_algorithm(args)?;
    let params = parse_config(args.get("-config"));
    let format_name = args.get("-format").unwrap_or("auto");
    let format = if format_name.eq_ignore_ascii_case("auto") {
        match cmd {
            Command::Sign => SignFormat::auto_for_data(&data),
            _ => SignFormat::detect_signature(&data)
                .ok_or_else(|| fmt(messages::UNSUPPORTED_FORMAT, &[format_name]))?,
        }
    } else {
        SignFormat::parse(format_name).map_err(|_| fmt(messages::UNSUPPORTED_FORMAT, &[format_name]))?
    };
    let key = entry.key.as_ref();
    let result = match cmd {
        Command::Sign => fmtops::sign(format, &data, key, algo, &params),
        Command::Cosign => fmtops::cosign(format, &data, None, key, algo, &params),
        _ => {
            let target = CounterSignTarget::from_param(params.get("target"));
            fmtops::countersign(format, &data, target, key, algo, &params)
        }
    }
    .map_err(|e| fmt(messages::SIGN_ERROR, &[&e.to_string()]))?;
    if let Some(o) = output {
        std::fs::write(o, &result).map_err(|_| fmt(messages::CANT_WRITE_OUTPUT, &[o]))?;
    }
    if xml {
        return Ok(format!(
            "<afirma><result>true</result><response><msg>{}</msg><sign>{}</sign></response></afirma>",
            messages::SUCCESS.trim_end(),
            b64::encode(&result)
        ));
    }
    Ok(messages::SUCCESS.to_string())
}

fn list_aliases(args: &Args) -> Result<String, CliError> {
    let store = open_store(args)?;
    let entries = store.entries().map_err(|e| e.to_string())?;
    if args.flag("-xml") {
        let aliases: String = entries.iter().map(|e| format!("<alias>{}</alias>", e.alias)).collect();
        return Ok(format!("<afirma><result>ok</result><response>{aliases}</response></afirma>"));
    }
    Ok(entries.iter().map(|e| e.alias.clone()).collect::<Vec<_>>().join("\n"))
}

fn verify(args: &Args) -> Result<String, CliError> {
    let input = args.get("-i").ok_or(messages::NO_INPUT)?;
    let data = std::fs::read(input).map_err(|_| fmt(messages::INPUT_NOT_FOUND, &[input]))?;
    let report = afirma_signers::verify::verify(&data, None).map_err(|e| match e {
        afirma_core::Error::InvalidSignature(m) => CliError(m),
        other => CliError(other.to_string()),
    })?;
    if report.is_valid() {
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
    Err(format!("Firma no valida: {reason}").into())
}
