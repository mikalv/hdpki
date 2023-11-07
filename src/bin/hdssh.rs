use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use clap::{
    builder::styling::{AnsiColor, Color, Style, Styles},
    Args, Parser, Subcommand, ValueHint,
};

use hdssh::{
    encode_private_key, format_authorized_key, init_seed, last_mnemonic, master,
    Error as HdsshError,
};

#[derive(Parser)]
#[command(
    name = "hdssh",
    about = "Hierarchical deterministic SSH key utilities",
    version,
    styles = cli_styles()
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new master seed
    Master(MasterArgs),
    /// Derive an OpenSSH key from a stored master seed
    Derive(DeriveArgs),
}

#[derive(Args)]
struct MasterArgs {
    /// Optional output file for the encoded master seed (base64)
    #[arg(short = 'o', long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    output: Option<PathBuf>,
    /// Generate a BIP-39 mnemonic and print it to stdout
    #[arg(short = 'b', long)]
    bip39: bool,
    /// Overwrite existing files when writing seeds
    #[arg(short = 'f', long)]
    force: bool,
}

#[derive(Args)]
struct DeriveArgs {
    /// Path to the stored master seed
    #[arg(short = 'm', long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    master: PathBuf,
    /// Derivation path (m/ssh/...)
    #[arg(short = 'p', long)]
    path: String,
    /// Optional output file for the OpenSSH private key
    #[arg(short = 'o', long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    output: Option<PathBuf>,
    /// Optional output file for the authorized key line
    #[arg(
        short = 'A',
        long = "authorized-output",
        value_name = "FILE",
        value_hint = ValueHint::FilePath
    )]
    authorized_output: Option<PathBuf>,
    /// Append the public key line to stdout
    #[arg(short = 'a', long)]
    print_authorized: bool,
    /// Print the fingerprint to stdout (defaults to stderr when writing files)
    #[arg(short = 'F', long)]
    print_fingerprint: bool,
    /// Override the default comment appended to keys (defaults to the canonical path)
    #[arg(short = 'c', long)]
    comment: Option<String>,
    /// Overwrite existing files when writing derived material
    #[arg(short = 'f', long)]
    force: bool,
    /// Skip strict path validation and derive using the literal path string
    #[arg(short = 'r', long)]
    raw_path: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Master(args) => handle_master(args),
        Command::Derive(args) => handle_derive(args),
    }
}

fn handle_master(args: MasterArgs) -> Result<()> {
    let seed = init_seed(args.bip39)?;
    let mnemonic = last_mnemonic();
    let encoded = STANDARD.encode(&seed);

    if let Some(path) = args.output {
        write_secure_file(&path, &encoded, args.force, 0o600)?;
        println!(
            "stored {} bytes of master seed in {}",
            seed.len(),
            path.display()
        );
    } else {
        println!("{encoded}");
    }

    if let Some(mnemonic) = mnemonic {
        println!("mnemonic:\n{mnemonic}");
    }

    Ok(())
}

fn handle_derive(args: DeriveArgs) -> Result<()> {
    let seed = read_seed(&args.master)?;
    let master = master(&seed)?;
    let node = match master.derive(&args.path) {
        Ok(node) => node,
        Err(HdsshError::Path(err)) if args.raw_path => {
            eprintln!("warning: {err}");
            eprintln!(
                "warning: deriving using raw path {}; result may not follow hdssh conventions",
                args.path
            );
            master.derive_raw(&args.path)?
        }
        Err(err) => return Err(err.into()),
    };
    let material = node.ed25519()?;
    let comment = args.comment.unwrap_or_else(|| node.path().to_string());
    let private_key = encode_private_key(&material, &comment);
    let authorized_line = format_authorized_key(&material, Some(&comment));
    let fingerprint = node.fingerprint()?;

    match &args.output {
        Some(path) => {
            write_secure_file(path, &private_key, args.force, 0o600)?;
            eprintln!("wrote private key to {}", path.display());
        }
        None => {
            print!("{}", private_key);
        }
    }

    if let Some(path) = &args.authorized_output {
        write_secure_file(path, &authorized_line, args.force, 0o644)?;
        eprintln!("wrote authorized key to {}", path.display());
    }

    if args.print_authorized && args.authorized_output.is_none() {
        print!("{}", authorized_line);
    }

    if args.print_fingerprint || args.output.is_none() {
        println!("{fingerprint}");
    } else {
        eprintln!("fingerprint: {fingerprint}");
    }

    Ok(())
}

fn read_seed(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {path:?}"))?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .with_context(|| format!("reading {path:?}"))?;

    let filtered: String = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    if filtered.is_empty() {
        bail!("seed file {path:?} is empty");
    }

    STANDARD
        .decode(filtered.as_bytes())
        .or_else(|_| hex::decode(filtered.as_bytes()))
        .map_err(|_| anyhow!("failed to decode seed: expected base64 or hex data"))
}

fn write_secure_file(path: &Path, contents: &str, force: bool, mode: u32) -> Result<()> {
    if path.exists() && !force {
        bail!("refusing to overwrite existing file: {}", path.display());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("creating directory {parent:?}"))?;
        }
    }

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("opening {path:?} for writing"))?;
    file.write_all(contents.as_bytes())
        .with_context(|| format!("writing to {path:?}"))?;
    file.flush().with_context(|| format!("flushing {path:?}"))?;
    Ok(())
}

fn cli_styles() -> Styles {
    Styles::styled()
        .header(Style::new().bold())
        .usage(Style::new().bold())
        .literal(Style::new().bold())
        .error(
            Style::new()
                .bold()
                .fg_color(Some(Color::Ansi(AnsiColor::Red))),
        )
}
