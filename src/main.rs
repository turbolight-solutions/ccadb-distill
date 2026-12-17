use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use ccadb_distill::fetch::{self, FetchOptions};
use ccadb_distill::http::HttpConfig;
use ccadb_distill::options::{ApiMode, Percent, RecordsMode};
use ccadb_distill::sources::Endpoints;
use ccadb_distill::{build, validate};

const DEFAULT_USER_AGENT: &str = concat!(
    "ccadb-distill/",
    env!("CARGO_PKG_VERSION"),
    " (+",
    env!("CARGO_PKG_REPOSITORY"),
    ")"
);

#[derive(Parser)]
#[command(version, about = "Join CCADB's public reports into one PEM-joined CSV")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Download every source into the raw directory
    Fetch(FetchArgs),
    /// Parse, check schemas, join and write the CSV (no network)
    Build(BuildArgs),
    /// Apply the publish gates against the previous release (no network)
    Validate(ValidateArgs),
    /// Fetch, build and validate, stopping at the first failure
    Run(RunArgs),
}

#[derive(Args)]
struct FetchArgs {
    #[arg(long, default_value = "raw")]
    raw_dir: PathBuf,
    /// When to query the AllCertificateRecords API (weekly = Mondays, UTC)
    #[arg(long, value_enum, default_value_t = ApiMode::Off)]
    api: ApiMode,
    /// Which source supplies the published records
    #[arg(long, value_enum, default_value_t = RecordsMode::Auto)]
    records: RecordsMode,
    #[arg(long, default_value = DEFAULT_USER_AGENT)]
    user_agent: String,
    /// Delete the raw directory's contents before downloading
    #[arg(long)]
    clean: bool,
    #[arg(long, hide = true)]
    reports_url: Option<String>,
    #[arg(long, hide = true)]
    api_url: Option<String>,
}

#[derive(Args)]
struct BuildArgs {
    #[arg(long, default_value = "raw")]
    raw_dir: PathBuf,
    #[arg(long, default_value = "out")]
    out: PathBuf,
    /// Directory holding the last published CSV, for EV carry-forward and the change summary
    #[arg(long)]
    previous: Option<PathBuf>,
}

#[derive(Args)]
struct ValidateArgs {
    #[arg(long, default_value = "out")]
    out: PathBuf,
    #[arg(long)]
    previous: Option<PathBuf>,
    /// Largest allowed drop in row count against the previous release
    #[arg(long, default_value = "2%")]
    max_shrink: Percent,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    fetch: FetchArgs,
    #[arg(long, default_value = "out")]
    out: PathBuf,
    #[arg(long)]
    previous: Option<PathBuf>,
    #[arg(long, default_value = "2%")]
    max_shrink: Percent,
}

impl FetchArgs {
    fn options(&self) -> FetchOptions {
        let defaults = Endpoints::default();
        FetchOptions {
            raw_dir: self.raw_dir.clone(),
            api: self.api,
            records: self.records,
            clean: self.clean,
            endpoints: Endpoints {
                reports: self.reports_url.clone().unwrap_or(defaults.reports),
                api: self.api_url.clone().unwrap_or(defaults.api),
            },
            http: HttpConfig::new(&self.user_agent),
        }
    }
}

async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Fetch(args) => {
            fetch::fetch(&args.options()).await?;
        }
        Command::Build(args) => {
            build::build(&args.raw_dir, &args.out, args.previous.as_deref())?;
        }
        Command::Validate(args) => {
            validate::validate(&args.out, args.previous.as_deref(), args.max_shrink)?;
        }
        Command::Run(args) => {
            fetch::fetch(&args.fetch.options()).await?;
            build::build(&args.fetch.raw_dir, &args.out, args.previous.as_deref())?;
            validate::validate(&args.out, args.previous.as_deref(), args.max_shrink)?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init()
        .ok();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "could not start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli.command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error:#}");
            ExitCode::FAILURE
        }
    }
}
