use anyhow::Result;
use clap::Parser;
use klab::{app, cli::Cli};
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_filter = if cli.verbose {
        "klab=debug"
    } else {
        "klab=info"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    app::run(cli)
}
