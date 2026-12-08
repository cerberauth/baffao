use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Baffao: OAuth 2.0 Backend For Frontend / Token-Mediating Backend (RFC 10017).
#[derive(Parser, Debug)]
#[command(name = "baffao-server", version, about)]
pub struct Cli {
    /// Configuration file (JSON). Values can be overridden with `BAFFAO__SECTION__KEY`
    /// environment variables.
    #[arg(short, long, env = "BAFFAO_CONFIG", default_value = "config/default.json", global = true)]
    pub config: PathBuf,

    /// Opt out of sending anonymous usage statistics and crash reports to help improve the tool.
    #[arg(long, global = true)]
    pub sqa_opt_out: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the server (default).
    Serve,
    /// Validate the configuration, discover the authorization server and exit.
    CheckConfig,
    /// Apply the storage schema migrations (PostgreSQL storage) and exit.
    Migrate,
    /// Probe a running server's `/healthz` endpoint (for container health checks).
    Healthcheck {
        /// URL to probe.
        #[arg(long, default_value = "http://127.0.0.1:3000/healthz")]
        url: String,
    },
}
