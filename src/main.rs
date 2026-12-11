mod checks;
mod collect;
mod delivery;
mod machines;
mod mail;
mod report;
mod review;
mod status;
mod web;

use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Security posture of the developer workstations: each machine reports its own state, the instance collects and
/// reviews the reports.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Holds the token of this machine and the queue of the reports not sent yet.
const STATE: &str = "/var/lib/optionfactory-posture";

#[derive(Subcommand)]
enum Command {
    /// Runs the checks on this machine, queues the report and sends every queued report to the collector.
    Report {
        /// URL the reports are POSTed to.
        #[arg(long, env = "POSTURE_COLLECTOR")]
        collector: String,
    },
    /// Runs the checks on this machine now and prints them, for the person at it; nothing is queued, sent or saved.
    /// Needs root, as the checks do.
    Status,
    /// Stores the reports POSTed through nginx under the name of the machine whose token they carry, and summarizes them
    /// after thirty days.
    Collect {
        /// TOML: `listen`, `trusted_proxy`, `reports`, `machines` and, for the pages, a `[login]` section (README.md).
        #[arg(long, default_value = "/etc/optionfactory-posture/collect.conf")]
        config: PathBuf,
    },
    /// Prints this machine's name and the hash of its token, to compare with the pending machine before approving it.
    Id,
    /// Prints the machines waiting for approval, as entries for the list of machines.
    Pending {
        /// The settings of the collector, for `reports` and `machines`.
        #[arg(long, default_value = "/etc/optionfactory-posture/collect.conf")]
        config: PathBuf,
    },
    /// Mails the review to the admins and to each owner the reminder of their own machines, with the `[mail]` section of
    /// the settings of the collector; nothing when nothing needs attention.
    Mail {
        #[arg(long, default_value = "/etc/optionfactory-posture/collect.conf")]
        config: PathBuf,
    },
    /// Prints one line per machine of the list that needs attention, and one per machine waiting for approval.
    Review {
        /// The settings of the collector, for `reports` and `machines`.
        #[arg(long, default_value = "/etc/optionfactory-posture/collect.conf")]
        config: PathBuf,
        /// The reminder of one owner: only their machines, with what to do, without the pending ones.
        #[arg(long)]
        owner: Option<String>,
    },
}

fn main() -> ExitCode {
    // ring for every TLS connection of this binary, the reports and the exchange with Google at login: with the features
    // we take, ureq brings no crypto provider of its own, and a connection that finds none panics. rustls marks ring
    // deprecated only because it has no post-quantum key exchange
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let outcome = match Cli::parse().command {
        Command::Report { collector } => delivery::queue_and_send(report::Report::take(), Path::new(STATE), &collector),
        Command::Status => status::status(),
        Command::Collect { config } => collect::collect(&config),
        Command::Mail { config } => mail::send(&config),
        Command::Review { config, owner } => collect::Settings::read(&config).and_then(|settings| {
            machines::read(&settings.machines)
                .and_then(|machines| review::review(&settings.reports, &machines, owner.as_deref()))
        }),
        Command::Id => machines::id(Path::new(STATE)),
        Command::Pending { config } => collect::Settings::read(&config).and_then(|settings| {
            machines::read(&settings.machines)
                .and_then(|machines| machines::print_pending(&settings.reports, &machines))
        }),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("optionfactory-posture: {e}");
            ExitCode::FAILURE
        }
    }
}
