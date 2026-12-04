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
use std::path::PathBuf;
use std::process::ExitCode;

/// Security posture of the developer workstations: each machine reports its own state, the instance collects and
/// reviews the reports.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Runs the checks on this machine, queues the report and sends every queued report to the collector.
    Report {
        /// URL the reports are POSTed to.
        #[arg(long, env = "POSTURE_COLLECTOR", required_unless_present = "print")]
        collector: Option<String>,
        /// Holds the token of this machine and the queue of the reports not sent yet.
        #[arg(long, env = "POSTURE_STATE", default_value = "/var/lib/optionfactory-posture")]
        state: PathBuf,
        /// Prints the report instead of queueing and sending it.
        #[arg(long)]
        print: bool,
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
    Id {
        #[arg(long, env = "POSTURE_STATE", default_value = "/var/lib/optionfactory-posture")]
        state: PathBuf,
    },
    /// Prints the machines waiting for approval, as entries for the list of machines.
    Pending {
        reports: PathBuf,
        #[arg(
            long,
            env = "POSTURE_MACHINES",
            default_value = "/etc/optionfactory-posture/machines"
        )]
        machines: PathBuf,
    },
    /// Mails the review to the admins and to each owner the reminder of their own machines, with the `[mail]` section of
    /// the settings of the collector; nothing when nothing needs attention.
    Mail {
        #[arg(long, default_value = "/etc/optionfactory-posture/collect.conf")]
        config: PathBuf,
    },
    /// Prints one line per machine of the list that needs attention, and one per machine waiting for approval.
    Review {
        /// Directory with one subdirectory of reports per machine.
        reports: PathBuf,
        #[arg(
            long,
            env = "POSTURE_MACHINES",
            default_value = "/etc/optionfactory-posture/machines"
        )]
        machines: PathBuf,
        /// The reminder of one owner: only their machines, with what to do, without the pending ones.
        #[arg(long)]
        owner: Option<String>,
        /// Prints an HTML mail body instead, or nothing when nothing needs attention.
        #[arg(long)]
        html: bool,
        /// Public address of the pages, linked from the HTML.
        #[arg(long, requires = "html")]
        pages_url: Option<String>,
    },
}

fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Report {
            collector,
            state,
            print,
        } => {
            let report = report::Report::take();
            match collector {
                Some(collector) if !print => delivery::queue_and_send(report, &state, &collector),
                _ => serde_json::to_string_pretty(&report)
                    .map(|json| println!("{json}"))
                    .map_err(|e| e.to_string()),
            }
        }
        Command::Status => status::status(),
        Command::Collect { config } => collect::collect(&config),
        Command::Mail { config } => mail::send(&config),
        Command::Review {
            reports,
            machines,
            owner,
            html,
            pages_url,
        } => machines::read(&machines)
            .and_then(|machines| review::review(&reports, &machines, owner.as_deref(), html, pages_url.as_deref())),
        Command::Id { state } => machines::id(&state),
        Command::Pending { reports, machines } => {
            machines::read(&machines).and_then(|machines| machines::print_pending(&reports, &machines))
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("optionfactory-posture: {e}");
            ExitCode::FAILURE
        }
    }
}
