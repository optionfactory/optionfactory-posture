use crate::machines;
use crate::mail;
use crate::report::{Report, Status};
use crate::web;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::signal::unix::{SignalKind, signal};

/// A month of reports, even one an hour, fits, with room for a long queue coming back; past it the machine is misbehaving, and its
/// reports wait in its own queue.
const MOST_REPORTS: usize = 5_000;
/// A report has about twenty checks: the bound keeps a hostile machine from filling a daily summary, which gathers the
/// names of all the checks of a day.
const MOST_CHECKS: usize = 64;
/// Long enough for the review, whose longest margin is a week of silence.
const REPORT_RETENTION: SignedDuration = SignedDuration::from_hours(30 * 24);
/// Twelve months, the time between two audits.
const SUMMARY_RETENTION: SignedDuration = SignedDuration::from_hours(365 * 24);
/// The OptionFactory glyph in the colour of this service.
const FAVICON: &[u8] = include_bytes!("../branding/favicon.ico");

/// What is left of a day of reports after thirty days: the worst outcome of each check, without times or details.
#[derive(Serialize, Deserialize)]
pub struct Summary {
    pub date: Date,
    pub hostname: String,
    pub checks: BTreeMap<String, Status>,
}

/// Stores the reports POSTed by the workstations, one directory per machine, and summarizes them after thirty days;
/// besides them it serves its favicon and, with a login, the pages of the reports. It sits behind nginx.
/// The file given to `--config` of `collect`, `mail`, `review` and `pending`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// For the reverse proxy, which alone should reach it.
    #[serde(default = "Settings::listen")]
    listen: SocketAddr,
    /// The reverse proxy: only from it is the client address in `X-Forwarded-For` believed.
    trusted_proxy: Option<IpAddr>,
    /// One subdirectory of reports per machine.
    #[serde(default = "Settings::reports")]
    pub reports: PathBuf,
    /// The machines allowed to send, read again at every report.
    #[serde(default = "Settings::machines")]
    pub machines: PathBuf,
    /// One email per line, read again at every request: taking someone off revokes their session.
    #[serde(default = "Settings::admins")]
    pub admins: PathBuf,
    /// Without it the collector serves no pages.
    pub login: Option<oidc_login::Config>,
    /// Without it `mail` has nowhere to send; the collector itself does not read it.
    pub mail: Option<mail::Mail>,
}

impl Settings {
    pub fn read(config: &Path) -> Result<Settings, String> {
        let settings = std::fs::read_to_string(config).map_err(|e| format!("{}: {e}", config.display()))?;
        toml::from_str(&settings).map_err(|e| format!("{}: {e}", config.display()))
    }

    fn listen() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8090))
    }
    fn reports() -> PathBuf {
        PathBuf::from("/var/lib/optionfactory-posture/reports")
    }
    fn machines() -> PathBuf {
        PathBuf::from("/etc/optionfactory-posture/machines")
    }
    fn admins() -> PathBuf {
        PathBuf::from("/etc/optionfactory-posture/admins")
    }
}

pub fn collect(config: &Path) -> Result<(), String> {
    let Settings {
        listen,
        trusted_proxy: proxy,
        reports,
        machines,
        admins,
        login,
        mail: _,
    } = Settings::read(config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| format!("{listen}: {e}"))?;
        tokio::spawn(apply_retention_daily(reports.clone(), machines.clone()));
        let mut app = Router::new()
            .route("/reports", post(store))
            .route(
                "/favicon.ico",
                get(|| async {
                    (
                        [
                            (header::CONTENT_TYPE, "image/x-icon"),
                            (header::CACHE_CONTROL, "max-age=86400"),
                        ],
                        FAVICON,
                    )
                }),
            )
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state((reports.clone(), machines.clone()));
        if let Some(login) = login {
            app = app.merge(web::pages(reports, machines, admins, login)?);
        }
        let app = app.layer(middleware::from_fn_with_state(proxy, client));
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async {
                match signal(SignalKind::terminate()) {
                    Ok(mut terminate) => terminate.recv().await,
                    Err(_) => std::future::pending().await,
                };
            })
            .await
            .map_err(|e| e.to_string())
    })
}

/// Who made the request: the address the reverse proxy forwards (`X-Forwarded-For`, set by its `forwarded.conf`) when
/// the request comes from it, the address of the connection otherwise. For the logs of the pages; the reports log none.
#[derive(Clone, Copy)]
pub struct Client(pub IpAddr);

async fn client(
    State(proxy): State<Option<IpAddr>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    let forwarded = request.headers().get("X-Forwarded-For").and_then(|v| v.to_str().ok());
    let address = forwarded_for(peer.ip(), forwarded, proxy);
    request.extensions_mut().insert(Client(address));
    next.run(request).await
}

/// The proxy appends the address it saw: the last one in the list, the others came with the request.
fn forwarded_for(peer: IpAddr, forwarded: Option<&str>, proxy: Option<IpAddr>) -> IpAddr {
    forwarded
        .filter(|_| proxy == Some(peer))
        .and_then(|list| list.rsplit(',').next())
        .and_then(|last| last.trim().parse().ok())
        .unwrap_or(peer)
}

async fn store(State((reports, machines)): State<(PathBuf, PathBuf)>, headers: HeaderMap, body: Bytes) -> StatusCode {
    // read at every report, so that a machine added or taken off the list counts at once
    let machines = tokio::task::spawn_blocking(move || machines::read(&machines))
        .await
        .map_err(|e| e.to_string())
        .and_then(|read| read);
    let machines = match machines {
        Ok(machines) => machines,
        Err(e) => {
            eprintln!("optionfactory-posture: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    };
    // no address is logged: it would be the employee's home
    let authorization = headers.get("authorization").and_then(|value| value.to_str().ok());
    let Some(token_sha256) = machines::token_sha256(authorization) else {
        eprintln!("optionfactory-posture: report rejected: no token");
        return StatusCode::UNAUTHORIZED;
    };
    let Some(machine) = machines::approved(&machines, &token_sha256) else {
        // the agent keeps the report, so the history arrives once the machine is approved
        if let Ok(report) = serde_json::from_slice::<Report>(&body) {
            let recorded = tokio::task::spawn_blocking(move || {
                machines::record_pending(&reports, &token_sha256, &report.hostname, &report.machine_id)
            })
            .await;
            if let Ok(Ok(Some(hostname))) = recorded {
                eprintln!("optionfactory-posture: {hostname} is waiting for approval");
            }
        }
        return StatusCode::UNAUTHORIZED;
    };
    let (path, json, taken_at) = match destination(&reports, &machine.name, &body, Timestamp::now()) {
        Ok(accepted) => accepted,
        Err((status, reason)) => {
            eprintln!("optionfactory-posture: report from {} rejected: {reason}", machine.name);
            return status;
        }
    };
    let dir = path.parent().expect("reports go in the directory of their machine");
    let partial = dir.join(format!(".{}", path.file_name().unwrap_or_default().to_string_lossy()));
    let written = async {
        tokio::fs::create_dir_all(dir).await?;
        let mut entries = tokio::fs::read_dir(dir).await?;
        let mut count = 0;
        while entries.next_entry().await?.is_some() {
            count += 1;
        }
        if count >= MOST_REPORTS && !tokio::fs::try_exists(&path).await? {
            return Ok(StatusCode::INSUFFICIENT_STORAGE);
        }
        tokio::fs::write(&partial, &json).await?;
        // the time of arrival would tell when the machine was online: the file keeps only the time of the report
        let file = tokio::fs::OpenOptions::new().write(true).open(&partial).await?;
        file.into_std()
            .await
            .set_modified(SystemTime::try_from(taken_at).map_err(std::io::Error::other)?)?;
        tokio::fs::rename(&partial, &path).await?;
        Ok::<_, std::io::Error>(StatusCode::NO_CONTENT)
    };
    written.await.unwrap_or_else(|e| {
        eprintln!("optionfactory-posture: {}: {e}", path.display());
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// Where the report goes and what is written there: the body is parsed and written again, so only a report reaches the
/// disk, under a name the collector chose from its time. A bad report is the agent's fault, so 400 and the agent drops
/// it.
fn destination(
    reports: &Path,
    machine: &str,
    body: &[u8],
    now: Timestamp,
) -> Result<(PathBuf, Vec<u8>, Timestamp), (StatusCode, String)> {
    let mut report: Report = serde_json::from_slice(body).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if report.taken_at.duration_since(now) > SignedDuration::from_hours(1) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("taken in the future, at {}", report.taken_at),
        ));
    }
    // it would be summarized at once; the agent drops what is refused with 400, instead of sending it again
    if now.duration_since(report.taken_at) > REPORT_RETENTION {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("taken more than thirty days ago, at {}", report.taken_at),
        ));
    }
    let valid_name = |name: &str| {
        !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    if report.checks.len() > MOST_CHECKS || !report.checks.iter().all(|check| valid_name(&check.name)) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "{} checks, at most {MOST_CHECKS} named in [a-z0-9-]",
                report.checks.len()
            ),
        ));
    }
    // agents before 0.9.0 send the addresses the ports listen on: only the ports are kept
    report.listening_ports = report.ports();
    report.listening = None;
    let name = format!("{}.json", report.taken_at.strftime("%Y%m%dT%H%M%SZ"));
    let json = serde_json::to_vec(&report).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((reports.join(machine).join(name), json, report.taken_at))
}

/// Once a day: expired reports become summaries, expired summaries go, and so do the pending machines approved since or
/// silent for a month.
async fn apply_retention_daily(reports: PathBuf, machines: PathBuf) {
    let mut daily = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
    loop {
        daily.tick().await;
        let (reports, machines) = (reports.clone(), machines.clone());
        let retention = tokio::task::spawn_blocking(move || {
            summarize_expired(&reports, Timestamp::now());
            match machines::read(&machines) {
                Ok(machines) => machines::forget_pending(&reports, &machines),
                Err(e) => eprintln!("optionfactory-posture: retention: {e}"),
            }
        });
        if let Err(e) = retention.await {
            eprintln!("optionfactory-posture: retention: {e}");
        }
    }
}

/// Report names are their UTC time at a fixed width, summary names their date: the expired ones sort before the name of
/// the cutoff.
fn summarize_expired(reports: &Path, now: Timestamp) {
    let report_cutoff = format!("{}.json", (now - REPORT_RETENTION).strftime("%Y%m%dT%H%M%SZ"));
    let summary_cutoff = format!("{}.json", (now - SUMMARY_RETENTION).strftime("%Y%m%d"));
    let dirs = match std::fs::read_dir(reports) {
        Ok(dirs) => dirs,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!("optionfactory-posture: retention: {}: {e}", reports.display());
            return;
        }
    };
    // the pending machines, in .pending, are not machines yet
    let machine_dirs = dirs
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .filter(|path| path.is_dir());
    for dir in machine_dirs {
        if let Err(e) = summarize_machine(&dir, &report_cutoff, &summary_cutoff) {
            eprintln!("optionfactory-posture: retention: {}: {e}", dir.display());
        }
    }
}

fn summarize_machine(dir: &Path, report_cutoff: &str, summary_cutoff: &str) -> std::io::Result<()> {
    let mut expired_by_day: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for entry in std::fs::read_dir(dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // a partial write left by a crash expires like the report it was
        let name = name.trim_start_matches('.');
        if let Some(day) = name
            .get(..8)
            .filter(|_| name.ends_with(".json") && name < report_cutoff)
        {
            expired_by_day.entry(day.to_string()).or_default().push(entry.path());
        }
    }

    let summaries = dir.join("daily");
    for (day, mut paths) in expired_by_day {
        paths.sort();
        let path = summaries.join(format!("{day}.json"));
        let mut summary: Option<Summary> = std::fs::read(&path)
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok());
        let reports = paths
            .iter()
            .filter_map(|path| std::fs::read(path).ok())
            .filter_map(|json| serde_json::from_slice::<Report>(&json).ok());
        for report in reports {
            let summary = summary.get_or_insert_with(|| Summary {
                date: report.taken_at.to_zoned_datetime(TimeZone::UTC).date(),
                hostname: String::new(),
                checks: BTreeMap::new(),
            });
            summary.hostname = report.hostname;
            for check in report.checks {
                // the reports were checked when stored, but not by an older collector
                if summary.checks.len() >= MOST_CHECKS && !summary.checks.contains_key(&check.name) {
                    continue;
                }
                let worst = match (summary.checks.get(&check.name), check.status) {
                    (Some(Status::Fail), _) | (_, Status::Fail) => Status::Fail,
                    (Some(Status::Unknown), _) | (_, Status::Unknown) => Status::Unknown,
                    _ => Status::Pass,
                };
                summary.checks.insert(check.name, worst);
            }
        }
        if let Some(summary) = summary {
            std::fs::create_dir_all(&summaries)?;
            let partial = summaries.join(format!(".{day}.json"));
            std::fs::write(&partial, serde_json::to_vec(&summary)?)?;
            std::fs::rename(&partial, &path)?;
        }
        for path in paths {
            std::fs::remove_file(path)?;
        }
    }

    let entries = match std::fs::read_dir(&summaries) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && name.trim_start_matches('.') < summary_cutoff {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Check;

    #[test]
    fn the_settings_of_the_readme_are_read_and_a_misspelled_key_is_refused() {
        let readme = include_str!("../README.md");
        let example = readme
            .split("```toml\n")
            .nth(1)
            .and_then(|rest| rest.split("```").next())
            .unwrap();
        let settings: Settings = toml::from_str(example).unwrap();
        assert_eq!(settings.trusted_proxy, Some("172.18.0.10".parse().unwrap()));
        assert_eq!(settings.admins, PathBuf::from("/etc/optionfactory-posture/admins"));
        assert!(settings.login.as_ref().is_some_and(|login| login.validate().is_ok()));
        assert!(settings.mail.is_some_and(|mail| mail.port == 587));
        assert!(toml::from_str::<Settings>("lsten = \"127.0.0.1:8090\"").is_err());
    }

    #[test]
    fn the_forwarded_address_counts_only_when_the_proxy_sends_it() {
        let proxy: IpAddr = "172.18.0.10".parse().unwrap();
        let elsewhere: IpAddr = "172.18.0.13".parse().unwrap();
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(forwarded_for(proxy, Some("203.0.113.7"), Some(proxy)), client);
        assert_eq!(forwarded_for(proxy, Some("10.0.0.1, 203.0.113.7"), Some(proxy)), client);
        assert_eq!(forwarded_for(elsewhere, Some("203.0.113.7"), Some(proxy)), elsewhere);
        assert_eq!(forwarded_for(proxy, Some("203.0.113.7"), None), proxy);
        assert_eq!(forwarded_for(proxy, None, Some(proxy)), proxy);
    }

    fn report(at: &str, firewall: Status) -> Vec<u8> {
        serde_json::to_vec(&Report {
            agent: "posture test".to_string(),
            taken_at: at.parse().unwrap(),
            hostname: "kup".to_string(),
            machine_id: String::new(),
            os: Default::default(),
            kernel: String::new(),
            chassis_type: None,
            hardware: Default::default(),
            listening: None,
            listening_ports: None,
            checks: vec![Check::new("firewall", firewall, "inactive")],
        })
        .unwrap()
    }

    #[test]
    fn only_a_report_is_stored_under_its_machine_and_time() {
        let now: Timestamp = "2026-10-26T12:30:00Z".parse().unwrap();
        let stored = |body: &[u8]| {
            destination(Path::new("/reports"), "kup", body, now)
                .map(|(path, _, _)| path)
                .map_err(|(status, _)| status)
        };

        assert_eq!(
            stored(&report("2026-10-26T12:00:00Z", Status::Pass)),
            Ok(PathBuf::from("/reports/kup/20261026T120000Z.json"))
        );
        assert_eq!(stored(b"{\"not\": \"a report\"}"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(
            stored(&report("2026-10-27T12:00:00Z", Status::Pass)),
            Err(StatusCode::BAD_REQUEST)
        );
        // past the retention, and with a check name that is not one
        assert_eq!(
            stored(&report("2026-09-20T12:00:00Z", Status::Pass)),
            Err(StatusCode::BAD_REQUEST)
        );
        // an older agent's listening addresses are not stored, only the ports
        let with_addresses = String::from_utf8(report("2026-10-26T12:00:00Z", Status::Pass))
            .unwrap()
            .replace(
                "\"listening\":null",
                "\"listening\":[{\"address\":\"192.168.1.5\",\"port\":22}]",
            );
        let (_, json, _) = destination(Path::new("/reports"), "kup", with_addresses.as_bytes(), now).unwrap();
        let json = String::from_utf8(json).unwrap();
        assert!(!json.contains("192.168") && json.contains("\"port\":22"));
        let renamed = String::from_utf8(report("2026-10-26T12:00:00Z", Status::Pass))
            .unwrap()
            .replace("\"firewall\"", "\"<b>firewall</b>\"");
        assert_eq!(stored(renamed.as_bytes()), Err(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn after_thirty_days_a_day_of_reports_becomes_its_worst_outcomes_and_after_a_year_nothing() {
        let reports = std::env::temp_dir().join(format!("optionfactory-posture-test-{}", std::process::id()));
        let machine = reports.join("kup");
        std::fs::create_dir_all(machine.join("daily")).unwrap();
        let files = [
            ("20260915T080000Z.json", report("2026-09-15T08:00:00Z", Status::Fail)),
            ("20260915T150000Z.json", report("2026-09-15T15:00:00Z", Status::Pass)),
            (".20260915T160000Z.json", b"{\"partial".to_vec()),
            ("20261020T120000Z.json", report("2026-10-20T12:00:00Z", Status::Pass)),
            ("daily/20251020.json", b"{}".to_vec()),
        ];
        for (name, content) in files {
            std::fs::write(machine.join(name), content).unwrap();
        }

        summarize_expired(&reports, "2026-10-26T12:30:00Z".parse().unwrap());

        let names = |dir: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let left = names(&machine);
        let summaries = names(&machine.join("daily"));
        let summary = std::fs::read_to_string(machine.join("daily/20260915.json")).unwrap();
        std::fs::remove_dir_all(&reports).unwrap();
        assert_eq!(left, ["20261020T120000Z.json", "daily"]);
        assert_eq!(summaries, ["20260915.json"]);
        assert_eq!(
            summary,
            r#"{"date":"2026-09-15","hostname":"kup","checks":{"firewall":"fail"}}"#
        );
    }
}
