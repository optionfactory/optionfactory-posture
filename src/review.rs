use crate::machines::{self, Machine, Pending};
use crate::report::{Report, Status};
use crate::web::pages::{escape, for_how_long};
use crate::web::url_encode;
use jiff::{SignedDuration, Timestamp};
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::path::{Path, PathBuf};

/// Laptops off the VPN, on holiday or switched off keep their reports queued: a week of silence is the limit.
const LONGEST_SILENCE: SignedDuration = SignedDuration::from_hours(7 * 24);

/// How long a check may keep failing before it is reported.
fn grace(check: &str) -> SignedDuration {
    match check {
        // turned off for development
        "firewall" => SignedDuration::from_hours(2),
        // unattended-upgrades runs once a day
        "security-updates" | "baseline" => SignedDuration::from_hours(48),
        // offline, the kernel stops calling the clock synchronized after some hours
        "clock-sync" => SignedDuration::from_hours(24),
        _ => SignedDuration::from_hours(4),
    }
}

/// What needs attention about a machine. Displayed, the lines of the review and of the mails.
#[derive(Clone, Debug, PartialEq)]
pub enum Finding {
    /// A check not passing in the latest report since `since`; `Status::Unknown` when it could not run.
    Check {
        name: String,
        status: Status,
        since: Timestamp,
        detail: String,
    },
    /// No report since then: the newest one, or the day of the newest summary once the reports are gone.
    Silent {
        since: Timestamp,
    },
    Never,
    /// A report stamped more than an hour ahead: a clock that far ahead hides the reports that follow.
    Future {
        at: Timestamp,
    },
    Unreadable {
        path: PathBuf,
        error: String,
    },
}

/// One line each, in the terminal and in the text of the mails: what a machine sent cannot start a line of its own, nor
/// send the terminal escape sequences.
impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Finding::Check {
                name,
                status: Status::Unknown,
                since,
                detail,
            } => write!(f, "{} could not run since {since}: {}", line(name), line(detail)),
            Finding::Check {
                name, since, detail, ..
            } => write!(f, "{} failing since {since}: {}", line(name), line(detail)),
            Finding::Silent { since } => write!(f, "no report since {since}"),
            Finding::Never => write!(f, "never reported"),
            Finding::Future { at } => write!(f, "report from the future: {at}"),
            Finding::Unreadable { path, error } => {
                write!(f, "unreadable report {}: {}", path.display(), line(error))
            }
        }
    }
}

/// What a machine sent, as one line: control characters, and the line separators and the direction marks that would
/// move or hide the rest of the line, become spaces.
pub(crate) fn line(text: &str) -> String {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.chars().map(|c| if invisible(c) { ' ' } else { c }).collect()
}

impl Finding {
    /// What the owner of the machine can do about it.
    pub fn remedy(&self) -> Option<&'static str> {
        match self {
            Finding::Check {
                status: Status::Unknown,
                ..
            } => Some(COULD_NOT_RUN),
            Finding::Check { name, .. } => remedy(name),
            Finding::Silent { .. } | Finding::Never => {
                Some("switch the machine on and connect it to the network; if it is on, ask IT")
            }
            Finding::Future { .. } => Some("sudo timedatectl set-ntp true"),
            Finding::Unreadable { .. } => None,
        }
    }

    /// Whether the owner can act on it: an unreadable report is a matter for the admins.
    pub fn for_owner(&self) -> bool {
        !matches!(self, Finding::Unreadable { .. })
    }
}

/// What the owner of a machine can do about a check that could not run, whichever it is.
pub const COULD_NOT_RUN: &str = "the check could not run: ask IT";

/// What the owner of a machine can do about a failing check, in the words of the table of the checks in internal-infra
/// (`docs/posture.md`); what needs IT says so.
pub fn remedy(check: &str) -> Option<&'static str> {
    Some(match check {
        "disk-encryption" => "ask IT: the machine needs encrypting",
        "disk-recovery-keyslot" | "disk-tang" | "apparmor" => "ask IT",
        "os" => "upgrade the system, with IT",
        "reboot-pending" => "reboot",
        "security-updates" | "baseline" => "sudo apt update && sudo apt full-upgrade",
        "automatic-updates" | "journal" | "screen-lock" => "reinstall the baseline",
        "firewall" => "sudo ufw enable",
        "docker-ports" => "publish the container ports on 127.0.0.1 only",
        "sshd" => "undo your changes to /etc/ssh/sshd_config",
        "empty-passwords" => "sudo passwd <user>",
        "clock-sync" => "sudo timedatectl set-ntp true",
        "auto-login" => "turn off automatic login in the login settings",
        _ => return None,
    })
}

/// The reports of a machine are in `<reports>/<name>/`, the directory the collector chose from the token the report
/// carried: the machine cannot write under another one's name. The list tells whose machine it is, and which machines
/// should be reporting at all.
///
/// With `owner`, the reminder of that person. Nothing when nothing needs attention.
pub fn review(reports: &Path, machines: &[Machine], owner: Option<&str>) -> Result<(), String> {
    let mut review = Review::read(reports, machines, Timestamp::now())?;
    if let Some(owner) = owner {
        review = review.of_owner(owner);
    }
    if !review.is_empty() {
        print!("{}", review.text());
    }
    Ok(())
}

/// What needs attention: the machines with findings, and the machines waiting for approval. Read once, then narrowed
/// to each owner for their reminder.
pub struct Review<'a> {
    machines: &'a [Machine],
    attention: Vec<Attention<'a>>,
    pending: Vec<(String, Pending, Timestamp)>,
    /// The person a reminder is for; `None` for the review of the admins.
    owner: Option<String>,
    now: Timestamp,
}

/// A machine with findings, with the time of its latest report and how many checks pass in it.
struct Attention<'a> {
    machine: &'a Machine,
    findings: Vec<Finding>,
    latest: Option<Timestamp>,
    passing: usize,
}

impl<'a> Review<'a> {
    pub fn read(reports: &Path, machines: &'a [Machine], now: Timestamp) -> Result<Review<'a>, String> {
        Ok(Review {
            machines,
            attention: machines
                .iter()
                .map(|machine| {
                    let Reviewed { reports, findings, .. } = reviewed(reports, machine, now);
                    let latest = reports.first();
                    Attention {
                        machine,
                        findings,
                        latest: latest.map(|latest| latest.taken_at),
                        passing: latest.map_or(0, |latest| {
                            latest
                                .checks
                                .iter()
                                .filter(|check| check.status == Status::Pass)
                                .count()
                        }),
                    }
                })
                .filter(|attention| !attention.findings.is_empty())
                .collect(),
            pending: machines::pending(reports, machines)?,
            owner: None,
            now,
        })
    }

    /// The reminder of `owner` (case does not matter): their machines only, without the pending machines and the
    /// unreadable reports, which only the admins can deal with.
    pub fn of_owner(&self, owner: &str) -> Review<'a> {
        Review {
            machines: self.machines,
            attention: self
                .attention
                .iter()
                .filter(|attention| attention.machine.owner.eq_ignore_ascii_case(owner))
                .map(|attention| Attention {
                    findings: attention
                        .findings
                        .iter()
                        .filter(|finding| finding.for_owner())
                        .cloned()
                        .collect(),
                    ..*attention
                })
                .filter(|attention| !attention.findings.is_empty())
                .collect(),
            pending: Vec::new(),
            owner: Some(owner.to_ascii_lowercase()),
            now: self.now,
        }
    }

    /// The owners of the machines needing attention, once each whatever the case of their address.
    pub fn owners(&self) -> Vec<String> {
        let mut owners: Vec<String> = self
            .attention
            .iter()
            .map(|attention| attention.machine.owner.to_ascii_lowercase())
            .collect();
        owners.sort();
        owners.dedup();
        owners
    }

    pub fn is_empty(&self) -> bool {
        self.attention.is_empty() && self.pending.is_empty()
    }

    /// The findings and the pending machines: what the subject of a mail counts.
    pub fn count(&self) -> usize {
        self.attention
            .iter()
            .map(|attention| attention.findings.len())
            .sum::<usize>()
            + self.pending.len()
    }

    /// One line per finding and per pending machine; in a reminder, what to do indented under each finding. For the
    /// admins, first how many machines fail each check.
    pub fn text(&self) -> String {
        let mut text = String::new();
        let by_check = match self.owner {
            Some(_) => Vec::new(),
            None => self.by_check(),
        };
        if !by_check.is_empty() {
            text.push_str("By check:\n");
            for (name, machines) in &by_check {
                let unit = if *machines == 1 { "machine" } else { "machines" };
                let _ = writeln!(text, "  {name}: {machines} {unit}");
            }
            text.push_str("\nBy machine:\n");
        }
        for Attention { machine, findings, .. } in &self.attention {
            for finding in findings {
                match &self.owner {
                    Some(_) => {
                        let _ = writeln!(text, "{}: {finding}", machine.name);
                        if let Some(remedy) = finding.remedy() {
                            let _ = writeln!(text, "  to do: {remedy}");
                        }
                    }
                    None => {
                        let _ = writeln!(text, "{} ({}): {finding}", machine.name, machine.owner);
                    }
                }
            }
        }
        for (hash, pending, _) in &self.pending {
            let _ = writeln!(
                text,
                "{}: waiting for approval since {}, token {}",
                pending.hostname,
                pending.first_seen,
                &hash[..8]
            );
        }
        text
    }

    /// The page of the owner of a reminder, or the pages themselves for the admins.
    pub fn link(&self, pages_url: &str) -> String {
        let url = pages_url.trim_end_matches('/');
        match &self.owner {
            Some(owner) => format!("{url}/people/{}", url_encode(owner)),
            None => url.to_string(),
        }
    }
}

const FONT: &str = "Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const MONO: &str = "'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono','Noto Sans Mono',\
                    'Ubuntu Mono','Liberation Mono',monospace";
const EYEBROW: &str = "font-size:12px;line-height:16px;font-weight:600;letter-spacing:0.12em;text-transform:uppercase;";
const DARK: &str = "#13181C";
const CARD: &str = "#FBFBFB";
const DIVIDER: &str = "#C9CDD1";
const SECONDARY: &str = "#4A5258";
const MUTED: &str = "#6B7278";
const BLUE: &str = "#1E56D9";
const BLUE_TEXT: &str = "#1A47B0";
const ORANGE: &str = "#C2441A";
/// The grey of the mark of the pages, `branding/favicon.ico`.
const MARK: &str = "#91979E";

impl Review<'_> {
    /// The headline of a mail.
    pub fn headline(&self) -> String {
        match (&self.owner, self.attention.as_slice()) {
            (Some(_), []) => "Your machines are in order".to_string(),
            (Some(_), [one]) => {
                let checks = one
                    .findings
                    .iter()
                    .filter(|finding| matches!(finding, Finding::Check { .. }))
                    .count();
                match (checks == one.findings.len(), checks) {
                    (true, 1) => format!("{} has 1 check to fix", one.machine.name),
                    (true, n) => format!("{} has {n} checks to fix", one.machine.name),
                    (false, _) => format!("{} needs attention", one.machine.name),
                }
            }
            (Some(owner), attention) => {
                let theirs = self
                    .machines
                    .iter()
                    .filter(|machine| machine.owner.eq_ignore_ascii_case(owner))
                    .count();
                match (attention.len(), theirs) {
                    (2, 2) => "Both your machines need attention".to_string(),
                    (n, all) if n == all => format!("All {n} of your machines need attention"),
                    (n, all) => format!("{n} of your {all} machines need attention"),
                }
            }
            (None, []) => "No machine needs attention".to_string(),
            (None, [_]) => format!("1 of {} machines needs attention", self.machines.len()),
            (None, attention) => format!("{} of {} machines need attention", attention.len(), self.machines.len()),
        }
    }

    /// Machines with checks not passing, machines without a report for a week, machines waiting for approval: the
    /// numbers of the review.
    fn numbers(&self) -> [(usize, &'static str); 3] {
        let with = |found: fn(&Finding) -> bool| {
            self.attention
                .iter()
                .filter(|attention| attention.findings.iter().any(found))
                .count()
        };
        [
            (
                with(|finding| matches!(finding, Finding::Check { .. })),
                "with checks not passing",
            ),
            (
                with(|finding| matches!(finding, Finding::Silent { .. } | Finding::Never)),
                "with no report for a week",
            ),
            (self.pending.len(), "waiting for approval"),
        ]
    }

    /// The first line of the text of a mail: the headline with the numbers the HTML shows under it.
    pub fn summary(&self) -> String {
        match (&self.owner, self.attention.as_slice()) {
            (Some(_), [one]) => format!("{}; {} checks pass.", self.headline(), one.passing),
            (Some(_), _) => format!("{}.", self.headline()),
            (None, _) => {
                let numbers: Vec<String> = self
                    .numbers()
                    .iter()
                    .map(|(count, label)| format!("{count} {label}"))
                    .collect();
                format!("{}: {}.", self.headline(), numbers.join(", "))
            }
        }
    }

    /// The failing checks, each with how many machines fail it: most machines first, then by name.
    fn by_check(&self) -> Vec<(String, usize)> {
        let mut machines: BTreeMap<String, usize> = BTreeMap::new();
        for finding in self.attention.iter().flat_map(|attention| &attention.findings) {
            if let Finding::Check { name, .. } = finding {
                *machines.entry(line(name)).or_default() += 1;
            }
        }
        let mut by_check: Vec<(String, usize)> = machines.into_iter().collect();
        // stable: ties keep the order of the names
        by_check.sort_by_key(|(_, machines)| std::cmp::Reverse(*machines));
        by_check
    }

    /// Tables and inline styles: mail clients drop stylesheets, flex and grid, and do not load fonts. No images, nothing
    /// loaded from elsewhere: the mark is typed.
    pub fn html(&self, pages_url: Option<&str>) -> String {
        let (pending, owner, now) = (&self.pending, self.owner.as_deref(), self.now);
        let pages_url = pages_url.map(|url| escape(url.trim_end_matches('/')));
        let machine_link = |name: &str| {
            let name = escape(name);
            match &pages_url {
                Some(url) => format!(
                    "<a href=\"{url}/machines/{name}\" style=\"color:{BLUE_TEXT};text-decoration:none;\">{name}</a>"
                ),
                None => name,
            }
        };
        let since = |finding: &Finding| match finding {
            Finding::Check { since, .. } | Finding::Silent { since } => for_how_long(*since, now),
            _ => String::new(),
        };
        let date = now.strftime("%-d %B %Y");
        let (eyebrow, dateline) = match (owner, self.attention.len()) {
            (Some(_), 1) => ("Your machine", date.to_string()),
            (Some(_), _) => ("Your machines", date.to_string()),
            (None, _) => ("Review for the admins", format!("daily review, {date}")),
        };
        let mut html = format!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <meta name=\"color-scheme\" content=\"light\"><title>Posture</title></head>\n\
             <body style=\"margin:0;padding:0;background:#E7E8EA;\">\n\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:#E7E8EA;\">\
             <tr><td align=\"center\" style=\"padding:24px 12px 32px;\">\n\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
             style=\"max-width:720px;font-family:{FONT};font-size:15px;line-height:1.5;color:{DARK};\">\n\
             <tr><td style=\"background:{DARK};color:#F4F3F4;padding:24px;border-radius:20px 20px 0 0;\">\n\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td valign=\"middle\">\
             <div style=\"font-size:18px;line-height:24px;font-weight:600;color:#F4F3F4;white-space:nowrap;\">\
             <span style=\"font-family:{MONO};font-size:16px;color:{MARK};vertical-align:1px;padding-right:8px;\">{{}}</span>\
             Posture</div></td>\
             <td align=\"right\" valign=\"middle\" style=\"padding-left:12px;font-family:{MONO};font-size:13px;\
             color:#8A9096;\">{dateline}</td></tr></table>\n\
             <div style=\"margin-top:24px;{EYEBROW}color:#FF6835;\">{eyebrow}</div>\n\
             <div style=\"margin-top:8px;font-size:26px;line-height:1.2;font-weight:600;color:#F4F3F4;\">{}</div>\n",
            escape(&self.headline())
        );
        match (owner, self.attention.as_slice()) {
            // the reminder of one machine: what to fix against what passes
            (Some(_), [one]) => {
                let fix = one.findings.len();
                let share = (fix * 100 / (fix + one.passing).max(1)).clamp(8, 100);
                let passing = match one.passing {
                    0 => String::new(),
                    _ => format!(
                        "<td width=\"4\" style=\"width:4px;\"></td><td width=\"{}%\" style=\"height:10px;\
                         background:{BLUE};border-radius:999px;font-size:0;line-height:0;\">&nbsp;</td>",
                        100 - share
                    ),
                };
                let _ = write!(
                    html,
                    "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     style=\"margin-top:24px;\"><tr><td width=\"{share}%\" style=\"height:10px;background:#FF6835;\
                     border-radius:999px;font-size:0;line-height:0;\">&nbsp;</td>{passing}</tr></table>\n\
                     <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     style=\"margin-top:8px;font-size:13px;\"><tr><td style=\"color:#FF6835;\">{fix} to fix</td>\
                     <td align=\"right\" style=\"color:#B8BEC4;\">{} passing</td></tr></table>\n",
                    one.passing
                );
            }
            (Some(_), _) => {}
            (None, _) => {
                html.push_str(
                    "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     style=\"margin-top:24px;\"><tr>",
                );
                for (i, (count, label)) in self.numbers().into_iter().enumerate() {
                    let rule = if count > 0 && i < 2 { "#FF6835" } else { "#7FA2F0" };
                    let gap = if i > 0 { "padding-left:16px;" } else { "" };
                    let _ = write!(
                        html,
                        "<td width=\"33%\" valign=\"top\" style=\"{gap}\"><div style=\"border-top:2px solid {rule};\
                         padding-top:12px;font-size:26px;line-height:1.2;color:#F4F3F4;\">{count}</div>\
                         <div style=\"margin-top:4px;font-size:13px;color:#B8BEC4;\">{label}</div></td>"
                    );
                }
                html.push_str("</tr></table>\n");
            }
        }
        let _ = writeln!(
            html,
            "</td></tr>\n<tr><td style=\"background:{CARD};padding:8px 24px 24px;border-radius:0 0 20px 20px;\">"
        );
        // the chip of a check in the review of the admins: its name, how long it has been failing, and the detail
        let chips = |attention: &Attention| -> Vec<(String, String, String)> {
            attention
                .findings
                .iter()
                .filter_map(|finding| match finding {
                    Finding::Check {
                        name, status, detail, ..
                    } => Some((
                        line(name),
                        match status {
                            Status::Unknown => format!("no run {}", short(since(finding))),
                            _ => short(since(finding)),
                        },
                        escape(&line(detail)),
                    )),
                    Finding::Silent { .. } | Finding::Never => None,
                    Finding::Future { at } => Some((
                        "clock ahead".to_string(),
                        String::new(),
                        format!("a report stamped {} UTC", at.strftime("%Y-%m-%d %H:%M")),
                    )),
                    Finding::Unreadable { path, error } => Some((
                        "unreadable report".to_string(),
                        String::new(),
                        format!("{}: {}", escape(&path.display().to_string()), escape(&line(error))),
                    )),
                })
                .collect()
        };
        let by_check = match owner {
            Some(_) => Vec::new(),
            None => self.by_check(),
        };
        // one column of chips across the whole mail, wide enough for the longest: 7.5px a character of 12px monospace,
        // the widest of the stack, plus padding, border and the gap to the detail
        let chip_column = self
            .attention
            .iter()
            .flat_map(&chips)
            .map(|(name, lasting, _)| name.chars().count() + 1 + lasting.chars().count())
            .chain(by_check.iter().map(|(name, _)| name.chars().count()))
            .max()
            .map_or(0, |chars| chars * 15 / 2 + 19 + 12);
        // two inline blocks rather than two cells, without the media queries that some mail clients drop: the detail
        // takes what the chip leaves of the row while that is 200px or more, and the whole row under the chip below
        // that. Its width goes from hugely negative to hugely positive at that point, held between the two bounds.
        let beside = format!(
            "min-width:calc(100% - {}px);max-width:100%;width:calc(({}px - 100%) * 1000);",
            chip_column + 1,
            chip_column + 200
        );
        let chip = |name: &str, lasting: &str| {
            format!(
                "<div style=\"display:inline-block;vertical-align:top;width:{chip_column}px;padding-bottom:4px;\
                 font-size:12px;line-height:22px;\"><span style=\"display:inline-block;background:#F4F3F4;\
                 border:1px solid {DIVIDER};border-radius:8px;padding:1px 8px;font-family:{MONO};font-size:12px;\
                 line-height:18px;color:{DARK};white-space:nowrap;\">{}<span style=\"color:{ORANGE};font-weight:600;\">\
                 {lasting}</span></span></div>",
                match lasting.is_empty() {
                    true => escape(name),
                    false => format!("{} ", escape(name)),
                }
            )
        };
        if !by_check.is_empty() {
            let _ = writeln!(
                html,
                "<div style=\"padding-top:16px;{EYEBROW}color:{BLUE};\">By check</div>"
            );
            for (name, machines) in &by_check {
                let _ = writeln!(
                    html,
                    "<div style=\"padding-top:8px;font-size:0;line-height:0;\">{}<div style=\"display:inline-block;\
                     vertical-align:top;padding-top:1px;font-size:13px;line-height:20px;color:{SECONDARY};\
                     white-space:nowrap;\"><span style=\"font-weight:600;color:{DARK};\">{machines}</span> {}</div></div>",
                    chip(name, ""),
                    if *machines == 1 { "machine" } else { "machines" }
                );
            }
            let _ = writeln!(
                html,
                "<div style=\"padding-top:24px;{EYEBROW}color:{BLUE};\">By machine</div>"
            );
        }
        for attention in &self.attention {
            match owner {
                // a block per finding, with what to do
                Some(_) => {
                    if self.attention.len() > 1 {
                        let _ = writeln!(
                            html,
                            "<div style=\"padding-top:24px;font-family:{MONO};font-size:16px;line-height:24px;\
                             font-weight:600;\">{}</div>",
                            machine_link(&attention.machine.name)
                        );
                    }
                    for finding in &attention.findings {
                        let (title, lasting, detail) = match finding {
                            Finding::Check {
                                name, detail, status, ..
                            } => (
                                format!("<span style=\"font-family:{MONO};\">{}</span>", escape(&line(name))),
                                match status {
                                    Status::Unknown => format!("could not run for {}", since(finding)),
                                    _ => format!("for {}", since(finding)),
                                },
                                escape(&line(detail)),
                            ),
                            Finding::Silent { .. } => (
                                "No report".to_string(),
                                format!("silent for {}", since(finding)),
                                String::new(),
                            ),
                            Finding::Never => ("Never reported".to_string(), String::new(), String::new()),
                            Finding::Future { at } => (
                                "Clock ahead".to_string(),
                                String::new(),
                                format!("A report stamped {} UTC.", at.strftime("%Y-%m-%d %H:%M")),
                            ),
                            Finding::Unreadable { .. } => continue,
                        };
                        let pill = match lasting.is_empty() {
                            true => String::new(),
                            false => format!(
                                "<span style=\"display:inline-block;background:{ORANGE};color:{CARD};\
                                 border-radius:999px;padding:2px 12px;font-size:12px;line-height:16px;\
                                 font-weight:600;white-space:nowrap;\">{lasting}</span>"
                            ),
                        };
                        let _ = writeln!(
                            html,
                            "<div style=\"padding:16px 0;border-bottom:1px solid {DIVIDER};\">\
                             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr>\
                             <td valign=\"middle\" style=\"font-size:16px;line-height:24px;font-weight:600;\">{title}</td>\
                             <td align=\"right\" valign=\"middle\" style=\"padding-left:12px;\">{pill}</td></tr></table>"
                        );
                        if !detail.is_empty() {
                            let _ = writeln!(
                                html,
                                "<div style=\"margin-top:8px;color:{SECONDARY};word-break:break-word;\">{detail}</div>"
                            );
                        }
                        match (finding.remedy(), finding) {
                            (Some(command), Finding::Check { name, .. }) if command.starts_with("sudo ") => {
                                let _ = writeln!(
                                    html,
                                    "<div style=\"margin-top:8px;background:#0B0F12;color:#F4F3F4;border-radius:12px;\
                                     padding:12px 16px;font-family:{MONO};font-size:13px;\">\
                                     <div style=\"color:#8A9096;\"># {}</div><span style=\"color:#7FA2F0;\">$</span> {}\
                                     </div>",
                                    escape(&line(name)),
                                    escape(command)
                                );
                            }
                            (Some(remedy), _) => {
                                let gap = if detail.is_empty() { 8 } else { 4 };
                                let _ = writeln!(
                                    html,
                                    "<div style=\"margin-top:{gap}px;color:{DARK};\">To do: {}</div>",
                                    escape(remedy)
                                );
                            }
                            (None, _) => {}
                        }
                        html.push_str("</div>\n");
                    }
                }
                // a block per machine, a row per finding: the chip in a column of its own, the detail beside it
                None => {
                    let silent = attention.findings.iter().find_map(|finding| match finding {
                        Finding::Silent { since } => Some(format!("silent for {}", for_how_long(*since, now))),
                        Finding::Never => Some("never reported".to_string()),
                        _ => None,
                    });
                    let last = match (silent, attention.latest) {
                        (Some(silent), _) => format!("<span style=\"color:{ORANGE};\">{silent}</span>"),
                        (None, Some(latest)) => format!("{} ago", for_how_long(latest, now)),
                        (None, None) => String::new(),
                    };
                    let _ = writeln!(
                        html,
                        "<div style=\"padding:16px 0;border-bottom:1px solid {DIVIDER};\">\
                         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr>\
                         <td valign=\"baseline\"><span style=\"font-family:{MONO};font-size:16px;line-height:24px;\
                         font-weight:600;\">{}</span> <span style=\"font-size:13px;color:{MUTED};\">{}</span></td>\
                         <td align=\"right\" valign=\"baseline\" style=\"padding-left:12px;font-size:13px;color:{MUTED};\
                         white-space:nowrap;\">{last}</td></tr></table>",
                        machine_link(&attention.machine.name),
                        escape(&attention.machine.owner)
                    );
                    for (name, lasting, detail) in chips(attention) {
                        let _ = writeln!(
                            html,
                            "<div style=\"padding-top:8px;font-size:0;line-height:0;\">{}<div style=\"display:inline-block;\
                             vertical-align:top;{beside}padding-top:1px;font-size:13px;\
                             line-height:20px;color:{SECONDARY};word-break:break-word;\">{detail}</div></div>",
                            chip(&name, &lasting)
                        );
                    }
                    html.push_str("</div>\n");
                }
            }
        }
        if !pending.is_empty() {
            let _ = write!(
                html,
                "<div style=\"padding-top:24px;{EYEBROW}color:{BLUE};\">Waiting for approval</div>\n\
                 <div style=\"margin-top:8px;font-size:13px;color:{SECONDARY};\">Anyone can send a report under any \
                 hostname: before approving, the hash must match what <code style=\"font-family:{MONO};\">\
                 optionfactory-posture id</code> prints on the machine itself.</div>\n"
            );
            for (hash, machine, last_seen) in pending {
                let _ = writeln!(
                    html,
                    "<div style=\"margin-top:8px;font-family:{MONO};font-size:13px;\">{} \
                     <span style=\"color:{MUTED};\">first seen {}, last seen {}, token {}</span></div>",
                    escape(&machine.hostname),
                    machine.first_seen.strftime("%Y-%m-%d %H:%M"),
                    last_seen.strftime("%Y-%m-%d %H:%M"),
                    escape(&hash[..8])
                );
            }
        }
        if let Some(url) = &pages_url {
            let (href, label, note) = match owner {
                Some(owner) => (
                    format!("{url}/people/{}", url_encode(owner)),
                    "Open your machines",
                    "The next report, within two hours, clears what you fixed.",
                ),
                None => (url.clone(), "Open Posture", ""),
            };
            let _ = writeln!(
                html,
                "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" style=\"margin-top:24px;\"><tr>\
                 <td style=\"background:{BLUE};border-radius:12px;\"><a href=\"{href}\" style=\"display:inline-block;\
                 padding:12px 24px;color:{CARD};font-size:15px;font-weight:600;text-decoration:none;white-space:nowrap;\">\
                 {label}</a></td></tr></table>"
            );
            if !note.is_empty() {
                let _ = writeln!(
                    html,
                    "<div style=\"margin-top:8px;font-size:13px;color:{MUTED};\">{note}</div>"
                );
            }
        }
        let footer = match owner {
            Some(_) => {
                "A daily reminder: it stops once your machines are back in order. Posture measures the machine, not the \
                 work done on it: how it is set up, never files, sites or applications. Times are UTC."
            }
            None => "Each owner of a machine needing attention gets a reminder of their own. Times are UTC.",
        };
        let _ = write!(
            html,
            "</td></tr>\n<tr><td style=\"padding:16px 24px 0;font-size:13px;color:{SECONDARY};\">{footer}</td></tr>\n\
             </table></td></tr></table>\n</body></html>\n"
        );
        html
    }
}

/// `12 d` for `12 days`, where a chip has room for little.
fn short(lasting: String) -> String {
    lasting.replace(" days", " d")
}

/// A machine as the review sees it.
pub struct Reviewed {
    /// Newest first.
    pub reports: Vec<Report>,
    pub findings: Vec<Finding>,
    /// Checks not passing in the latest report, still within their grace: not findings yet.
    pub within_grace: Vec<Finding>,
}

/// The reports of a machine and what needs attention about it.
pub fn reviewed(reports: &Path, machine: &Machine, now: Timestamp) -> Reviewed {
    let dir = reports.join(&machine.name);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .filter(|path| {
            !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'))
        })
        .collect();
    names.sort_by(|a, b| b.cmp(a));
    let has_reports = !names.is_empty();
    // all of them, a month at most, so that any unreadable one is reported
    let mut unreadable = Vec::new();
    let newest_first: Vec<Report> = names
        .into_iter()
        .filter_map(|path| {
            let report = std::fs::read(&path).map_err(|e| e.to_string());
            match report.and_then(|bytes| serde_json::from_slice::<Report>(&bytes).map_err(|e| e.to_string())) {
                Ok(report) => Some(report),
                Err(error) => {
                    unreadable.push(Finding::Unreadable { path, error });
                    None
                }
            }
        })
        .collect();
    let (mut findings, within_grace) = findings(newest_first.iter(), now);
    findings.extend(unreadable);
    // reports go after thirty days, summaries after a year: a machine silent that long is told by its summaries
    let latest_summary = std::fs::read_dir(dir.join("daily"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".json") && !name.starts_with('.'))
        .max();
    // summaries are named after their day, `YYYYmmdd.json`
    let summarized = latest_summary
        .and_then(|day| jiff::civil::Date::strptime("%Y%m%d", day.trim_end_matches(".json")).ok())
        .and_then(|day| day.to_zoned_datetime(jiff::tz::TimeZone::UTC).ok())
        .map(|day| day.timestamp());
    match (has_reports, summarized) {
        (true, _) => {}
        (false, Some(since)) => findings.push(Finding::Silent { since }),
        (false, None) => findings.push(Finding::Never),
    }
    Reviewed {
        reports: newest_first,
        findings,
        within_grace,
    }
}

/// The findings, and the checks still within their grace. Reads back only as far as needed to find when each failing
/// check last passed.
fn findings<'a>(mut newest_first: impl Iterator<Item = &'a Report>, now: Timestamp) -> (Vec<Finding>, Vec<Finding>) {
    let Some(latest) = newest_first.next() else {
        return (Vec::new(), Vec::new());
    };
    let mut findings = Vec::new();
    let mut within_grace = Vec::new();
    // a clock far ahead keeps this report the newest, hiding the ones that follow
    if latest.taken_at.duration_since(now) > SignedDuration::from_hours(1) {
        findings.push(Finding::Future { at: latest.taken_at });
    }
    if now.duration_since(latest.taken_at) > LONGEST_SILENCE {
        findings.push(Finding::Silent { since: latest.taken_at });
    }
    let mut failing: BTreeMap<String, (Timestamp, String, Status)> = latest
        .checks
        .iter()
        .filter(|check| check.status != Status::Pass)
        .map(|check| {
            (
                check.name.clone(),
                (latest.taken_at, check.detail.clone(), check.status),
            )
        })
        .collect();
    let mut open: Vec<String> = failing.keys().cloned().collect();
    for older in newest_first {
        if open.is_empty() {
            break;
        }
        open.retain(|name| {
            let still_failing = older
                .checks
                .iter()
                .any(|check| &check.name == name && check.status != Status::Pass);
            if still_failing {
                failing.get_mut(name).expect("open checks are failing").0 = older.taken_at;
            }
            still_failing
        });
    }
    for (name, (since, detail, status)) in failing {
        let due = now.duration_since(since) >= grace(&name);
        // the status as the latest report has it: a check that could not run needs IT, not the owner
        let finding = Finding::Check {
            name,
            status,
            since,
            detail,
        };
        match due {
            true => findings.push(finding),
            false => within_grace.push(finding),
        }
    }
    (findings, within_grace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Check;

    fn report(at: &str, firewall: Status) -> Report {
        Report {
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
            checks: vec![
                Check::new("firewall", firewall, "inactive"),
                Check::new("os", Status::Pass, "Debian 13"),
            ],
        }
    }

    #[test]
    fn the_mail_escapes_what_the_machines_send() {
        let machines = machines::parse(&format!("kup mario.rossi@optionfactory.net {}", "a".repeat(64))).unwrap();
        let pending = Pending {
            hostname: "<img src=x>".to_string(),
            machine_id: String::new(),
            first_seen: "2026-11-19T10:00:00Z".parse().unwrap(),
        };
        let review = Review {
            machines: &machines,
            attention: vec![Attention {
                machine: &machines[0],
                findings: vec![Finding::Check {
                    name: "fire<i>wall".to_string(),
                    status: Status::Fail,
                    since: "2026-11-19T10:00:00Z".parse().unwrap(),
                    detail: "<b>off</b>".to_string(),
                }],
                latest: None,
                passing: 0,
            }],
            pending: vec![("b".repeat(64), pending, "2026-11-19T11:00:00Z".parse().unwrap())],
            owner: None,
            now: "2026-11-20T08:00:00Z".parse().unwrap(),
        };
        let reminder = review.of_owner("mario.rossi@optionfactory.net");
        for html in [review.html(Some("https://posture.example")), reminder.html(None)] {
            assert!(!html.contains("<img") && !html.contains("<b>") && !html.contains("<i>"));
            assert!(html.contains("&lt;b&gt;off&lt;/b&gt;"));
        }
        let html = review.html(Some("https://posture.example"));
        assert!(html.contains("&lt;img src=x&gt;") && html.contains("https://posture.example/machines/kup"));
    }

    #[test]
    fn a_reminder_holds_only_what_its_owner_can_fix_with_what_to_do() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let machines = machines::parse(&format!(
            "kup Mario.Rossi@optionfactory.net {a}\nlap luigi.verdi@optionfactory.net {b}\n"
        ))
        .unwrap();
        let pending = Pending {
            hostname: "newbox".to_string(),
            machine_id: String::new(),
            first_seen: "2026-11-19T10:00:00Z".parse().unwrap(),
        };
        let review = Review {
            machines: &machines,
            attention: vec![
                Attention {
                    machine: &machines[0],
                    findings: vec![
                        Finding::Check {
                            name: "firewall".to_string(),
                            status: Status::Fail,
                            since: "2026-11-19T10:00:00Z".parse().unwrap(),
                            detail: "inactive".to_string(),
                        },
                        Finding::Unreadable {
                            path: PathBuf::from("/reports/kup/x.json"),
                            error: "eof".to_string(),
                        },
                    ],
                    latest: Some("2026-11-20T07:00:00Z".parse().unwrap()),
                    passing: 1,
                },
                Attention {
                    machine: &machines[1],
                    findings: vec![Finding::Never],
                    latest: None,
                    passing: 0,
                },
            ],
            pending: vec![("b".repeat(64), pending, "2026-11-19T11:00:00Z".parse().unwrap())],
            owner: None,
            now: "2026-11-20T08:00:00Z".parse().unwrap(),
        };

        let mario = review.of_owner("mario.rossi@optionfactory.net");
        assert_eq!(
            review.owners(),
            ["luigi.verdi@optionfactory.net", "mario.rossi@optionfactory.net"]
        );
        assert_eq!(
            mario.text(),
            "kup: firewall failing since 2026-11-19T10:00:00Z: inactive\n  to do: sudo ufw enable\n"
        );
        let html = mario.html(Some("https://posture.example/"));
        assert!(html.contains("kup has 1 check to fix") && !html.contains("newbox"));
        assert_eq!(
            mario.link("https://posture.example/"),
            "https://posture.example/people/mario.rossi%40optionfactory.net"
        );
    }

    #[test]
    fn the_review_counts_the_machines_failing_each_check_most_first() {
        let machines = machines::parse(&format!(
            "kup a@example.com {}\nlap b@example.com {}",
            "a".repeat(64),
            "b".repeat(64)
        ))
        .unwrap();
        let check = |name: &str| Finding::Check {
            name: name.to_string(),
            status: Status::Fail,
            since: "2026-11-19T10:00:00Z".parse().unwrap(),
            detail: String::new(),
        };
        let attention = |machine, findings| Attention {
            machine,
            findings,
            latest: None,
            passing: 0,
        };
        let review = Review {
            machines: &machines,
            attention: vec![
                attention(&machines[0], vec![check("os"), check("firewall")]),
                attention(&machines[1], vec![check("disk-tang"), check("os")]),
            ],
            pending: Vec::new(),
            owner: None,
            now: "2026-11-20T08:00:00Z".parse().unwrap(),
        };
        assert!(review.text().starts_with(
            "By check:\n  os: 2 machines\n  disk-tang: 1 machine\n  firewall: 1 machine\n\nBy machine:\nkup "
        ));
        assert!(!review.of_owner("a@example.com").text().contains("By check"));
    }

    #[test]
    fn a_failure_is_reported_once_it_lasts_longer_than_its_grace() {
        let now: Timestamp = "2026-10-26T12:30:00Z".parse().unwrap();
        let newest_first = || {
            vec![
                report("2026-10-26T12:00:00Z", Status::Fail),
                report("2026-10-26T11:00:00Z", Status::Fail),
                report("2026-10-26T10:00:00Z", Status::Fail),
                report("2026-10-26T09:00:00Z", Status::Pass),
            ]
        };
        let text = |findings: Vec<Finding>| findings.iter().map(Finding::to_string).collect::<Vec<_>>();
        let (due, within_grace) = findings(newest_first().iter(), now);
        assert_eq!(text(due), ["firewall failing since 2026-10-26T10:00:00Z: inactive"]);
        assert!(within_grace.is_empty());
        let (due, within_grace) = findings(newest_first().iter().take(2), now);
        assert!(due.is_empty());
        assert_eq!(
            text(within_grace),
            ["firewall failing since 2026-10-26T11:00:00Z: inactive"]
        );
    }

    #[test]
    fn what_a_machine_sends_stays_on_its_line() {
        let finding = Finding::Check {
            name: "firewall".to_string(),
            status: Status::Fail,
            since: "2026-11-19T10:00:00Z".parse().unwrap(),
            detail: "inactive\nlap (luigi.verdi@optionfactory.net): disk-encryption failing\x1b[2J\u{2028}\u{202e}"
                .to_string(),
        };
        assert!(!finding.to_string().contains(['\n', '\x1b', '\u{2028}', '\u{202e}']));
    }

    #[test]
    fn a_silent_machine_is_reported() {
        let now: Timestamp = "2026-11-10T00:00:00Z".parse().unwrap();
        let (findings, _) = findings([report("2026-11-01T00:00:00Z", Status::Pass)].iter(), now);
        assert_eq!(findings[0].to_string(), "no report since 2026-11-01T00:00:00Z");
    }

    #[test]
    fn a_report_from_the_future_is_reported() {
        let now: Timestamp = "2026-10-26T12:00:00Z".parse().unwrap();
        let (findings, _) = findings([report("2026-10-27T12:00:00Z", Status::Pass)].iter(), now);
        assert_eq!(findings[0].to_string(), "report from the future: 2026-10-27T12:00:00Z");
    }
}
