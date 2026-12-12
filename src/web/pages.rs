use super::{Viewer, Web, url_encode};
use crate::checks;
use crate::collect::Summary;
use crate::machines::{self, Machine};
use crate::report::{Report, Status};
use crate::review::{self, Finding};
use jiff::Timestamp;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write;

/// What a machine is, from the SMBIOS chassis type of its latest report.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Laptop,
    Workstation,
    /// An agent from before the chassis type was reported, or a chassis that is neither (a virtual machine).
    Unknown,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Laptop, Kind::Workstation, Kind::Unknown];

    fn of(latest: Option<&Report>) -> Kind {
        match latest.and_then(|latest| latest.chassis_type) {
            // portable, laptop, notebook, sub notebook, tablet, convertible, detachable
            Some(8 | 9 | 10 | 14 | 30 | 31 | 32) => Kind::Laptop,
            // desktop, low profile desktop, pizza box, mini tower, tower, all in one, space-saving, lunch box,
            // sealed-case PC, mini PC, stick PC
            Some(3..=7 | 13 | 15 | 16 | 24 | 35 | 36) => Kind::Workstation,
            _ => Kind::Unknown,
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Kind::Laptop => "laptop",
            Kind::Workstation => "workstation",
            Kind::Unknown => "unknown",
        }
    }

    fn plural(self) -> &'static str {
        match self {
            Kind::Laptop => "Laptops",
            Kind::Workstation => "Workstations",
            Kind::Unknown => "Unknown type",
        }
    }
}

/// A machine of the list with its latest report and what the review finds about it.
struct Row<'a> {
    machine: &'a Machine,
    latest: Option<Report>,
    findings: Vec<Finding>,
    within_grace: Vec<Finding>,
    kind: Kind,
}

impl Row<'_> {
    fn passing(&self) -> bool {
        self.latest
            .as_ref()
            .is_some_and(|latest| latest.checks.iter().all(|check| check.status == Status::Pass))
    }

    /// No report for a week, or none ever.
    fn silent(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| matches!(finding, Finding::Silent { .. } | Finding::Never))
    }

    /// The finding about a check not passing, and whether it is past its grace.
    fn not_passing(&self, check: &str) -> Option<(&Finding, bool)> {
        not_passing(&self.findings, &self.within_grace, check)
    }
}

fn not_passing<'f>(findings: &'f [Finding], within_grace: &'f [Finding], check: &str) -> Option<(&'f Finding, bool)> {
    let about = |finding: &&Finding| matches!(finding, Finding::Check { name, .. } if name == check);
    findings
        .iter()
        .find(about)
        .map(|finding| (finding, true))
        .or_else(|| within_grace.iter().find(about).map(|finding| (finding, false)))
}

/// The machines needing attention first, then by name.
fn rows<'a>(web: &Web, machines: impl Iterator<Item = &'a Machine>, now: Timestamp) -> Vec<Row<'a>> {
    let mut rows: Vec<Row> = machines
        .map(|machine| {
            let review::Reviewed {
                reports,
                findings,
                within_grace,
            } = review::reviewed(&web.reports, machine, now);
            // one machine at a time: only its latest report is kept
            let latest = reports.into_iter().next();
            Row {
                kind: Kind::of(latest.as_ref()),
                machine,
                latest,
                findings,
                within_grace,
            }
        })
        .collect();
    rows.sort_by(|a, b| (a.findings.is_empty(), &a.machine.name).cmp(&(b.findings.is_empty(), &b.machine.name)));
    rows
}

/// The machines a summary card leads to: all of them, or `?show=attention`, `?show=passing`, `?show=silent`.
fn shown<'r, 'a>(rows: &'r [Row<'a>], show: Option<&str>) -> Vec<&'r Row<'a>> {
    match show {
        Some("attention") => rows.iter().filter(|row| !row.findings.is_empty()).collect(),
        Some("passing") => rows.iter().filter(|row| row.passing()).collect(),
        Some("silent") => rows.iter().filter(|row| row.silent()).collect(),
        _ => rows.iter().collect(),
    }
}

struct Card<'a> {
    label: &'a str,
    value: usize,
    class: &'a str,
    href: Option<String>,
}

fn metrics(body: &mut String, cards: &[Card]) {
    body.push_str("<div class=\"metrics\">");
    for card in cards {
        let (open, close) = match &card.href {
            Some(href) => (format!("<a href=\"{href}\""), "</a>"),
            None => ("<div".to_string(), "</div>"),
        };
        let _ = write!(
            body,
            "{open} class=\"{}\"><strong>{}</strong><span>{}</span>{close}",
            card.class, card.value, card.label
        );
    }
    body.push_str("</div>");
}

/// Machines, passing every check, needing attention, silent: the cards of every page about a set of machines, each
/// leading to the list at `base` showing those machines.
fn machine_cards<'a>(rows: &[Row], base: &str) -> Vec<Card<'a>> {
    let attention = rows.iter().filter(|row| !row.findings.is_empty()).count();
    let silent = rows.iter().filter(|row| row.silent()).count();
    vec![
        Card {
            label: "Machines",
            value: rows.len(),
            class: "all",
            href: Some(format!("{base}#machines")),
        },
        Card {
            label: "Passing every check",
            value: rows.iter().filter(|row| row.passing()).count(),
            class: "pass",
            href: Some(format!("{base}?show=passing#machines")),
        },
        Card {
            label: "Needing attention",
            value: attention,
            class: if attention > 0 { "fail" } else { "pass" },
            href: Some(format!("{base}?show=attention#machines")),
        },
        Card {
            label: "No report for a week",
            value: silent,
            class: if silent > 0 { "fail" } else { "pass" },
            href: Some(format!("{base}?show=silent#machines")),
        },
    ]
}

/// `n of m machines need attention`, or that none does.
fn attention_headline(rows: &[Row], of_yours: bool) -> String {
    let attention = rows.iter().filter(|row| !row.findings.is_empty()).count();
    let yours = if of_yours { "your " } else { "" };
    match attention {
        0 if of_yours => "Your machines are in order".to_string(),
        0 => "No machine needs attention".to_string(),
        1 if rows.len() == 1 && of_yours => "Your machine needs attention".to_string(),
        1 if rows.len() == 1 => "The one machine needs attention".to_string(),
        1 => format!("1 of {yours}{} machines needs attention", rows.len()),
        n => format!("{n} of {yours}{} machines need attention", rows.len()),
    }
}

fn section(body: &mut String, id: &str, title: &str, intro: &str) {
    let _ = write!(
        body,
        "<section id=\"{id}\"><h2>{title}</h2><p class=\"intro\">{intro}</p>"
    );
}

/// The machines of a page, narrowed by the filters to those of a summary card.
fn machines_section(body: &mut String, rows: &[Row], show: Option<&str>, base: &str, now: Timestamp, admin: bool) {
    body.push_str("<section id=\"machines\"><nav class=\"filters\" aria-label=\"Show\">");
    for (value, label) in [
        (None, "All machines"),
        (Some("attention"), "Needing attention"),
        (Some("passing"), "Passing every check"),
        (Some("silent"), "No report for a week"),
    ] {
        let current =
            match show == value || (value.is_none() && !matches!(show, Some("attention" | "passing" | "silent"))) {
                true => " aria-current=\"page\"",
                false => "",
            };
        let query = value.map(|value| format!("?show={value}")).unwrap_or_default();
        let _ = write!(body, "<a href=\"{base}{query}#machines\"{current}>{label}</a>");
    }
    body.push_str("</nav>");
    let shown = shown(rows, show);
    machines_grid(body, &shown, shown.len() == rows.len(), now, admin);
    body.push_str("</section>");
}

/// One row per machine, one column per check not passing somewhere among them: blank where it passes, otherwise for how
/// long it has not. The types, the checks and the people are pages for the admins: an owner gets their names without
/// links.
fn machines_grid(body: &mut String, rows: &[&Row], all: bool, now: Timestamp, admin: bool) {
    if rows.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
        return;
    }
    // the order the agents send them in
    let mut checks: Vec<(&str, bool)> = Vec::new();
    for check in rows
        .iter()
        .filter_map(|row| row.latest.as_ref())
        .flat_map(|latest| &latest.checks)
    {
        let failing = check.status != Status::Pass;
        match checks.iter_mut().find(|(name, _)| *name == check.name) {
            Some((_, seen)) => *seen |= failing,
            None => checks.push((&check.name, failing)),
        }
    }
    let passing = checks.iter().filter(|(_, failing)| !failing).count();
    let columns: Vec<&str> = checks
        .into_iter()
        .filter(|(_, failing)| *failing)
        .map(|(name, _)| name)
        .collect();

    body.push_str("<div class=\"grid\"><table><thead><tr><th>Machine</th><th>Last report</th>");
    for name in &columns {
        let _ = write!(body, "<th class=\"check\">{}</th>", check_name(name, admin));
    }
    body.push_str("</tr></thead><tbody>");
    for row in rows {
        let kind = match admin {
            true => format!("<a href=\"/types/{kind}\">{kind}</a>", kind = row.kind.slug()),
            false => row.kind.slug().to_string(),
        };
        let silent = row
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Silent { .. } | Finding::Never));
        let last = row
            .latest
            .as_ref()
            .map(|latest| when(latest.taken_at, now))
            .unwrap_or_else(|| "<span>never reported</span>".to_string());
        let mut others = String::new();
        for finding in &row.findings {
            let (word, title) = match finding {
                Finding::Future { at } => ("clock ahead", format!("a report stamped {} UTC", minutes(*at))),
                Finding::Unreadable { path, error } => ("unreadable report", format!("{}: {error}", path.display())),
                _ => continue,
            };
            let _ = write!(
                others,
                " <span class=\"mark fail\" title=\"{}\">{word}</span>",
                escape(&title)
            );
        }
        let _ = write!(
            body,
            "<tr><td class=\"name\"><a href=\"/machines/{name}\">{name}</a>\
             <span class=\"owner\"><a href=\"/people/{}\">{}</a> · {kind}</span></td>\
             <td class=\"{}\">{last}{others}</td>",
            url_encode(&row.machine.owner),
            escape(&row.machine.owner),
            if silent { "last silent" } else { "last" },
            name = escape(&row.machine.name),
        );
        for name in &columns {
            body.push_str("<td>");
            if let Some((
                Finding::Check {
                    status, since, detail, ..
                },
                due,
            )) = row.not_passing(name)
            {
                let (class, lasting) = match (status, due) {
                    (Status::Unknown, _) => ("unknown", "no run".to_string()),
                    (_, true) => ("fail", short_duration(*since, now)),
                    (_, false) => ("grace", short_duration(*since, now)),
                };
                let _ = write!(
                    body,
                    "<span class=\"mark {class}\" title=\"since {} UTC: {}\"><span class=\"check\">{} · </span>\
                     {lasting}</span>",
                    minutes(*since),
                    escape(detail),
                    escape(name),
                );
            }
            body.push_str("</td>");
        }
        body.push_str("</tr>");
    }
    let _ = write!(
        body,
        "</tbody><tfoot><tr><td colspan=\"2\">Not passing, out of {}{} machines</td>",
        if all { "" } else { "these " },
        rows.len()
    );
    for name in &columns {
        let count = rows.iter().filter(|row| row.not_passing(name).is_some()).count();
        let _ = write!(body, "<td>{count}</td>");
    }
    body.push_str("</tr></tfoot></table></div>");
    let others = match passing {
        0 => String::new(),
        1 => " The one check not shown passes on all of them.".to_string(),
        n => format!(" The {n} checks not shown pass on all of them."),
    };
    let _ = write!(
        body,
        "<ul class=\"legend\"><li><span class=\"mark fail\">9 d</span>not passing for 9 days, past its grace</li>\
         <li><span class=\"mark grace\">2 h</span>not passing for 2 hours, still within its grace</li>\
         <li><span class=\"mark unknown\">no run</span>the check could not run</li>\
         <li>A blank cell passes.{others} Those needing attention come first.</li></ul>"
    );
}

/// A check name, the reports say which: escaped, and linked to its page for the admins.
fn check_name(name: &str, link: bool) -> String {
    match link {
        true => format!(
            "<a class=\"check\" href=\"/checks/{}\">{}</a>",
            url_encode(name),
            escape(name)
        ),
        false => format!("<span class=\"check\">{}</span>", escape(name)),
    }
}

/// `12 d`, `5 h`, `20 min`: for how long, where a cell has room for little.
fn short_duration(since: Timestamp, now: Timestamp) -> String {
    let minutes = now.duration_since(since).as_secs().max(60) / 60;
    match minutes {
        ..60 => format!("{minutes} min"),
        60..2880 => format!("{} h", minutes / 60),
        _ => format!("{} d", minutes / 1440),
    }
}

/// A finding as a single chip, where a line would not fit.
fn finding_chip(finding: &Finding, admin: bool) -> String {
    match finding {
        Finding::Check {
            name,
            status: Status::Unknown,
            ..
        } => check_chip(name, "unknown", admin),
        Finding::Check { name, .. } => check_chip(name, "fail", admin),
        Finding::Silent { .. } => "<span class=\"chip fail\">no report</span>".to_string(),
        Finding::Never => "<span class=\"chip fail\">never reported</span>".to_string(),
        Finding::Future { .. } => "<span class=\"chip fail\">clock ahead</span>".to_string(),
        Finding::Unreadable { .. } => "<span class=\"chip fail\">unreadable report</span>".to_string(),
    }
}

/// A check name, the reports say which: escaped, and linked to its page for the admins.
fn check_chip(name: &str, class: &str, link: bool) -> String {
    match link {
        true => format!(
            "<a class=\"chip check {class}\" href=\"/checks/{}\">{}</a>",
            url_encode(name),
            escape(name)
        ),
        false => format!("<span class=\"chip check {class}\">{}</span>", escape(name)),
    }
}

fn remedy_html(remedy: Option<&str>) -> String {
    remedy
        .map(|remedy| format!("<div class=\"remedy\">To do: {}</div>", escape(remedy)))
        .unwrap_or_default()
}

fn machine_pill(row: &Row, class: &str) -> String {
    format!(
        "<a class=\"machine {class}\" href=\"/machines/{name}\">{name}</a>",
        name = escape(&row.machine.name)
    )
}

/// A check across machines: those whose latest report has it, by outcome.
struct CheckRows<'r> {
    name: &'r str,
    pass: Vec<&'r Row<'r>>,
    fail: Vec<&'r Row<'r>>,
    unknown: Vec<&'r Row<'r>>,
}

/// The most failed first.
fn by_check<'r>(rows: impl IntoIterator<Item = &'r Row<'r>>) -> Vec<CheckRows<'r>> {
    let mut by_name: BTreeMap<&'r str, CheckRows<'r>> = BTreeMap::new();
    for row in rows {
        let Some(latest) = &row.latest else {
            continue;
        };
        for check in &latest.checks {
            let rows = by_name.entry(&check.name).or_insert_with(|| CheckRows {
                name: &check.name,
                pass: Vec::new(),
                fail: Vec::new(),
                unknown: Vec::new(),
            });
            match check.status {
                Status::Pass => rows.pass.push(row),
                Status::Fail => rows.fail.push(row),
                Status::Unknown => rows.unknown.push(row),
            }
        }
    }
    let mut all: Vec<CheckRows> = by_name.into_values().collect();
    all.sort_by_key(|check| Reverse(check.fail.len() + check.unknown.len()));
    all
}

/// How many machines pass, fail or cannot run each check in their latest report, and which do not pass.
fn checks_table<'r>(body: &mut String, rows: impl IntoIterator<Item = &'r Row<'r>>, admin: bool) {
    let checks = by_check(rows);
    if checks.is_empty() {
        body.push_str("<p class=\"empty\">No reports.</p>");
        return;
    }
    body.push_str(
        "<div class=\"table\"><table><thead><tr><th>Check</th><th class=\"number\">Pass</th>\
         <th class=\"number\">Fail</th><th class=\"number\">Could not run</th><th>Not passing on</th></tr></thead>\
         <tbody>",
    );
    for check in &checks {
        let name = match admin {
            true => format!(
                "<a class=\"check\" href=\"/checks/{}\">{}</a>",
                url_encode(check.name),
                escape(check.name)
            ),
            false => escape(check.name),
        };
        let about = checks::about(check.name)
            .map(|about| format!("<div class=\"about\">{about}</div>"))
            .unwrap_or_default();
        let machines: Vec<String> = check
            .fail
            .iter()
            .map(|row| machine_pill(row, "danger"))
            .chain(check.unknown.iter().map(|row| machine_pill(row, "warning")))
            .collect();
        let _ = write!(
            body,
            "<tr class=\"{}\"><td>{name}{about}</td><td class=\"number\" data-label=\"Pass\">{}</td>\
             <td class=\"number\" data-label=\"Fail\">{}</td>\
             <td class=\"number\" data-label=\"Could not run\">{}</td><td data-label=\"Not passing on\">{}</td></tr>",
            if machines.is_empty() { "ok" } else { "attention" },
            check.pass.len(),
            count_chip(check.fail.len(), "fail"),
            count_chip(check.unknown.len(), "unknown"),
            machines.join(" "),
        );
    }
    body.push_str("</tbody></table></div>");
}

fn count_chip(count: usize, class: &str) -> String {
    if count == 0 {
        "0".to_string()
    } else {
        format!("<span class=\"chip {class}\">{count}</span>")
    }
}

const CHECKS_INTRO: &str = "The outcome of each check in the latest report of these machines, and the machines where \
    it does not pass. <em>Could not run</em> counts as failing.";

/// An owner who is not an admin sees only their own machines.
pub(super) fn render_overview(web: &Web, viewer: &Viewer, show: Option<&str>) -> Result<Option<String>, String> {
    if !viewer.admin {
        return render_person(web, viewer, &viewer.email, show);
    }
    let machines = machines::read(&web.machines)?;
    let pending = machines::pending(&web.reports, &machines)?;
    let now = Timestamp::now();
    let rows = rows(web, machines.iter(), now);

    let mut body = String::new();
    heading(&mut body, "Machines", &attention_headline(&rows, false), "");
    let mut cards = machine_cards(&rows, "/");
    cards.push(Card {
        label: "Waiting for approval",
        value: pending.len(),
        class: if pending.is_empty() { "pass" } else { "wait" },
        href: Some("#pending".to_string()),
    });
    metrics(&mut body, &cards);
    machines_section(&mut body, &rows, show, "/", now, true);
    section(&mut body, "checks", "Checks", CHECKS_INTRO);
    checks_table(&mut body, &rows, true);
    body.push_str("</section>");

    section(
        &mut body,
        "pending",
        "Waiting for approval",
        "Machines whose token is not on the list. Before approving, the hash must match what \
         <code>optionfactory-posture id</code> prints on the machine itself: anyone can send a report under any \
         hostname.",
    );
    if pending.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
    } else {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>Hostname</th><th>Machine id</th><th>First seen</th>\
             <th>Last seen</th><th>Hash of the token</th></tr></thead><tbody>",
        );
        for (hash, machine, last_seen) in &pending {
            let _ = write!(
                body,
                "<tr><td>{}</td><td data-label=\"Machine id\"><code>{}</code></td>\
                 <td class=\"time\" data-label=\"First seen\">{}</td><td class=\"time\" data-label=\"Last seen\">{}</td>\
                 <td data-label=\"Hash of the token\"><code>{}</code></td></tr>",
                escape(&machine.hostname),
                escape(&machine.machine_id),
                when(machine.first_seen, now),
                when(*last_seen, now),
                escape(hash)
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");
    Ok(Some(page(
        "Machines",
        "/",
        &[
            ("machines", "Machines"),
            ("checks", "Checks"),
            ("pending", "Waiting for approval"),
        ],
        Some(viewer),
        &body,
    )))
}

pub(super) fn render_people(web: &Web, viewer: &Viewer) -> Result<Option<String>, String> {
    if !viewer.admin {
        return Ok(None);
    }
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let rows = rows(web, machines.iter(), now);
    let mut people: BTreeMap<String, Vec<&Row>> = BTreeMap::new();
    for row in &rows {
        people
            .entry(row.machine.owner.to_ascii_lowercase())
            .or_default()
            .push(row);
    }
    let mut people: Vec<_> = people.into_iter().collect();
    // the ones with a machine needing attention first
    people.sort_by_key(|(_, rows)| rows.iter().all(|row| row.findings.is_empty()));

    let attention = people
        .iter()
        .filter(|(_, rows)| rows.iter().any(|row| !row.findings.is_empty()))
        .count();
    let mut body = String::new();
    let headline = match attention {
        0 => "No one has a machine needing attention".to_string(),
        1 => format!("1 of {} people has a machine needing attention", people.len()),
        n => format!("{n} of {} people have a machine needing attention", people.len()),
    };
    heading(&mut body, "People", &headline, "");
    metrics(
        &mut body,
        &[
            Card {
                label: "People",
                value: people.len(),
                class: "all",
                href: None,
            },
            Card {
                label: "With a machine needing attention",
                value: attention,
                class: if attention > 0 { "fail" } else { "pass" },
                href: None,
            },
        ],
    );
    body.push_str(
        "<section id=\"people\"><p class=\"intro\">The owners on the list of machines, each with their machines and \
         what needs attention on them. The people with something to do come first.</p>",
    );
    if people.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
    } else {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>Person</th><th>Machines</th><th>Needs attention</th>\
             <th>Last report</th></tr></thead><tbody>",
        );
        for (owner, theirs) in &people {
            let needing: Vec<&&Row> = theirs.iter().filter(|row| !row.findings.is_empty()).collect();
            let _ = write!(
                body,
                "<tr class=\"{}\"><td><a href=\"/people/{}\">{}</a></td><td data-label=\"Machines\">",
                if needing.is_empty() { "ok" } else { "attention" },
                url_encode(owner),
                escape(owner),
            );
            for row in theirs {
                let class = if row.findings.is_empty() { "" } else { "danger" };
                body.push_str(&machine_pill(row, class));
                body.push(' ');
            }
            body.push_str("</td><td data-label=\"Needs attention\">");
            if needing.is_empty() {
                body.push_str("<span class=\"chip pass\">nothing</span>");
            }
            for row in &needing {
                let chips: Vec<String> = row.findings.iter().map(|finding| finding_chip(finding, true)).collect();
                let _ = write!(
                    body,
                    "<div class=\"needs\"><a href=\"/machines/{name}\">{name}</a> {}</div>",
                    chips.join(" "),
                    name = escape(&row.machine.name),
                );
            }
            let latest = theirs
                .iter()
                .filter_map(|row| row.latest.as_ref().map(|latest| latest.taken_at))
                .max();
            let _ = write!(
                body,
                "</td><td class=\"time\" data-label=\"Last report\">{}</td></tr>",
                latest
                    .map(|latest| when(latest, now))
                    .unwrap_or_else(|| "never".to_string()),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");
    Ok(Some(page("People", "/people", &[], Some(viewer), &body)))
}

/// Owners are matched whatever the case of their address: the reminders link them in lower case.
pub(super) fn render_person(
    web: &Web,
    viewer: &Viewer,
    owner: &str,
    show: Option<&str>,
) -> Result<Option<String>, String> {
    if !viewer.admin && !owner.eq_ignore_ascii_case(&viewer.email) {
        return Ok(None);
    }
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let mut rows = rows(
        web,
        machines
            .iter()
            .filter(|machine| machine.owner.eq_ignore_ascii_case(owner)),
        now,
    );
    if rows.is_empty() {
        return Ok(None);
    }
    // what only the admins can deal with, as in the reminders
    if !viewer.admin {
        for row in &mut rows {
            row.findings.retain(Finding::for_owner);
        }
    }
    // an owner reaches their machines at the root
    let base = match viewer.admin {
        true => format!("/people/{}", url_encode(owner)),
        false => "/".to_string(),
    };
    let mut body = String::new();
    match viewer.admin {
        true => heading(
            &mut body,
            "Person",
            &escape(owner),
            &format!("{}.", attention_headline(&rows, false)),
        ),
        false => heading(&mut body, "Your machines", &attention_headline(&rows, true), ""),
    }
    metrics(&mut body, &machine_cards(&rows, &base));
    machines_section(&mut body, &rows, show, &base, now, viewer.admin);
    section(&mut body, "checks", "Checks", CHECKS_INTRO);
    checks_table(&mut body, &rows, viewer.admin);
    body.push_str("</section>");
    Ok(Some(page(
        owner,
        if viewer.admin { "/people" } else { "/" },
        &[("machines", "Machines"), ("checks", "Checks")],
        Some(viewer),
        &body,
    )))
}

const KIND_INTRO: &str = "The type comes from the chassis type the firmware gives (SMBIOS), in the latest report. \
    <em>Unknown</em> is a machine that never reported, one whose agent does not send the chassis type yet, or a \
    chassis that is neither a laptop nor a desktop, such as a virtual machine.";

pub(super) fn render_types(web: &Web, viewer: &Viewer) -> Result<Option<String>, String> {
    if !viewer.admin {
        return Ok(None);
    }
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let rows = rows(web, machines.iter(), now);

    let mut body = String::new();
    heading(&mut body, "Types", "Machines by type", "");
    let count = |kind: Kind| rows.iter().filter(|row| row.kind == kind).count();
    let cards: Vec<Card> = Kind::ALL
        .into_iter()
        .filter(|kind| *kind != Kind::Unknown || count(*kind) > 0)
        .map(|kind| Card {
            label: kind.plural(),
            value: count(kind),
            class: "all",
            href: Some(format!("/types/{}", kind.slug())),
        })
        .collect();
    metrics(&mut body, &cards);
    let _ = write!(body, "<section id=\"types\"><p class=\"intro\">{KIND_INTRO}</p>");
    body.push_str(
        "<div class=\"table\"><table><thead><tr><th>Type</th><th class=\"number\">Machines</th>\
         <th class=\"number\">Needing attention</th><th class=\"number\">Passing every check</th>\
         <th class=\"number\">People</th><th>Most failed checks</th></tr></thead><tbody>",
    );
    for kind in Kind::ALL {
        let of_kind: Vec<&Row> = rows.iter().filter(|row| row.kind == kind).collect();
        if kind == Kind::Unknown && of_kind.is_empty() {
            continue;
        }
        let attention = of_kind.iter().filter(|row| !row.findings.is_empty()).count();
        let mut people: Vec<String> = of_kind
            .iter()
            .map(|row| row.machine.owner.to_ascii_lowercase())
            .collect();
        people.sort_unstable();
        people.dedup();
        let failed: Vec<String> = by_check(of_kind.iter().copied())
            .into_iter()
            .filter(|check| !check.fail.is_empty() || !check.unknown.is_empty())
            .take(5)
            .map(|check| {
                format!(
                    "<a class=\"chip check fail\" href=\"/checks/{}\">{} · {}</a>",
                    url_encode(check.name),
                    escape(check.name),
                    check.fail.len() + check.unknown.len()
                )
            })
            .collect();
        let _ = write!(
            body,
            "<tr class=\"{}\"><td><a href=\"/types/{}\">{}</a></td><td class=\"number\" data-label=\"Machines\">{}</td>\
             <td class=\"number\" data-label=\"Needing attention\">{}</td>\
             <td class=\"number\" data-label=\"Passing every check\">{}</td>\
             <td class=\"number\" data-label=\"People\">{}</td><td data-label=\"Most failed checks\">{}</td></tr>",
            if attention == 0 { "ok" } else { "attention" },
            kind.slug(),
            kind.plural(),
            of_kind.len(),
            count_chip(attention, "fail"),
            of_kind.iter().filter(|row| row.passing()).count(),
            people.len(),
            failed.join(" "),
        );
    }
    body.push_str("</tbody></table></div></section>");
    Ok(Some(page("Types", "/types", &[], Some(viewer), &body)))
}

pub(super) fn render_kind(
    web: &Web,
    viewer: &Viewer,
    slug: &str,
    show: Option<&str>,
) -> Result<Option<String>, String> {
    if !viewer.admin {
        return Ok(None);
    }
    let Some(kind) = Kind::ALL.into_iter().find(|kind| kind.slug() == slug) else {
        return Ok(None);
    };
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let rows: Vec<Row> = rows(web, machines.iter(), now)
        .into_iter()
        .filter(|row| row.kind == kind)
        .collect();

    let mut people: Vec<String> = rows.iter().map(|row| row.machine.owner.to_ascii_lowercase()).collect();
    people.sort_unstable();
    people.dedup();
    let base = format!("/types/{}", kind.slug());
    let mut body = String::new();
    heading(
        &mut body,
        "Type",
        kind.plural(),
        &format!("{}.", attention_headline(&rows, false)),
    );
    let mut cards = machine_cards(&rows, &base);
    cards.push(Card {
        label: "People",
        value: people.len(),
        class: "all",
        href: None,
    });
    metrics(&mut body, &cards);
    let _ = write!(body, "<p class=\"lead\">{KIND_INTRO}</p>");
    machines_section(&mut body, &rows, show, &base, now, true);
    section(&mut body, "checks", "Checks", CHECKS_INTRO);
    checks_table(&mut body, &rows, true);
    body.push_str("</section>");
    Ok(Some(page(
        kind.plural(),
        "/types",
        &[("machines", "Machines"), ("checks", "Checks")],
        Some(viewer),
        &body,
    )))
}

pub(super) fn render_checks(web: &Web, viewer: &Viewer) -> Result<Option<String>, String> {
    if !viewer.admin {
        return Ok(None);
    }
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let rows = rows(web, machines.iter(), now);
    let checks = by_check(&rows);
    let failing = checks
        .iter()
        .filter(|check| !check.fail.is_empty() || !check.unknown.is_empty())
        .count();
    let mut body = String::new();
    let headline = match failing {
        0 => "Every check passes on every machine".to_string(),
        1 => format!("1 of {} checks does not pass everywhere", checks.len()),
        n => format!("{n} of {} checks do not pass everywhere", checks.len()),
    };
    heading(&mut body, "Checks", &headline, "");
    metrics(
        &mut body,
        &[
            Card {
                label: "Checks",
                value: checks.len(),
                class: "all",
                href: None,
            },
            Card {
                label: "Not passing somewhere",
                value: failing,
                class: if failing > 0 { "fail" } else { "pass" },
                href: None,
            },
            Card {
                label: "Machines reporting",
                value: rows.iter().filter(|row| row.latest.is_some()).count(),
                class: "all",
                href: Some("/".to_string()),
            },
        ],
    );
    let _ = write!(body, "<section id=\"checks\"><p class=\"intro\">{CHECKS_INTRO}</p>");
    checks_table(&mut body, &rows, true);
    body.push_str("</section>");
    Ok(Some(page("Checks", "/checks", &[], Some(viewer), &body)))
}

/// One check across the machines: those not passing it, longest first, with what to do, then those passing it.
pub(super) fn render_check(web: &Web, viewer: &Viewer, name: &str) -> Result<Option<String>, String> {
    if !viewer.admin {
        return Ok(None);
    }
    let machines = machines::read(&web.machines)?;
    let now = Timestamp::now();
    let rows = rows(web, machines.iter(), now);
    let mut not_passing: Vec<(&Row, &Finding, bool)> = rows
        .iter()
        .filter_map(|row| row.not_passing(name).map(|(finding, due)| (row, finding, due)))
        .collect();
    let passing: Vec<&Row> = rows
        .iter()
        .filter(|row| {
            row.latest.as_ref().is_some_and(|latest| {
                latest
                    .checks
                    .iter()
                    .any(|check| check.name == name && check.status == Status::Pass)
            })
        })
        .collect();
    let about = checks::about(name);
    if not_passing.is_empty() && passing.is_empty() && about.is_none() {
        return Ok(None);
    }
    let since = |finding: &Finding| match finding {
        Finding::Check { since, .. } => Some(*since),
        _ => None,
    };
    not_passing.sort_by_key(|(_, finding, due)| (!due, since(finding)));
    let count = |due: bool, status: Status| {
        not_passing
            .iter()
            .filter(|(_, finding, is_due)| {
                *is_due == due && matches!(finding, Finding::Check { status: found, .. } if *found == status)
            })
            .count()
    };
    let within_grace = not_passing.iter().filter(|(_, _, due)| !due).count();

    let mut body = String::new();
    let due = not_passing.iter().filter(|(_, _, due)| *due).count();
    let machines = |count: usize| match count {
        1 => "1 machine".to_string(),
        n => format!("{n} machines"),
    };
    heading(
        &mut body,
        "Check",
        &escape(name),
        &format!(
            "Not passing on {}, {due} beyond its grace; passing on {}.",
            machines(not_passing.len()),
            machines(passing.len())
        ),
    );
    metrics(
        &mut body,
        &[
            Card {
                label: "Failing",
                value: count(true, Status::Fail),
                class: if count(true, Status::Fail) > 0 { "fail" } else { "pass" },
                href: None,
            },
            Card {
                label: "Could not run",
                value: count(true, Status::Unknown),
                class: if count(true, Status::Unknown) > 0 {
                    "wait"
                } else {
                    "pass"
                },
                href: None,
            },
            Card {
                label: "Within grace",
                value: within_grace,
                class: "all",
                href: None,
            },
            Card {
                label: "Passing",
                value: passing.len(),
                class: "pass",
                href: None,
            },
        ],
    );
    let mut intro = match about {
        Some(about) => format!("Passes when {about}."),
        None => "Not a check this version of the collector knows.".to_string(),
    };
    if let Some(remedy) = review::remedy(name) {
        let tag = if remedy.starts_with("sudo ") { "code" } else { "em" };
        let _ = write!(
            intro,
            " To do on a machine that does not pass it: <{tag}>{}</{tag}>.",
            escape(remedy)
        );
    }
    section(&mut body, "not-passing", "Not passing", &intro);
    if not_passing.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
    } else {
        body.push_str("<div class=\"table\"><table><thead><tr><th>Machine</th><th>State</th></tr></thead><tbody>");
        for (row, finding, due) in &not_passing {
            // the name of the check is the page: the state takes its place
            let (class, state) = match (due, finding) {
                (false, _) => ("grace", "within grace"),
                (
                    true,
                    Finding::Check {
                        status: Status::Unknown,
                        ..
                    },
                ) => ("unknown", "could not run"),
                (true, _) => ("fail", "failing"),
            };
            let (since, detail) = match finding {
                Finding::Check { since, detail, .. } => (
                    format!(
                        "<span class=\"since\" title=\"since {} UTC\">for {}</span>",
                        minutes(*since),
                        for_how_long(*since, now)
                    ),
                    escape(detail),
                ),
                _ => (String::new(), String::new()),
            };
            let _ = write!(
                body,
                "<tr class=\"{}\"><td><a href=\"/machines/{name}\">{name}</a><a class=\"owner\" href=\"/people/{}\">{}</a>\
                 </td><td data-label=\"State\"><ul class=\"findings\"><li><span class=\"chip {class}\">{state}</span> \
                 {since} <span class=\"detail\">{detail}</span></li></ul></td></tr>",
                if *due { "attention" } else { "ok" },
                url_encode(&row.machine.owner),
                escape(&row.machine.owner),
                name = escape(&row.machine.name),
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");
    section(
        &mut body,
        "passing",
        "Passing",
        "The machines whose latest report passes it.",
    );
    match passing.is_empty() {
        true => body.push_str("<p class=\"empty\">None.</p>"),
        false => {
            let pills: Vec<String> = passing.iter().map(|row| machine_pill(row, "")).collect();
            let _ = write!(body, "<p class=\"pills\">{}</p>", pills.join(" "));
        }
    }
    body.push_str("</section>");
    Ok(Some(page(
        name,
        "/checks",
        &[("not-passing", "Not passing"), ("passing", "Passing")],
        Some(viewer),
        &body,
    )))
}

pub(super) fn render_machine(web: &Web, viewer: &Viewer, name: &str) -> Result<Option<String>, String> {
    let machines = machines::read(&web.machines)?;
    // someone else's machine is as missing as one not on the list: its name tells nothing
    let Some(machine) = machines
        .iter()
        .find(|machine| machine.name == name && (viewer.admin || machine.owner.eq_ignore_ascii_case(&viewer.email)))
    else {
        return Ok(None);
    };
    let now = Timestamp::now();
    let review::Reviewed {
        reports,
        mut findings,
        within_grace,
    } = review::reviewed(&web.reports, machine, now);
    // what only the admins can deal with, as in the reminders
    if !viewer.admin {
        findings.retain(Finding::for_owner);
    }
    let kind = Kind::of(reports.first());

    let latest = reports.first();
    let mut summaries: Vec<Summary> = std::fs::read_dir(web.reports.join(&machine.name).join("daily"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|entry| serde_json::from_slice(&std::fs::read(entry.path()).ok()?).ok())
        .collect();
    summaries.sort_by_key(|summary| Reverse(summary.date));

    let mut body = String::new();
    // the types are for the admins
    let kind_name = match viewer.admin {
        true => format!("<a href=\"/types/{kind}\">{kind}</a>", kind = kind.slug()),
        false => kind.slug().to_string(),
    };
    let summary = match latest {
        None => "No report yet.".to_string(),
        Some(latest) => {
            let checks = findings
                .iter()
                .filter(|finding| matches!(finding, Finding::Check { .. }))
                .count();
            let mut parts = vec![
                match checks {
                    0 => "No check to fix".to_string(),
                    1 => "1 check to fix".to_string(),
                    n => format!("{n} checks to fix"),
                },
                format!(
                    "{} passing",
                    latest
                        .checks
                        .iter()
                        .filter(|check| check.status == Status::Pass)
                        .count()
                ),
            ];
            if !within_grace.is_empty() {
                parts.push(format!("{} within grace", within_grace.len()));
            }
            let system = match latest.os.pretty_name.is_empty() {
                true => String::new(),
                false => format!(", {}", escape(&latest.os.pretty_name)),
            };
            format!(
                "{}. Last report {}{system}.",
                parts.join(", "),
                ago(latest.taken_at, now)
            )
        }
    };
    heading(
        &mut body,
        &format!(
            "Machine · {kind_name} · <a href=\"/people/{}\">{}</a>",
            url_encode(&machine.owner),
            escape(&machine.owner)
        ),
        &escape(&machine.name),
        &summary,
    );

    // one square a day: the most checks not passing in a report of the day, from the reports or else the summaries
    let today = jiff::tz::TimeZone::UTC.to_datetime(now).date();
    let days: Vec<jiff::civil::Date> = (0..30i64)
        .rev()
        .map(|back| today - jiff::Span::new().days(back))
        .collect();
    body.push_str(
        "<section id=\"days\" class=\"days\" aria-label=\"Last 30 days\"><div class=\"days-head\">\
         <span>Last 30 days, one square a day</span><span class=\"days-legend\"><span class=\"day pass\"></span>all \
         passing <span class=\"day fail\"></span>something not passing <span class=\"day none\"></span>no report</span>\
         </div><ol>",
    );
    for day in &days {
        let not_passing = reports
            .iter()
            .filter(|report| jiff::tz::TimeZone::UTC.to_datetime(report.taken_at).date() == *day)
            .map(|report| {
                report
                    .checks
                    .iter()
                    .filter(|check| check.status != Status::Pass)
                    .count()
            })
            .max()
            .or_else(|| {
                summaries.iter().find(|summary| summary.date == *day).map(|summary| {
                    summary
                        .checks
                        .values()
                        .filter(|status| **status != Status::Pass)
                        .count()
                })
            });
        let (class, title, count) = match not_passing {
            None => ("none", "no report".to_string(), String::new()),
            Some(0) => ("pass", "every check passes".to_string(), String::new()),
            Some(1) => ("fail", "1 check not passing".to_string(), "1".to_string()),
            Some(n) => ("fail", format!("{n} checks not passing"), n.to_string()),
        };
        let _ = write!(body, "<li class=\"day {class}\" title=\"{day}: {title}\">{count}</li>");
    }
    let _ = write!(
        body,
        "</ol><div class=\"days-ends\"><span>{}</span><span>today</span></div></section>",
        days[0].strftime("%-d %B")
    );

    body.push_str("<div class=\"columns\"><section id=\"fix\" class=\"fix\"><h2>To fix</h2>");
    if findings.is_empty() && within_grace.is_empty() {
        body.push_str("<p class=\"card ok\">Nothing needs attention.</p>");
    }
    for (finding, due) in findings
        .iter()
        .map(|finding| (finding, true))
        .chain(within_grace.iter().map(|finding| (finding, false)))
    {
        let lasting = |words: &str, since: Timestamp| {
            format!(
                "<span class=\"lasting\" title=\"since {} UTC\">{words} {}</span>",
                minutes(since),
                for_how_long(since, now)
            )
        };
        let (class, title, lasting, detail) = match finding {
            Finding::Check {
                name,
                status,
                since,
                detail,
            } => {
                let (class, words) = match (status, due) {
                    (Status::Unknown, _) => ("card unknown", "Could not run for"),
                    (_, true) => ("card", "Not passing for"),
                    (_, false) => ("card grace", "Within its grace, not passing for"),
                };
                (
                    class,
                    check_name(name, viewer.admin),
                    lasting(words, *since),
                    escape(detail),
                )
            }
            Finding::Silent { since } => (
                "card",
                "No report".to_string(),
                lasting("Silent for", *since),
                String::new(),
            ),
            Finding::Never => (
                "card",
                "Never reported".to_string(),
                String::new(),
                "No report has arrived from this machine.".to_string(),
            ),
            Finding::Future { at } => (
                "card",
                "Clock ahead".to_string(),
                String::new(),
                format!("A report stamped {} UTC, more than an hour ahead.", minutes(*at)),
            ),
            Finding::Unreadable { path, error } => (
                "card",
                "Unreadable report".to_string(),
                String::new(),
                format!("{}: {}", escape(&path.display().to_string()), escape(error)),
            ),
        };
        let _ = write!(
            body,
            "<div class=\"{class}\"><div class=\"card-head\"><h3>{title}</h3>{lasting}</div>"
        );
        if !detail.is_empty() {
            let _ = write!(body, "<p class=\"detail\">{detail}</p>");
        }
        match finding.remedy() {
            Some(command) if command.starts_with("sudo ") => {
                let _ = write!(
                    body,
                    "<pre class=\"command\"><span aria-hidden=\"true\">$ </span>{}</pre>",
                    escape(command)
                );
            }
            Some(remedy) => {
                let _ = write!(body, "<p class=\"remedy\">To do: {}</p>", escape(remedy));
            }
            None => {}
        }
        body.push_str("</div>");
    }
    if let Some(latest) = latest {
        let passing: Vec<String> = latest
            .checks
            .iter()
            .filter(|check| check.status == Status::Pass)
            .map(|check| check_name(&check.name, viewer.admin))
            .collect();
        if !passing.is_empty() {
            let _ = write!(body, "<h2>Passing</h2><p class=\"passing\">{}</p>", passing.join(" "));
        }
    }
    body.push_str("</section><aside id=\"hardware\"><h2>Hardware</h2>");
    match latest {
        None => body.push_str("<p class=\"empty\">No reports.</p>"),
        Some(latest) if latest.hardware.cpu.is_empty() => {
            body.push_str("<p class=\"empty\">The agent of the latest report does not send the hardware.</p>")
        }
        Some(latest) => {
            let hardware = &latest.hardware;
            let joined = |parts: [&str; 2], separator: &str| {
                parts
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(separator)
            };
            let flaws = hardware
                .cpu_vulnerabilities
                .values()
                .filter(|state| state.as_str() == "Not affected")
                .count();
            body.push_str("<dl class=\"facts\">");
            for (label, value) in [
                ("Manufacturer", hardware.vendor.clone()),
                ("Model", joined([&hardware.product, &hardware.product_version], " ")),
                ("Board", hardware.board.clone()),
                ("BIOS", joined([&hardware.bios_version, &hardware.bios_date], ", ")),
                ("CPU", format!("{}, {} threads", hardware.cpu, hardware.cpu_threads)),
                ("Microcode", hardware.microcode.clone()),
                ("Memory", gib(hardware.memory_kib)),
                (
                    "CPU flaws",
                    format!("{flaws} of {} do not affect it", hardware.cpu_vulnerabilities.len()),
                ),
            ] {
                if !value.is_empty() {
                    let _ = write!(body, "<div><dt>{label}</dt><dd>{}</dd></div>", escape(&value));
                }
            }
            body.push_str("</dl>");
        }
    }
    if let Some(latest) = latest {
        let chassis = latest
            .chassis_type
            .map(|chassis| format!(" (chassis type {chassis})"))
            .unwrap_or_default();
        let _ = write!(
            body,
            "<h2>Report</h2><dl class=\"facts\"><div><dt>Taken</dt><dd>{} ({})</dd></div>\
             <div><dt>Hostname</dt><dd>{}</dd></div><div><dt>System</dt><dd>{}</dd></div>\
             <div><dt>Kernel</dt><dd>{}</dd></div><div><dt>Agent</dt><dd>{}</dd></div>\
             <div><dt>Type</dt><dd>{}{chassis}</dd></div></dl>",
            minutes(latest.taken_at),
            ago(latest.taken_at, now),
            escape(&latest.hostname),
            escape(&latest.os.pretty_name),
            escape(&latest.kernel),
            escape(&latest.agent),
            kind.slug(),
        );
    }
    body.push_str("<p class=\"quiet\">Posture measures the machine, not the work done on it.</p></aside></div>");

    section(
        &mut body,
        "latest",
        "Latest report",
        "Every check of the latest report, those not passing first, with what the agent found and what to do.",
    );
    match latest {
        None => body.push_str("<p class=\"empty\">No reports.</p>"),
        Some(latest) => {
            body.push_str(
                "<div class=\"table\"><table><thead><tr><th>Check</th><th>Outcome</th><th>Since</th><th>Detail</th>\
                 </tr></thead><tbody>",
            );
            let mut checks: Vec<_> = latest.checks.iter().collect();
            checks.sort_by_key(|check| check.status == Status::Pass);
            for check in checks {
                let not_passing = not_passing(&findings, &within_grace, &check.name);
                let (outcome, since, remedy) = match (check.status, not_passing) {
                    (Status::Pass, _) => ("pass", String::new(), String::new()),
                    (status, Some((finding, due))) => {
                        let outcome = match (due, status) {
                            (_, Status::Unknown) => "could not run",
                            (false, _) => "within grace",
                            (true, _) => "fail",
                        };
                        let since = match finding {
                            Finding::Check { since, .. } => format!(
                                "<span title=\"since {} UTC\">for {}</span>",
                                minutes(*since),
                                for_how_long(*since, now)
                            ),
                            _ => String::new(),
                        };
                        (outcome, since, remedy_html(finding.remedy()))
                    }
                    (Status::Unknown, None) => ("could not run", String::new(), String::new()),
                    (_, None) => ("fail", String::new(), String::new()),
                };
                let class = match outcome {
                    "pass" => "pass",
                    "within grace" => "grace",
                    "could not run" => "unknown",
                    _ => "fail",
                };
                let _ = write!(
                    body,
                    "<tr class=\"{}\"><td>{}</td><td data-label=\"Outcome\"><span class=\"chip {class}\">{outcome}</span>\
                     </td><td class=\"time\" data-label=\"Since\">{since}</td>\
                     <td class=\"detail\" data-label=\"Detail\">{}{remedy}</td></tr>",
                    if check.status == Status::Pass {
                        "ok passed"
                    } else {
                        "attention"
                    },
                    check_name(&check.name, viewer.admin),
                    escape(&check.detail),
                );
            }
            body.push_str("</tbody></table></div>");
        }
    }
    body.push_str("</section>");

    section(
        &mut body,
        "devices",
        "Devices and CPU flaws",
        "What the latest report says the machine is made of, as the firmware, the kernel and the drivers describe it.",
    );
    match latest {
        None => body.push_str("<p class=\"empty\">No reports.</p>"),
        Some(latest) if latest.hardware.cpu.is_empty() => {
            body.push_str("<p class=\"empty\">The agent of the latest report does not send the hardware.</p>")
        }
        Some(latest) => devices(&mut body, latest),
    }
    body.push_str("</section>");

    section(
        &mut body,
        "listening",
        "Listening ports",
        "The TCP ports open to the network on the machine itself in the latest report, without those on loopback, and \
         whether on every address of the machine or on one: the firewall decides who reaches them. The addresses \
         are not reported.",
    );
    match reports.first().map(Report::ports) {
        None => body.push_str("<p class=\"empty\">No reports.</p>"),
        Some(None) => body.push_str(
            "<p class=\"empty\">Not in the latest report: an agent older than them, or one that could not read \
                 <code>/proc/net/tcp</code>.</p>",
        ),
        Some(Some(listening)) if listening.is_empty() => body.push_str("<p class=\"empty\">None.</p>"),
        Some(Some(listening)) => {
            body.push_str("<p>");
            for port in listening {
                let _ = write!(
                    body,
                    "<span class=\"chip port\">{} · {}</span>",
                    port.port,
                    if port.everywhere {
                        "every address"
                    } else {
                        "one address"
                    }
                );
            }
            body.push_str("</p>");
        }
    }
    body.push_str("</section>");

    section(
        &mut body,
        "history",
        "Last thirty days",
        "Consecutive reports with the same checks not passing make one row, newest first.",
    );
    if reports.is_empty() {
        body.push_str("<p class=\"empty\">No reports.</p>");
    } else {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>From</th><th>To</th><th class=\"number\">Reports</th>\
             <th>Not passing</th></tr></thead><tbody>",
        );
        let state = |report: &Report| not_passing_chips(report.checks.iter().map(|check| (&check.name, check.status)));
        let mut runs: Vec<(Timestamp, Timestamp, usize, String)> = Vec::new();
        for report in &reports {
            let current = state(report);
            match runs.last_mut() {
                Some((oldest, _, count, last)) if *last == current => {
                    *oldest = report.taken_at;
                    *count += 1;
                }
                _ => runs.push((report.taken_at, report.taken_at, 1, current)),
            }
        }
        for (oldest, newest, count, state) in &runs {
            let _ = write!(
                body,
                "<tr><td class=\"time\">{}</td><td class=\"time\" data-label=\"To\">{}</td>\
                 <td class=\"number\" data-label=\"Reports\">{count}</td><td data-label=\"Not passing\">{state}</td></tr>",
                minutes(*oldest),
                minutes(*newest)
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");

    section(
        &mut body,
        "daily",
        "Daily summaries",
        "Older than thirty days: the worst outcome of each check in the day.",
    );
    if summaries.is_empty() {
        body.push_str("<p class=\"empty\">None yet.</p>");
    } else {
        body.push_str("<div class=\"table\"><table><thead><tr><th>Day</th><th>Not passing</th></tr></thead><tbody>");
        for summary in &summaries {
            let _ = write!(
                body,
                "<tr><td class=\"time\">{}</td><td data-label=\"Not passing\">{}</td></tr>",
                summary.date,
                not_passing_chips(summary.checks.iter().map(|(name, status)| (name, *status)))
            );
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");
    Ok(Some(page(
        &machine.name,
        "/",
        &[
            ("fix", "To fix"),
            ("hardware", "Hardware"),
            ("latest", "Latest report"),
            ("devices", "Devices"),
            ("listening", "Listening ports"),
            ("history", "Last thirty days"),
            ("daily", "Daily summaries"),
        ],
        Some(viewer),
        &body,
    )))
}

fn gib(kib: u64) -> String {
    format!("{:.1} GiB", kib as f64 / (1024.0 * 1024.0))
}

/// The graphics and network cards and the CPU flaws, from the hardware of the latest report.
fn devices(body: &mut String, latest: &Report) {
    let hardware = &latest.hardware;
    body.push_str("<h3>Graphics</h3>");
    if hardware.gpus.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
    } else {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>Model</th><th>Driver</th><th class=\"number\">Memory</th></tr>\
             </thead><tbody>",
        );
        for gpu in &hardware.gpus {
            let _ = write!(
                body,
                "<tr><td>{}</td><td data-label=\"Driver\">{}</td><td class=\"number\" data-label=\"Memory\">{}</td></tr>",
                escape(&gpu.name),
                escape(&gpu.driver),
                gpu.memory_mib
                    .map(|mib| gib(mib * 1024))
                    .unwrap_or_else(|| "shared or not told".to_string()),
            );
        }
        body.push_str("</tbody></table></div>");
    }

    body.push_str("<h3>Network cards</h3>");
    if hardware.nics.is_empty() {
        body.push_str("<p class=\"empty\">None.</p>");
    } else {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>Interface</th><th>Model</th><th>Driver</th><th>MAC address</th>\
             <th>Link</th></tr></thead><tbody>",
        );
        for nic in &hardware.nics {
            let _ = write!(
                body,
                "<tr><td>{}</td><td data-label=\"Model\">{}</td><td data-label=\"Driver\">{}</td>\
                 <td data-label=\"MAC address\">{}</td><td data-label=\"Link\">{}</td></tr>",
                escape(&nic.interface),
                escape(&nic.name),
                escape(&nic.driver),
                escape(&nic.mac),
                if nic.wireless { "wireless" } else { "wired" },
            );
        }
        body.push_str("</tbody></table></div>");
    }

    let mut flaws: Vec<(&String, &String)> = hardware
        .cpu_vulnerabilities
        .iter()
        .filter(|(_, state)| state.as_str() != "Not affected")
        .collect();
    flaws.sort_by_key(|(_, state)| !state.starts_with("Vulnerable"));
    let _ = write!(
        body,
        "<h3>CPU flaws</h3><p class=\"empty\">{} of the {} flaws the kernel knows do not affect this CPU.</p>",
        hardware.cpu_vulnerabilities.len() - flaws.len(),
        hardware.cpu_vulnerabilities.len(),
    );
    if !flaws.is_empty() {
        body.push_str(
            "<div class=\"table\"><table><thead><tr><th>Flaw</th><th>State</th><th>Detail</th></tr></thead><tbody>",
        );
        for (name, state) in flaws {
            let vulnerable = state.starts_with("Vulnerable");
            let _ = write!(
                body,
                "<tr class=\"{}\"><td>{}</td><td data-label=\"State\"><span class=\"chip {}\">{}</span></td>\
                 <td class=\"detail\" data-label=\"Detail\">{}</td></tr>",
                if vulnerable { "attention" } else { "ok" },
                escape(name),
                if vulnerable { "fail" } else { "pass" },
                if vulnerable { "vulnerable" } else { "mitigated" },
                escape(state),
            );
        }
        body.push_str("</tbody></table></div>");
    }
}

/// A time to the minute, in UTC.
fn minutes(at: Timestamp) -> String {
    at.strftime("%Y-%m-%d %H:%M").to_string()
}

fn not_passing_chips<'a>(checks: impl Iterator<Item = (&'a String, Status)>) -> String {
    let failing: Vec<String> = checks
        .filter(|(_, status)| *status != Status::Pass)
        .map(|(name, status)| {
            format!(
                "<span class=\"chip check {}\">{}</span>",
                status_class(status),
                escape(name)
            )
        })
        .collect();
    if failing.is_empty() {
        "<span class=\"chip pass\">all pass</span>".to_string()
    } else {
        failing.join(" ")
    }
}

fn status_class(status: Status) -> &'static str {
    match status {
        Status::Pass => "pass",
        Status::Fail => "fail",
        Status::Unknown => "unknown",
    }
}

pub(crate) fn for_how_long(since: Timestamp, now: Timestamp) -> String {
    let minutes = now.duration_since(since).as_secs().max(0) / 60;
    match minutes {
        ..1 => "less than a minute".to_string(),
        1..60 => format!("{minutes} min"),
        60..2880 => format!("{} h", minutes / 60),
        _ => format!("{} days", minutes / 1440),
    }
}

fn ago(then: Timestamp, now: Timestamp) -> String {
    match now.duration_since(then).as_secs() < 60 {
        true => "just now".to_string(),
        false => format!("{} ago", for_how_long(then, now)),
    }
}

/// How long ago, with the time itself on hover.
fn when(at: Timestamp, now: Timestamp) -> String {
    format!(
        "<time datetime=\"{at}\" title=\"{} UTC\">{}</time>",
        minutes(at),
        ago(at, now)
    )
}

pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// The head of a page: an eyebrow over the headline, and a line that sums it up. All three are markup.
fn heading(body: &mut String, eyebrow: &str, headline: &str, summary: &str) {
    let _ = write!(
        body,
        "<div class=\"heading\"><p class=\"eyebrow\">{eyebrow}</p><h1>{headline}</h1>"
    );
    if !summary.is_empty() {
        let _ = write!(body, "<p class=\"summary\">{summary}</p>");
    }
    body.push_str("</div>");
}

/// The page around a body: the views in the header for a signed-in viewer, and links to the sections of the page.
/// Without a viewer, the page of a message before the login.
pub(super) fn page(title: &str, view: &str, sections: &[(&str, &str)], viewer: Option<&Viewer>, body: &str) -> String {
    let mut html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{} · Posture</title>\
         <link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"stylesheet\" href=\"/posture.css\"></head><body><header>\
         <a class=\"brand\" href=\"/\"><img src=\"/favicon.ico\" alt=\"\">Posture</a>",
        escape(title)
    );
    if let Some(viewer) = viewer {
        html.push_str("<nav class=\"views\">");
        let views: &[(&str, &str)] = match viewer.admin {
            true => &[
                ("/", "Machines"),
                ("/people", "People"),
                ("/types", "Types"),
                ("/checks", "Checks"),
            ],
            false => &[("/", "Machines")],
        };
        for &(href, label) in views {
            let current = if href == view { " aria-current=\"page\"" } else { "" };
            let _ = write!(html, "<a href=\"{href}\"{current}>{label}</a>");
        }
        let _ = write!(
            html,
            "</nav><p class=\"meta\">times are UTC<a class=\"sign-out\" href=\"/logout\" title=\"Sign out {}\" \
             aria-label=\"Sign out\"><svg aria-hidden=\"true\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" \
             stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 \
             2-2h4\"/><path d=\"m16 17 5-5-5-5M21 12H9\"/></svg></a></p>",
            escape(&viewer.email)
        );
    }
    if !sections.is_empty() {
        html.push_str("<nav class=\"sections\">");
        for (id, label) in sections {
            let _ = write!(html, "<a href=\"#{id}\">{label}</a>");
        }
        html.push_str("</nav>");
    }
    let _ = write!(html, "</header><main>{body}</main></body></html>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Check;
    use std::path::Path;

    fn web(dir: &Path, machines: &str) -> Web {
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        std::fs::write(dir.join("machines"), machines).unwrap();
        Web {
            reports: dir.join("reports"),
            machines: dir.join("machines"),
            login: super::super::Login {
                client_id: String::new(),
                client_secret: String::new(),
                public_url: String::new(),
                admins: dir.join("admins"),
                domain: None,
            },
            key: aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"test"),
        }
    }

    fn admin() -> Viewer {
        Viewer {
            email: "admin@optionfactory.net".to_string(),
            admin: true,
        }
    }

    fn write_report(web: &Web, machine: &str, chassis_type: Option<u8>, firewall: Status) {
        let taken_at = Timestamp::now().round(jiff::Unit::Second).unwrap();
        let report = Report {
            agent: "posture test".to_string(),
            taken_at,
            hostname: machine.to_string(),
            machine_id: String::new(),
            os: Default::default(),
            kernel: String::new(),
            chassis_type,
            hardware: Default::default(),
            listening: None,
            listening_ports: None,
            checks: vec![Check::new("firewall", firewall, "inactive")],
        };
        let dir = web.reports.join(machine);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{}.json", taken_at.strftime("%Y%m%dT%H%M%SZ"))),
            serde_json::to_vec(&report).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn a_pending_hostname_is_never_markup_even_from_an_older_collector() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-pending-{}", std::process::id()));
        let web = web(&dir, "");
        // as an older collector wrote it, before hostnames were cleaned
        let pending = machines::pending_dir(&web.reports);
        std::fs::create_dir_all(&pending).unwrap();
        std::fs::write(
            pending.join(format!("{}.json", "0".repeat(64))),
            r#"{"hostname":"<script>alert(1)</script>","machine_id":"id","first_seen":"2026-11-20T10:00:00Z"}"#,
        )
        .unwrap();

        let page = render_overview(&web, &admin(), None).unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!page.contains("<script>") && !page.contains("alert(1)"));
        assert!(page.contains("<td>invalid</td>"));
    }

    #[test]
    fn a_person_sees_their_machines_and_a_type_its_machines() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-views-{}", std::process::id()));
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let web = web(
            &dir,
            &format!(
                "kup mario.rossi@optionfactory.net {a}\nbox mario.rossi@optionfactory.net {b}\n\
                 lap luigi.verdi@optionfactory.net {c}\n"
            ),
        );
        write_report(&web, "kup", Some(10), Status::Pass);
        write_report(&web, "box", Some(3), Status::Fail);
        write_report(&web, "lap", Some(9), Status::Pass);
        let machines_on = |page: Option<String>| {
            let page = page.unwrap();
            ["kup", "box", "lap"]
                .into_iter()
                .filter(|name| page.contains(&format!("href=\"/machines/{name}\"")))
                .collect::<Vec<_>>()
        };

        let mario = render_person(&web, &admin(), "Mario.Rossi@optionfactory.net", None).unwrap();
        let laptops = render_kind(&web, &admin(), "laptop", None).unwrap();
        let workstations = render_kind(&web, &admin(), "workstation", None).unwrap();
        let nobody = render_person(&web, &admin(), "nobody@optionfactory.net", None).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(machines_on(mario), ["kup", "box"]);
        assert_eq!(machines_on(laptops), ["kup", "lap"]);
        assert_eq!(machines_on(workstations), ["box"]);
        assert!(nobody.is_none());
    }

    #[test]
    fn the_silent_filter_lists_only_the_machines_without_a_report_for_a_week() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-silent-{}", std::process::id()));
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let web = web(
            &dir,
            &format!(
                "kup mario.rossi@optionfactory.net {a}\nbox mario.rossi@optionfactory.net {b}\n\
                 lap luigi.verdi@optionfactory.net {c}\n"
            ),
        );
        write_report(&web, "kup", Some(10), Status::Pass);
        write_report(&web, "box", Some(3), Status::Fail);
        // lap never reported

        let page = render_overview(&web, &admin(), Some("silent")).unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let (machines, _) = page.split_once("id=\"checks\"").unwrap();
        assert!(machines.contains("href=\"/machines/lap\""));
        assert!(!machines.contains("href=\"/machines/kup\"") && !machines.contains("href=\"/machines/box\""));
    }

    #[test]
    fn a_check_page_lists_the_machines_not_passing_it_then_those_passing() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-check-{}", std::process::id()));
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let web = web(
            &dir,
            &format!("kup mario.rossi@optionfactory.net {a}\nlap luigi.verdi@optionfactory.net {b}\n"),
        );
        write_report(&web, "kup", Some(10), Status::Fail);
        write_report(&web, "lap", Some(9), Status::Pass);

        let page = render_check(&web, &admin(), "firewall").unwrap().unwrap();
        let unknown = render_check(&web, &admin(), "<b>nope</b>").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let (not_passing, passing) = page.split_once("id=\"passing\"").unwrap();
        // failing for a moment only: shown, but within its grace
        assert!(not_passing.contains("href=\"/machines/kup\"") && not_passing.contains("within grace"));
        assert!(passing.contains("href=\"/machines/lap\"") && !passing.contains("kup"));
        assert!(unknown.is_none());
    }

    #[test]
    fn an_owner_sees_only_their_own_machines() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-owner-{}", std::process::id()));
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let web = web(
            &dir,
            &format!("kup mario.rossi@optionfactory.net {a}\nlap luigi.verdi@optionfactory.net {b}\n"),
        );
        write_report(&web, "kup", Some(10), Status::Pass);
        write_report(&web, "lap", Some(9), Status::Pass);
        let mario = Viewer {
            email: "mario.rossi@optionfactory.net".to_string(),
            admin: false,
        };

        let overview = render_overview(&web, &mario, None).unwrap().unwrap();
        let own = render_machine(&web, &mario, "kup").unwrap();
        let others = [
            render_machine(&web, &mario, "lap").unwrap(),
            render_person(&web, &mario, "luigi.verdi@optionfactory.net", None).unwrap(),
            render_people(&web, &mario).unwrap(),
            render_types(&web, &mario).unwrap(),
            render_kind(&web, &mario, "laptop", None).unwrap(),
            render_checks(&web, &mario).unwrap(),
            render_check(&web, &mario, "firewall").unwrap(),
        ];
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(overview.contains("href=\"/machines/kup\""));
        assert!(!overview.contains("href=\"/machines/lap\""));
        assert!(!overview.contains("href=\"/people\"") && !overview.contains("href=\"/checks"));
        assert!(own.is_some_and(|page| !page.contains("href=\"/types/")));
        assert!(others.iter().all(Option::is_none));
    }
}
