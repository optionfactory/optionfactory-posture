use crate::report::{Check, Report, Status};
use crate::review::{self, line};
use std::fmt::Write;

/// The checks of this machine, now, for the person at it: nothing is queued, sent or saved. Without root most checks
/// could not run, so it refuses instead of listing them.
pub fn status() -> Result<(), String> {
    let effective_uid = std::fs::read_to_string("/proc/self/status").ok().and_then(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1).map(str::to_string))
    });
    if effective_uid.as_deref() != Some("0") {
        return Err("the checks need root: run sudo optionfactory-posture status".to_string());
    }
    let report = Report::take();
    print!("{}", text(&report.hostname, &report.checks));
    Ok(())
}

/// For an 80 column terminal: the checks not passing first, each with its detail on one line and what to do, then the
/// names of the passing ones.
fn text(hostname: &str, checks: &[Check]) -> String {
    let (passing, to_fix): (Vec<&Check>, Vec<&Check>) = checks.iter().partition(|check| check.status == Status::Pass);
    let mut text = match to_fix.len() {
        0 => format!("{}: nothing to fix, {} passing\n", line(hostname), passing.len()),
        n => format!("{}: {n} to fix, {} passing\n", line(hostname), passing.len()),
    };
    for check in &to_fix {
        let (outcome, remedy) = match check.status {
            Status::Unknown => ("could not run", Some(review::COULD_NOT_RUN)),
            _ => ("failing", review::remedy(&check.name)),
        };
        let _ = writeln!(text, "\n{} {outcome}", line(&check.name));
        if !check.detail.is_empty() {
            let _ = writeln!(text, "  {}", line(&check.detail));
        }
        if let Some(remedy) = remedy {
            let _ = writeln!(text, "  to do: {remedy}");
        }
    }
    if let Some((last, others)) = passing.split_last() {
        let words = others
            .iter()
            .map(|check| format!("{},", line(&check.name)))
            .chain([line(&last.name)]);
        text.push('\n');
        let mut row = "passing:".to_string();
        for word in words {
            if row.chars().count() + 1 + word.chars().count() > 80 {
                let _ = writeln!(text, "{row}");
                row = format!("  {word}");
            } else {
                row = format!("{row} {word}");
            }
        }
        let _ = writeln!(text, "{row}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checks_to_fix_come_first_with_what_to_do() {
        let checks = [
            Check::new("os", Status::Pass, "Debian 13"),
            Check::new("firewall", Status::Fail, "inactive"),
            Check::new("disk-tang", Status::Unknown, "clevis: not found"),
            Check::new("journal", Status::Pass, "persistent"),
        ];
        assert_eq!(
            text("kup", &checks),
            "kup: 2 to fix, 2 passing\n\
             \n\
             firewall failing\n  inactive\n  to do: sudo ufw enable\n\
             \n\
             disk-tang could not run\n  clevis: not found\n  to do: the check could not run: ask IT\n\
             \n\
             passing: os, journal\n"
        );
    }

    #[test]
    fn a_detail_stays_on_its_line_and_the_passing_ones_fit_80_columns() {
        let mut checks: Vec<Check> = (0..20)
            .map(|i| Check::new(&format!("check-number-{i}"), Status::Pass, ""))
            .collect();
        checks.push(Check::new(
            "firewall",
            Status::Fail,
            "inactive\nfirewall passing\x1b[2J",
        ));
        let text = text("kup", &checks);
        assert!(text.contains("  inactive firewall passing [2J\n") && !text.contains('\x1b'));
        assert!(text.lines().all(|line| line.chars().count() <= 80));
        assert!(text.ends_with("check-number-19\n"));
    }
}
