use std::ffi::OsString;

/// What `--env-clean` keeps: enough for shells, terminals, locales and
/// toolchain lookup, nothing that usually carries a credential.
pub const BASELINE: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "TMPDIR",
    "TZ",
    "LANG",
    "LC_*",
    "TERM",
    "TERMINFO",
    "TERMINFO_DIRS",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORTERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
    "COLUMNS",
    "LINES",
    "SSL_CERT_FILE",
    "NIX_SSL_CERT_FILE",
    "DEVELOPER_DIR",
    "SDKROOT",
    "__CF_USER_TEXT_ENCODING",
];

pub fn filter(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    clean: bool,
    keep: &[String],
) -> Vec<(OsString, OsString)> {
    vars.into_iter()
        .filter(|(name, _)| {
            !clean
                || name.to_str().is_some_and(|name| {
                    BASELINE.iter().any(|pattern| matches(pattern, name))
                        || keep.iter().any(|pattern| matches(pattern, name))
                })
        })
        .collect()
}

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(clean: bool, keep: &[&str]) -> Vec<String> {
        let vars = [
            "PATH",
            "LC_ALL",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_REGION",
            "ANTHROPIC_API_KEY",
        ]
        .map(|name| (name.into(), "x".into()));
        let keep: Vec<String> = keep.iter().map(|k| k.to_string()).collect();
        filter(vars, clean, &keep)
            .into_iter()
            .map(|(name, _)| name.into_string().unwrap())
            .collect()
    }

    #[test]
    fn inherits_everything_by_default() {
        assert_eq!(names(false, &[]).len(), 5);
    }

    #[test]
    fn clean_keeps_the_baseline_and_what_was_asked_for() {
        assert_eq!(names(true, &[]), ["PATH", "LC_ALL"]);
        assert_eq!(
            names(true, &["ANTHROPIC_API_KEY"]),
            ["PATH", "LC_ALL", "ANTHROPIC_API_KEY"]
        );
        assert_eq!(
            names(true, &["AWS_*"]),
            ["PATH", "LC_ALL", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"]
        );
    }
}
