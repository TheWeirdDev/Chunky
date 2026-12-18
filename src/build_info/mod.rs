//! Build and host metadata, logged once at startup so bug reports and logs identify the exact
//! binary and environment. Build fields are stamped by `build.rs`.

#[cfg(test)]
mod epoch;
mod host;

use std::sync::LazyLock;

pub use host::HostInfo;

/// Optional cargo features and whether this binary was built with them.
const FEATURES: &[(&str, bool)] = &[("geoip", cfg!(feature = "geoip"))];

/// Facts fixed at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub commit: &'static str,
    pub date: &'static str,
    pub profile: &'static str,
    pub target: &'static str,
    pub rustc: &'static str,
}

pub const BUILD: BuildInfo = BuildInfo {
    name: env!("CARGO_PKG_NAME"),
    version: env!("CARGO_PKG_VERSION"),
    commit: env!("CHUNKY_GIT_COMMIT"),
    date: env!("CHUNKY_BUILD_DATE"),
    profile: env!("CHUNKY_BUILD_PROFILE"),
    target: env!("CHUNKY_BUILD_TARGET"),
    rustc: env!("CHUNKY_RUSTC_VERSION"),
};

/// Logs the build and host summary. Call once, right after the logger is initialised.
pub fn log_startup_banner() {
    log::info!("{}", build_line(&BUILD, &enabled_features(FEATURES)));
    log::info!("{}", host_line(&HostInfo::collect()));
}

/// Text after the binary name in `chunky --version`; `-V` keeps printing only the version.
/// The first line is the bare version, so `chunky --version | head -1` reads as before.
pub fn long_version() -> &'static str {
    static LONG_VERSION: LazyLock<String> =
        LazyLock::new(|| long_version_text(&BUILD, &enabled_features(FEATURES)));
    &LONG_VERSION
}

fn long_version_text(build: &BuildInfo, features: &[&str]) -> String {
    format!(
        "{}\ncommit:   {}\nbuilt:    {}\nprofile:  {}\ntarget:   {}\nrustc:    {}\nfeatures: {}",
        build.version,
        build.commit,
        build.date,
        build.profile,
        build.target,
        build.rustc,
        features_text(features)
    )
}

fn features_text(features: &[&str]) -> String {
    if features.is_empty() {
        "none".to_string()
    } else {
        features.join(",")
    }
}

fn enabled_features(features: &[(&'static str, bool)]) -> Vec<&'static str> {
    features
        .iter()
        .filter_map(|&(name, on)| on.then_some(name))
        .collect()
}

/// `chunky 0.3.0 (d1daa58c1f, built 2026-12-19T08:30:00Z) [release, x86_64-unknown-linux-gnu,
/// rustc 1.84.0 (...), features: geoip]`
fn build_line(build: &BuildInfo, features: &[&str]) -> String {
    format!(
        "{} {} ({}, built {}) [{}, {}, rustc {}, features: {}]",
        build.name,
        build.version,
        build.commit,
        build.date,
        build.profile,
        build.target,
        build.rustc,
        features_text(features)
    )
}

/// `Host: Linux 6.12.1 x86_64, 16 CPUs, 16 runtime workers, pid 4242`
fn host_line(host: &HostInfo) -> String {
    let count = |n: Option<usize>| n.map_or_else(|| "unknown".to_string(), |n| n.to_string());
    format!(
        "Host: {}, {} CPUs, {} runtime workers, pid {}",
        host.os,
        count(host.cpus),
        count(host.runtime_workers),
        host.pid
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: BuildInfo = BuildInfo {
        name: "chunky",
        version: "1.2.3",
        commit: "abcdef0123-dirty",
        date: "2026-12-19T08:30:00Z",
        profile: "release",
        target: "x86_64-unknown-linux-gnu",
        rustc: "1.84.0 (9fc6b4312 2025-01-07)",
    };

    #[test]
    fn build_line_lists_every_field() {
        assert_eq!(
            build_line(&SAMPLE, &["geoip"]),
            "chunky 1.2.3 (abcdef0123-dirty, built 2026-12-19T08:30:00Z) \
             [release, x86_64-unknown-linux-gnu, rustc 1.84.0 (9fc6b4312 2025-01-07), \
             features: geoip]"
        );
    }

    #[test]
    fn build_line_says_none_without_features() {
        assert!(build_line(&SAMPLE, &[]).ends_with("features: none]"));
    }

    #[test]
    fn build_line_joins_multiple_features() {
        assert!(build_line(&SAMPLE, &["a", "b"]).ends_with("features: a,b]"));
    }

    #[test]
    fn enabled_features_keeps_only_enabled_ones_in_order() {
        assert_eq!(
            enabled_features(&[("a", true), ("b", false), ("c", true)]),
            ["a", "c"]
        );
    }

    #[test]
    fn enabled_features_reflects_the_geoip_feature() {
        assert_eq!(
            enabled_features(FEATURES).contains(&"geoip"),
            cfg!(feature = "geoip")
        );
    }

    #[test]
    fn long_version_text_lists_every_field_under_the_version() {
        assert_eq!(
            long_version_text(&SAMPLE, &["geoip"]),
            "1.2.3\n\
             commit:   abcdef0123-dirty\n\
             built:    2026-12-19T08:30:00Z\n\
             profile:  release\n\
             target:   x86_64-unknown-linux-gnu\n\
             rustc:    1.84.0 (9fc6b4312 2025-01-07)\n\
             features: geoip"
        );
    }

    #[test]
    fn long_version_text_says_none_without_features() {
        assert!(long_version_text(&SAMPLE, &[]).ends_with("features: none"));
    }

    #[test]
    fn long_version_flag_prints_build_details() {
        use clap::Parser;
        let err = crate::args::Args::try_parse_from(["chunky", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        let out = err.to_string();
        assert!(
            out.starts_with(&format!("chunky {}\n", BUILD.version)),
            "{out}"
        );
        assert!(
            out.contains(&format!("commit:   {}\n", BUILD.commit)),
            "{out}"
        );
        assert!(
            out.contains(&format!("built:    {}\n", BUILD.date)),
            "{out}"
        );
    }

    #[test]
    fn short_version_flag_is_unchanged() {
        use clap::Parser;
        let err = crate::args::Args::try_parse_from(["chunky", "-V"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(err.to_string(), format!("chunky {}\n", BUILD.version));
    }

    #[test]
    fn host_line_formats_known_and_unknown_counts() {
        let host = HostInfo {
            os: "Linux 6.12.1 x86_64".to_string(),
            cpus: Some(16),
            runtime_workers: None,
            pid: 4242,
        };
        assert_eq!(
            host_line(&host),
            "Host: Linux 6.12.1 x86_64, 16 CPUs, unknown runtime workers, pid 4242"
        );
    }

    #[test]
    fn stamped_build_info_is_populated() {
        assert_eq!(BUILD.version, env!("CARGO_PKG_VERSION"));
        for (field, value) in [
            ("commit", BUILD.commit),
            ("date", BUILD.date),
            ("profile", BUILD.profile),
            ("target", BUILD.target),
            ("rustc", BUILD.rustc),
        ] {
            assert!(!value.is_empty(), "{field} is empty");
        }
        assert_ne!(BUILD.target, "unknown");
        assert_ne!(BUILD.profile, "unknown");
        assert_ne!(BUILD.rustc, "unknown");
    }

    #[test]
    fn stamped_build_date_is_rfc3339_utc() {
        let d = BUILD.date.as_bytes();
        assert_eq!(d.len(), 20, "{}", BUILD.date);
        for (i, &b) in d.iter().enumerate() {
            match i {
                4 | 7 => assert_eq!(b, b'-'),
                10 => assert_eq!(b, b'T'),
                13 | 16 => assert_eq!(b, b':'),
                19 => assert_eq!(b, b'Z'),
                _ => assert!(b.is_ascii_digit(), "{}", BUILD.date),
            }
        }
    }
}
