//! Checks the Windows hosts file for redirected or blocked important sites.

use crate::heuristics::Hit;
use crate::model::Severity;
use std::path::PathBuf;

pub fn hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(windir).join(r"System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Sites malware commonly redirects (to phish) or blocks (to stop updates
/// and security tools). Subdomains match too.
const WATCHED: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "live.com",
    "office.com",
    "bing.com",
    "google.com",
    "gmail.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "paypal.com",
    "ebay.com",
    "github.com",
    "discord.com",
    "steampowered.com",
    "steamcommunity.com",
    "roblox.com",
    "epicgames.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "coinbase.com",
    "binance.com",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "avast.com",
    "avg.com",
    "eset.com",
    "bitdefender.com",
    "norton.com",
    "mcafee.com",
    "sophos.com",
    "trendmicro.com",
    "abuse.ch",
];

fn is_watched(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    WATCHED.iter().any(|w| d == *w || d.ends_with(&format!(".{w}")))
}

fn is_blackhole(ip: &str) -> bool {
    matches!(ip, "127.0.0.1" | "0.0.0.0" | "::1" | "::" | "0:0:0:0:0:0:0:1") || ip.starts_with("127.")
}

/// Analyse hosts file text.
pub fn analyze(text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for domain in parts {
            if !is_watched(domain) {
                continue;
            }
            let detail = if is_blackhole(ip) {
                format!("Hosts file blocks {domain} (malware does this to stop updates or security tools)")
            } else {
                format!("Hosts file sends {domain} to {ip} instead of the real site")
            };
            hits.push(Hit {
                severity: Severity::Suspicious,
                check: "hosts",
                detail,
            });
        }
    }
    hits
}

pub fn scan() -> Vec<Hit> {
    std::fs::read(hosts_path())
        .map(|b| analyze(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_redirect_and_block() {
        let text = "# comment\n127.0.0.1 localhost\n\
            10.1.2.3  www.paypal.com\n\
            0.0.0.0 update.microsoft.com # block\n\
            192.168.1.5 nas.local\n";
        let hits = analyze(text);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].detail.contains("www.paypal.com"));
        assert!(hits[1].detail.contains("blocks"));
    }

    #[test]
    fn ignores_lookalike_domains() {
        assert!(analyze("1.2.3.4 notpaypal.com\n").is_empty());
    }
}
