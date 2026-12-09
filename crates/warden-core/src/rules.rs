//! YARA rule management, built on YARA-X.

use crate::model::Severity;
use crate::obfuscate;
use std::fs;
use std::io;
use std::path::Path;
use yara_x::{Compiler, MetaValue, Rule, Rules};

static BUILTIN_RULES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/builtin.yar.enc"));

/// The text of Warden's built-in rules.
pub fn builtin_source() -> String {
    let raw = obfuscate::decode(BUILTIN_RULES).expect("built-in rules are valid");
    String::from_utf8(raw).expect("built-in rules are UTF-8")
}

/// Result of compiling a rule source leniently.
#[derive(Debug, Default)]
pub struct CompileStats {
    pub compiled: usize,
    pub skipped: usize,
}

/// A compiled rule set plus a count of its rules.
pub struct RuleSet {
    pub rules: Rules,
    pub count: usize,
}

impl RuleSet {
    /// Compile the built-in rules only.
    pub fn builtin() -> Self {
        let (rules, stats) = compile_sources(&[builtin_source()]);
        RuleSet {
            rules,
            count: stats.compiled,
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let raw = self.rules.serialize().map_err(|e| io::Error::other(e.to_string()))?;
        let mut data = (self.count as u64).to_le_bytes().to_vec();
        data.extend_from_slice(&raw);
        crate::paths::write_atomic(path, &obfuscate::encode(&data))
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let data = obfuscate::decode(&fs::read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if data.len() < 8 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "rule file is truncated"));
        }
        let count = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
        let rules =
            Rules::deserialize(&data[8..]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(RuleSet { rules, count })
    }
}

/// Compile several rule sources into one rule set. Rules that fail to compile
/// (for example, ones written for classic YARA that YARA-X rejects) are skipped
/// one at a time instead of failing the whole set.
pub fn compile_sources(sources: &[String]) -> (Rules, CompileStats) {
    let mut compiler = Compiler::new();
    compiler.relaxed_re_syntax(true);
    compiler.switch_all_warnings(false);
    let mut stats = CompileStats::default();

    for (i, src) in sources.iter().enumerate() {
        // Each source gets its own namespace so rule names cannot clash.
        compiler.new_namespace(&format!("src{i}"));
        let total = count_rules(src);
        if compiler.add_source(src.as_str()).is_ok() {
            stats.compiled += total;
            continue;
        }
        // The whole file failed: add rules one by one, keeping the imports.
        // A fresh namespace avoids clashes with anything the failed attempt
        // already registered.
        compiler.new_namespace(&format!("src{i}_fallback"));
        let (header, rules) = split_rules(src);
        for rule in rules {
            let one = format!("{header}\n{rule}");
            match compiler.add_source(one.as_str()) {
                Ok(_) => stats.compiled += 1,
                Err(_) => stats.skipped += 1,
            }
        }
    }
    (compiler.build(), stats)
}

fn count_rules(src: &str) -> usize {
    split_rules(src).1.len()
}

/// Split a YARA source into (import lines, individual rule texts).
///
/// A rule starts at a line beginning with `rule`, `private rule` or
/// `global rule` and runs until the next such line.
fn split_rules(src: &str) -> (String, Vec<String>) {
    let mut header = String::new();
    let mut rules: Vec<String> = Vec::new();
    let mut current: Option<String> = None;

    for line in src.lines() {
        let t = line.trim_start();
        if t.starts_with("import ") && current.is_none() {
            header.push_str(t);
            header.push('\n');
            continue;
        }
        let starts_rule = [
            "rule ",
            "private rule ",
            "global rule ",
            "global private rule ",
            "private global rule ",
        ]
        .iter()
        .any(|p| line.starts_with(p));
        if starts_rule {
            if let Some(r) = current.take() {
                rules.push(r);
            }
            current = Some(String::new());
        }
        if let Some(r) = current.as_mut() {
            r.push_str(line);
            r.push('\n');
        }
    }
    if let Some(r) = current {
        rules.push(r);
    }
    (header, rules)
}

/// Third-party rules that match common legitimate software and are ignored.
/// CAPE_Hijackloaderstub matches the small launcher that Squirrel-installed
/// apps (GitHub Desktop, Proton Mail, Discord and others) put in AppData.
const NOISY_RULES: &[&str] = &["CAPE_Hijackloaderstub"];

pub fn is_noisy(name: &str) -> bool {
    NOISY_RULES.iter().any(|r| name.eq_ignore_ascii_case(r))
}

/// Decide the severity of a matching rule from its metadata and name.
///
/// Order of precedence:
/// 1. `meta: severity = "malware" | "pup" | "suspicious"` (Warden's own rules)
/// 2. Name markers: hacking tools / PUA become PUP; generic "suspicious" or
///    "indicator" rules stay Suspicious.
/// 3. `meta: score` (YARA-Forge): 75 or more is Malware, lower is Suspicious.
/// 4. Anything else is treated as Malware (rule packs are malware-focused).
pub fn classify(rule: &Rule) -> Severity {
    let mut score: Option<i64> = None;
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("severity", MetaValue::String(s)) => match s.to_ascii_lowercase().as_str() {
                "malware" => return Severity::Malware,
                "pup" => return Severity::Pup,
                "suspicious" => return Severity::Suspicious,
                _ => {}
            },
            ("score", MetaValue::Integer(n)) => score = Some(n),
            _ => {}
        }
    }
    classify_name(rule.identifier(), score)
}

fn classify_name(name: &str, score: Option<i64>) -> Severity {
    let upper = name.to_ascii_uppercase();
    let has = |m: &str| upper.split('_').any(|part| part == m);
    if ["HKTL", "HACKTOOL", "PUA", "PUP", "ADWARE", "RISKWARE", "GRAYWARE"]
        .iter()
        .any(|m| has(m))
    {
        return Severity::Pup;
    }
    if ["SUSP", "SUSPICIOUS", "INDICATOR", "ANOMALY", "GEN", "OBFUS", "LOLBIN"]
        .iter()
        .any(|m| has(m))
    {
        return Severity::Suspicious;
    }
    match score {
        Some(s) if s < 75 => Severity::Suspicious,
        _ => Severity::Malware,
    }
}

/// The rule's `description` metadata, if any.
pub fn description(rule: &Rule) -> Option<String> {
    rule.metadata().find_map(|(k, v)| match (k, v) {
        ("description", MetaValue::String(s)) => Some(s.to_string()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let set = RuleSet::builtin();
        assert_eq!(set.count, 4);
    }

    #[test]
    fn bad_rules_are_skipped_not_fatal() {
        let src = "import \"pe\"\n\
            rule good { condition: pe.is_pe }\n\
            rule broken { condition: this is not yara }\n\
            rule good2 { strings: $a = \"x\" condition: $a }\n";
        let (_rules, stats) = compile_sources(&[src.to_string()]);
        assert_eq!(stats.compiled, 2);
        assert_eq!(stats.skipped, 1);
    }

    #[test]
    fn noisy_rules() {
        assert!(is_noisy("CAPE_Hijackloaderstub"));
        assert!(!is_noisy("MALPEDIA_Win_Emotet_Auto"));
    }

    #[test]
    fn name_classification() {
        assert_eq!(classify_name("SIGNATURE_BASE_HKTL_Mimikatz", Some(75)), Severity::Pup);
        assert_eq!(
            classify_name("DITEKSHEN_INDICATOR_Suspicious", Some(75)),
            Severity::Suspicious
        );
        assert_eq!(classify_name("MALPEDIA_Win_Emotet_Auto", Some(75)), Severity::Malware);
        assert_eq!(classify_name("X_Something", Some(65)), Severity::Suspicious);
    }

    #[test]
    fn save_and_load_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("r.db");
        RuleSet::builtin().save(&p).unwrap();
        let bytes = fs::read(&p).unwrap();
        assert!(!bytes.windows(14).any(|w| w == b"DownloadString"));
        assert_eq!(RuleSet::load(&p).unwrap().count, 4);
    }
}
