use std::fs;
use std::path::Path;

use crate::shared::error::BurpResult;

pub enum PayloadSource {
    Wordlist(Vec<String>),
    Inline(Vec<String>),
    Range {
        start: u64,
        end: u64,
        step: u64,
        prefix: String,
        suffix: String,
    },
}

pub struct PayloadGenerator {
    sources: Vec<PayloadSource>,
    current_source: usize,
    current_index: usize,
}

impl Default for PayloadGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl PayloadGenerator {
    pub fn new() -> Self {
        Self {
            sources: Vec::new(),
            current_source: 0,
            current_index: 0,
        }
    }

    pub fn from_wordlist(path: &Path) -> BurpResult<Self> {
        let content = fs::read_to_string(path)
            .map_err(|e| crate::shared::error::BurpError::Payload(e.to_string()))?;

        let payloads: Vec<String> = content
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();

        Ok(Self {
            sources: vec![PayloadSource::Wordlist(payloads)],
            current_source: 0,
            current_index: 0,
        })
    }

    pub fn from_inline(comma_separated: &str) -> Self {
        let payloads: Vec<String> = comma_separated
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            sources: vec![PayloadSource::Inline(payloads)],
            current_source: 0,
            current_index: 0,
        }
    }

    pub fn from_range(start: u64, end: u64, step: u64, prefix: &str, suffix: &str) -> Self {
        Self {
            sources: vec![PayloadSource::Range {
                start,
                end,
                step,
                prefix: prefix.to_string(),
                suffix: suffix.to_string(),
            }],
            current_source: 0,
            current_index: 0,
        }
    }

    pub fn total_payloads(&self) -> usize {
        self.sources
            .iter()
            .map(|s| match s {
                PayloadSource::Wordlist(v) | PayloadSource::Inline(v) => v.len(),
                PayloadSource::Range {
                    start, end, step, ..
                } => {
                    if *step == 0 || *start > *end {
                        0
                    } else {
                        (((end - start) / step + 1) as usize).min(100_000)
                    }
                }
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.total_payloads() == 0
    }
}

impl Iterator for PayloadGenerator {
    type Item = String;

    fn next(&mut self) -> Option<Self::Item> {
        while self.current_source < self.sources.len() {
            match &self.sources[self.current_source] {
                PayloadSource::Wordlist(payloads) | PayloadSource::Inline(payloads) => {
                    if self.current_index < payloads.len() {
                        let payload = payloads[self.current_index].clone();
                        self.current_index += 1;
                        return Some(payload);
                    }
                }
                PayloadSource::Range {
                    start,
                    end,
                    step,
                    prefix,
                    suffix,
                } => {
                    if *step == 0 || *start > *end {
                        self.current_source += 1;
                        self.current_index = 0;
                        continue;
                    }
                    let current = *start + (self.current_index as u64 * *step);
                    if current <= *end {
                        self.current_index += 1;
                        return Some(format!("{prefix}{current}{suffix}"));
                    }
                }
            }
            self.current_source += 1;
            self.current_index = 0;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn from_inline_basic() {
        let gen = PayloadGenerator::from_inline("admin,password,root");
        assert_eq!(gen.total_payloads(), 3);
    }

    #[test]
    fn from_inline_iteration() {
        let gen = PayloadGenerator::from_inline("a,b,c");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["a", "b", "c"]);
    }

    #[test]
    fn from_inline_with_spaces() {
        let gen = PayloadGenerator::from_inline(" one , two , three ");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["one", "two", "three"]);
    }

    #[test]
    fn from_inline_empty() {
        let mut gen = PayloadGenerator::from_inline("");
        assert!(gen.is_empty());
        assert!(gen.next().is_none());
    }

    #[test]
    fn from_inline_trailing_comma() {
        let gen = PayloadGenerator::from_inline("a,b,");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["a", "b"]);
    }

    #[test]
    fn from_range_basic() {
        let gen = PayloadGenerator::from_range(1, 5, 1, "id_", "");
        assert_eq!(gen.total_payloads(), 5);
    }

    #[test]
    fn from_range_iteration() {
        let gen = PayloadGenerator::from_range(10, 20, 5, "", "");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["10", "15", "20"]);
    }

    #[test]
    fn from_range_with_prefix_suffix() {
        let gen = PayloadGenerator::from_range(1, 3, 1, "user_", "_test");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["user_1_test", "user_2_test", "user_3_test"]);
    }

    #[test]
    fn from_range_step_2() {
        let gen = PayloadGenerator::from_range(0, 10, 2, "", "");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["0", "2", "4", "6", "8", "10"]);
    }

    #[test]
    fn from_range_single_value() {
        let gen = PayloadGenerator::from_range(5, 5, 1, "", "");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["5"]);
    }

    #[test]
    fn from_range_empty() {
        let gen = PayloadGenerator::from_range(10, 1, 1, "", "");
        assert!(gen.is_empty());
    }

    #[test]
    fn from_wordlist_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wordlist.txt");
        let mut file = fs::File::create(&path).unwrap();
        writeln!(file, "admin\npassword\nroot\n# comment\n\nuser").unwrap();

        let gen = PayloadGenerator::from_wordlist(&path).unwrap();
        assert_eq!(gen.total_payloads(), 4); // admin, password, root, user
    }

    #[test]
    fn from_wordlist_iteration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wl.txt");
        fs::write(&path, "a\nb\nc").unwrap();

        let gen = PayloadGenerator::from_wordlist(&path).unwrap();
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["a", "b", "c"]);
    }

    #[test]
    fn from_wordlist_nonexistent() {
        let result = PayloadGenerator::from_wordlist(Path::new("/nonexistent/file.txt"));
        assert!(result.is_err());
    }

    #[test]
    fn from_wordlist_skips_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wl.txt");
        fs::write(&path, "# comment\nreal\n# another comment\n").unwrap();

        let gen = PayloadGenerator::from_wordlist(&path).unwrap();
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["real"]);
    }

    #[test]
    fn new_is_empty() {
        let mut gen = PayloadGenerator::new();
        assert!(gen.is_empty());
        assert!(gen.next().is_none());
    }

    #[test]
    fn total_payloads_range() {
        let gen = PayloadGenerator::from_range(1, 100, 1, "", "");
        assert_eq!(gen.total_payloads(), 100);
    }

    #[test]
    fn double_iteration_resets() {
        let mut gen = PayloadGenerator::from_inline("x,y");
        let first: Vec<_> = gen.by_ref().take(2).collect();
        assert_eq!(first, vec!["x", "y"]);
        assert!(gen.next().is_none());
    }

    #[test]
    fn inline_single_payload() {
        let gen = PayloadGenerator::from_inline("only");
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["only"]);
    }
}
