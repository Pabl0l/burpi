/// Extract context around a pattern match in a string.
/// Returns `...<context>...` with `context_size` chars before and after the match.
pub fn extract_context(body: &str, pattern: &str, context_size: usize) -> Option<String> {
    if let Some(pos) = body.find(pattern) {
        let start = pos.saturating_sub(context_size);
        let end = (pos + pattern.len() + context_size).min(body.len());
        Some(format!("...{}...", &body[start..end]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_found_in_middle() {
        let body = "aaa BBBB cccc";
        let ctx = extract_context(body, "BBBB", 2).unwrap();
        assert!(ctx.contains("BBBB"));
        assert!(ctx.starts_with("..."));
        assert!(ctx.ends_with("..."));
    }

    #[test]
    fn context_not_found() {
        assert!(extract_context("hello", "xyz", 10).is_none());
    }

    #[test]
    fn context_at_start() {
        let body = "abcdef";
        let ctx = extract_context(body, "abc", 2).unwrap();
        assert!(ctx.contains("abcde"));
        assert!(ctx.starts_with("..."));
    }

    #[test]
    fn context_at_end() {
        let body = "abcdef";
        let ctx = extract_context(body, "def", 2).unwrap();
        assert!(ctx.contains("bcdef"));
        assert!(ctx.ends_with("..."));
    }

    #[test]
    fn context_larger_than_body() {
        let body = "ab";
        let ctx = extract_context(body, "a", 100).unwrap();
        assert!(ctx.contains("a"));
    }

    #[test]
    fn context_empty_body() {
        assert!(extract_context("", "x", 10).is_none());
    }
}
