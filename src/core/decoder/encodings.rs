use crate::shared::decode_mode::DecodeMode;
use crate::shared::error::BurpResult;

pub fn decode(input: &str, mode: &DecodeMode, double_decode: bool) -> BurpResult<String> {
    let mut result = match mode {
        DecodeMode::Url => url_decode(input)?,
        DecodeMode::Base64 => base64_decode(input)?,
        DecodeMode::Html => html_decode(input),
        DecodeMode::Hex => hex_decode(input)?,
        DecodeMode::Utf8 => utf8_decode(input)?,
    };

    if double_decode {
        result = match mode {
            DecodeMode::Url => url_decode(&result)?,
            DecodeMode::Base64 => base64_decode(&result)?,
            DecodeMode::Html => html_decode(&result),
            DecodeMode::Hex => hex_decode(&result)?,
            DecodeMode::Utf8 => utf8_decode(&result)?,
        };
    }

    Ok(result)
}

pub fn encode(input: &str, mode: &DecodeMode) -> BurpResult<String> {
    match mode {
        DecodeMode::Url => Ok(urlencoding::encode(input).into_owned()),
        DecodeMode::Base64 => {
            use base64::Engine;
            Ok(base64::engine::general_purpose::STANDARD.encode(input.as_bytes()))
        }
        DecodeMode::Html => Ok(input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")),
        DecodeMode::Hex => Ok(hex::encode(input.as_bytes())),
        DecodeMode::Utf8 => Ok(input.to_string()),
    }
}

fn url_decode(input: &str) -> BurpResult<String> {
    urlencoding::decode(input)
        .map(|s| s.to_string())
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn base64_decode(input: &str) -> BurpResult<String> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
    String::from_utf8(decoded)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn html_decode(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&#x3C;", "<")
        .replace("&#x3E;", ">")
        .replace("&#60;", "<")
        .replace("&#62;", ">")
}

fn hex_decode(input: &str) -> BurpResult<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
    String::from_utf8(bytes)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn utf8_decode(input: &str) -> BurpResult<String> {
    let mut result = String::new();
    let mut chars = input.chars();

    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code_point) = u32::from_str_radix(&hex, 16) {
                        if let Some(c) = char::from_u32(code_point) {
                            result.push(c);
                        } else {
                            result.push_str(&format!("\\u{}", hex));
                        }
                    } else {
                        result.push_str(&format!("\\u{}", hex));
                    }
                }
                Some('n') => result.push('\n'),
                Some('r') => result.push('\r'),
                Some('t') => result.push('\t'),
                Some('\\') => result.push('\\'),
                Some(other) => {
                    result.push('\\');
                    result.push(other);
                }
                None => result.push('\\'),
            }
        } else {
            result.push(c);
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- URL encoding --

    #[test]
    fn encode_url() {
        assert_eq!(
            encode("hello world", &DecodeMode::Url).unwrap(),
            "hello%20world"
        );
        assert_eq!(encode("a&b=c", &DecodeMode::Url).unwrap(), "a%26b%3Dc");
        assert_eq!(encode("", &DecodeMode::Url).unwrap(), "");
    }

    #[test]
    fn decode_url() {
        assert_eq!(
            decode("hello%20world", &DecodeMode::Url, false).unwrap(),
            "hello world"
        );
        assert_eq!(
            decode("a%26b%3Dc", &DecodeMode::Url, false).unwrap(),
            "a&b=c"
        );
        assert_eq!(decode("", &DecodeMode::Url, false).unwrap(), "");
    }

    #[test]
    fn roundtrip_url() {
        let original = "key=value&foo=bar baz";
        let encoded = encode(original, &DecodeMode::Url).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Url, false).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn url_encode_unicode() {
        let encoded = encode("café", &DecodeMode::Url).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Url, false).unwrap();
        assert_eq!(decoded, "café");
    }

    #[test]
    fn url_double_decode() {
        let double_encoded = "%253Cscript%253E";
        let decoded = decode(double_encoded, &DecodeMode::Url, true).unwrap();
        assert_eq!(decoded, "<script>");
    }

    // -- Base64 encoding --

    #[test]
    fn encode_base64() {
        assert_eq!(encode("test", &DecodeMode::Base64).unwrap(), "dGVzdA==");
        assert_eq!(
            encode("Hello, World!", &DecodeMode::Base64).unwrap(),
            "SGVsbG8sIFdvcmxkIQ=="
        );
        assert_eq!(encode("", &DecodeMode::Base64).unwrap(), "");
    }

    #[test]
    fn decode_base64() {
        assert_eq!(
            decode("dGVzdA==", &DecodeMode::Base64, false).unwrap(),
            "test"
        );
        assert_eq!(
            decode("SGVsbG8sIFdvcmxkIQ==", &DecodeMode::Base64, false).unwrap(),
            "Hello, World!"
        );
    }

    #[test]
    fn roundtrip_base64() {
        let original = "Burpi security toolkit";
        let encoded = encode(original, &DecodeMode::Base64).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Base64, false).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn base64_encode_unicode() {
        let original = "日本語テスト";
        let encoded = encode(original, &DecodeMode::Base64).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Base64, false).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_invalid_base64() {
        let result = decode("not!valid!base64!!!", &DecodeMode::Base64, false);
        assert!(result.is_err());
    }

    #[test]
    fn base64_url_safe_decode() {
        // URL-safe base64 uses - and _ instead of + and /
        let encoded = "dGVzdC1kYXRh"; // "test-data" in URL-safe base64
        let decoded = decode(encoded, &DecodeMode::Base64, false).unwrap();
        assert_eq!(decoded, "test-data");
    }

    // -- HTML encoding --

    #[test]
    fn encode_html() {
        assert_eq!(
            encode("<script>alert('xss')</script>", &DecodeMode::Html).unwrap(),
            "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"
        );
        assert_eq!(encode("a & b", &DecodeMode::Html).unwrap(), "a &amp; b");
        assert_eq!(
            encode(r#"she said "hi""#, &DecodeMode::Html).unwrap(),
            "she said &quot;hi&quot;"
        );
    }

    #[test]
    fn decode_html() {
        assert_eq!(
            decode("&lt;script&gt;", &DecodeMode::Html, false).unwrap(),
            "<script>"
        );
        assert_eq!(
            decode("a &amp; b", &DecodeMode::Html, false).unwrap(),
            "a & b"
        );
        assert_eq!(
            decode("&#39;test&#x27;", &DecodeMode::Html, false).unwrap(),
            "'test'"
        );
    }

    #[test]
    fn roundtrip_html() {
        let original = r#"<div class="test">"hello" & 'world'</div>"#;
        let encoded = encode(original, &DecodeMode::Html).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Html, false).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_html_numeric_entities() {
        assert_eq!(decode("&#60;", &DecodeMode::Html, false).unwrap(), "<");
        assert_eq!(decode("&#62;", &DecodeMode::Html, false).unwrap(), ">");
        assert_eq!(decode("&#x3C;", &DecodeMode::Html, false).unwrap(), "<");
        assert_eq!(decode("&#x3E;", &DecodeMode::Html, false).unwrap(), ">");
        assert_eq!(decode("&#47;", &DecodeMode::Html, false).unwrap(), "/");
        assert_eq!(decode("&#x2F;", &DecodeMode::Html, false).unwrap(), "/");
    }

    // -- Hex encoding --

    #[test]
    fn encode_hex() {
        assert_eq!(encode("Hello", &DecodeMode::Hex).unwrap(), "48656c6c6f");
        assert_eq!(encode("test", &DecodeMode::Hex).unwrap(), "74657374");
        assert_eq!(encode("", &DecodeMode::Hex).unwrap(), "");
    }

    #[test]
    fn decode_hex() {
        assert_eq!(
            decode("48656c6c6f", &DecodeMode::Hex, false).unwrap(),
            "Hello"
        );
        assert_eq!(decode("74657374", &DecodeMode::Hex, false).unwrap(), "test");
        assert_eq!(
            decode("48 65 6c 6c 6f", &DecodeMode::Hex, false).unwrap(),
            "Hello"
        );
    }

    #[test]
    fn roundtrip_hex() {
        let original = "Binary data: \x00\x01\x02";
        let encoded = encode(original, &DecodeMode::Hex).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Hex, false).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_invalid_hex() {
        let result = decode("xyz", &DecodeMode::Hex, false);
        assert!(result.is_err());
    }

    // -- UTF-8 encoding --

    #[test]
    fn encode_utf8_passthrough() {
        assert_eq!(encode("hello", &DecodeMode::Utf8).unwrap(), "hello");
        assert_eq!(encode(" unicode ", &DecodeMode::Utf8).unwrap(), " unicode ");
    }

    #[test]
    fn decode_utf8() {
        assert_eq!(
            decode(r#"\u003Cscript\u003E"#, &DecodeMode::Utf8, false).unwrap(),
            "<script>"
        );
        assert_eq!(
            decode(r#"a\u0026b"#, &DecodeMode::Utf8, false).unwrap(),
            "a&b"
        );
        assert_eq!(
            decode("line1\\nline2", &DecodeMode::Utf8, false).unwrap(),
            "line1\nline2"
        );
        assert_eq!(
            decode("col1\\tcol2", &DecodeMode::Utf8, false).unwrap(),
            "col1\tcol2"
        );
    }

    #[test]
    fn utf8_decode_escape_backslash() {
        assert_eq!(
            decode("path\\\\file", &DecodeMode::Utf8, false).unwrap(),
            "path\\file"
        );
    }

    #[test]
    fn utf8_decode_unknown_escape() {
        assert_eq!(
            decode("\\a\\b", &DecodeMode::Utf8, false).unwrap(),
            "\\a\\b"
        );
    }

    #[test]
    fn utf8_decode_trailing_backslash() {
        assert_eq!(decode("end\\", &DecodeMode::Utf8, false).unwrap(), "end\\");
    }

    // -- Empty string for all modes --

    #[test]
    fn empty_string_roundtrip_all_modes() {
        let modes = vec![
            DecodeMode::Url,
            DecodeMode::Base64,
            DecodeMode::Html,
            DecodeMode::Hex,
            DecodeMode::Utf8,
        ];
        for mode in modes {
            let encoded = encode("", &mode).unwrap();
            let decoded = decode(&encoded, &mode, false).unwrap();
            assert_eq!(decoded, "", "Roundtrip failed for mode: {mode:?}");
        }
    }

    // -- Double decode --

    #[test]
    fn double_decode_html() {
        let double_encoded = "&amp;lt;script&amp;gt;";
        let decoded = decode(double_encoded, &DecodeMode::Html, true).unwrap();
        assert_eq!(decoded, "<script>");
    }

    #[test]
    fn double_decode_base64() {
        // "test" -> base64 "dGVzdA==" -> base64 again "ZEdWemRHZ2dBPT0="
        let double = encode(
            &encode("test", &DecodeMode::Base64).unwrap(),
            &DecodeMode::Base64,
        )
        .unwrap();
        let decoded = decode(&double, &DecodeMode::Base64, true).unwrap();
        assert_eq!(decoded, "test");
    }
}
