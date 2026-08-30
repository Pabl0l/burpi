/// Modos de encoding/decoding soportados.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeMode {
    /// URL encoding (%XX).
    Url,
    /// Base64 encoding.
    Base64,
    /// HTML entities (&amp; &lt; etc).
    Html,
    /// Hex encoding (48656c6c6f).
    Hex,
    /// UTF-8 Unicode escapes (\u0041).
    Utf8,
}
