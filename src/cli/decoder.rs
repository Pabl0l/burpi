use clap::Args;

pub use crate::shared::decode_mode::DecodeMode;

/// Implement clap::ValueEnum for DecodeMode so it can be used with clap arguments.
impl clap::ValueEnum for DecodeMode {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Url,
            Self::Base64,
            Self::Html,
            Self::Hex,
            Self::Utf8,
        ]
    }

    fn to_possible_value<'a>(&self) -> Option<clap::builder::PossibleValue> {
        match self {
            Self::Url => Some(clap::builder::PossibleValue::new("url")),
            Self::Base64 => Some(clap::builder::PossibleValue::new("base64")),
            Self::Html => Some(clap::builder::PossibleValue::new("html")),
            Self::Hex => Some(clap::builder::PossibleValue::new("hex")),
            Self::Utf8 => Some(clap::builder::PossibleValue::new("utf8")),
        }
    }
}

/// Encoding/Decoding de strings.
///
/// Permite codificar y decodificar strings en múltiples formatos:
/// URL encoding, Base64, HTML entities, Hex, y UTF-8 Unicode escapes.
#[derive(Args)]
pub struct DecoderArgs {
    /// Modo de encoding/decoding.
    #[arg(short, long)]
    pub mode: DecodeMode,

    /// Input a procesar.
    #[arg(short, long)]
    pub input: String,

    /// Si está presente, codifica en lugar de decodificar.
    #[arg(long)]
    pub encode: bool,

    /// Aplicar decoding doble (útil para payloads encoded dos veces).
    #[arg(long)]
    pub double: bool,
}
