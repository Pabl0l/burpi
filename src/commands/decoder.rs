use crate::cli::decoder::DecoderArgs;
use crate::core::decoder::encodings::{decode, encode};
use crate::shared::error::BurpResult;

pub fn execute(args: DecoderArgs) -> BurpResult<()> {
    let result = if args.encode {
        encode(&args.input, &args.mode)?
    } else {
        decode(&args.input, &args.mode, args.double)?
    };

    println!("[*] Mode: {:?}", args.mode);
    println!("[*] Input:  {}", args.input);
    println!("[*] Output: {result}\n");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::decoder::DecodeMode;

    fn make_args(mode: DecodeMode, input: &str) -> DecoderArgs {
        DecoderArgs {
            mode,
            input: input.to_string(),
            encode: false,
            double: false,
        }
    }

    #[test]
    fn decoder_url_decode() {
        let args = make_args(DecodeMode::Url, "hello%20world");
        execute(args).unwrap();
    }

    #[test]
    fn decoder_base64_decode() {
        let args = make_args(DecodeMode::Base64, "SGVsbG8=");
        execute(args).unwrap();
    }

    #[test]
    fn decoder_hex_decode() {
        let args = make_args(DecodeMode::Hex, "48656c6c6f");
        execute(args).unwrap();
    }

    #[test]
    fn decoder_html_decode() {
        let args = make_args(DecodeMode::Html, "&lt;script&gt;");
        execute(args).unwrap();
    }

    #[test]
    fn decoder_utf8_decode() {
        let args = make_args(DecodeMode::Utf8, r#"\u0041\u0042\u0043"#);
        execute(args).unwrap();
    }

    #[test]
    fn decoder_encode_mode() {
        let args = DecoderArgs {
            mode: DecodeMode::Base64,
            input: "hello".into(),
            encode: true,
            double: false,
        };
        execute(args).unwrap();
    }

    #[test]
    fn decoder_invalid_input() {
        let args = make_args(DecodeMode::Base64, "not!valid!!!");
        let result = execute(args);
        assert!(result.is_err());
    }
}
