use proptest::prelude::*;

use burpi_lib::cli::decoder::DecodeMode;
use burpi_lib::core::decoder::encodings::{decode, encode};

proptest! {
    #[test]
    fn base64_roundtrip(input in "[a-zA-Z0-9 ]{0,100}") {
        let encoded = encode(&input, &DecodeMode::Base64).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Base64, false).unwrap();
        prop_assert_eq!(input, decoded);
    }

    #[test]
    fn url_roundtrip(input in "[a-zA-Z0-9 ]{1,50}") {
        let encoded = encode(&input, &DecodeMode::Url).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Url, false).unwrap();
        prop_assert_eq!(input, decoded);
    }

    #[test]
    fn hex_roundtrip(input in "[a-zA-Z]{0,50}") {
        let encoded = encode(&input, &DecodeMode::Hex).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Hex, false).unwrap();
        prop_assert_eq!(input, decoded);
    }

    #[test]
    fn html_roundtrip(input in "[a-zA-Z0-9 <>]{0,50}") {
        let encoded = encode(&input, &DecodeMode::Html).unwrap();
        let decoded = decode(&encoded, &DecodeMode::Html, false).unwrap();
        prop_assert_eq!(input, decoded);
    }

    #[test]
    fn decode_never_panics(input in ".*{0,200}", mode in prop_oneof![
        Just(DecodeMode::Url),
        Just(DecodeMode::Base64),
        Just(DecodeMode::Html),
        Just(DecodeMode::Hex),
        Just(DecodeMode::Utf8),
    ]) {
        // decode should never panic, only return error
        let _ = decode(&input, &mode, false);
    }

    #[test]
    fn encode_never_panics(input in ".*{0,200}", mode in prop_oneof![
        Just(DecodeMode::Url),
        Just(DecodeMode::Base64),
        Just(DecodeMode::Html),
        Just(DecodeMode::Hex),
        Just(DecodeMode::Utf8),
    ]) {
        // encode should never panic, only return error
        let _ = encode(&input, &mode);
    }

    #[test]
    fn base64_decode_never_panics(input in "[a-zA-Z0-9+/=]{0,200}") {
        let _ = decode(&input, &DecodeMode::Base64, false);
    }

    #[test]
    fn hex_decode_never_panics(input in "[0-9a-fA-F]{0,200}") {
        let _ = decode(&input, &DecodeMode::Hex, false);
    }
}
