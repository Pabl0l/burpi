use criterion::{black_box, criterion_group, criterion_main, Criterion};

use burpi_lib::cli::decoder::DecodeMode;
use burpi_lib::core::decoder::encodings::{decode, encode};

fn bench_url_decode(c: &mut Criterion) {
    c.bench_function("url_decode_simple", |b| {
        b.iter(|| decode(black_box("hello%20world%21"), &DecodeMode::Url, false))
    });

    c.bench_function("url_decode_xss_payload", |b| {
        b.iter(|| {
            decode(
                black_box("%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
                &DecodeMode::Url,
                false,
            )
        })
    });
}

fn bench_url_encode(c: &mut Criterion) {
    c.bench_function("url_encode", |b| {
        b.iter(|| encode(black_box("<script>alert(1)</script>"), &DecodeMode::Url))
    });
}

fn bench_base64_decode(c: &mut Criterion) {
    c.bench_function("base64_decode_short", |b| {
        b.iter(|| decode(black_box("SGVsbG8="), &DecodeMode::Base64, false))
    });

    c.bench_function("base64_decode_long", |b| {
        b.iter(|| {
            decode(
                black_box("SGVsbG8gV29ybGQhIFRoaXMgaXMgYSBsb25nZXIgdGVzdCBzdHJpbmcgdGhhdCB3b3VsZCBiZSB1c2VkIGZvciBidW5jaG1hcmtpbmc="),
                &DecodeMode::Base64,
                false,
            )
        })
    });
}

fn bench_base64_encode(c: &mut Criterion) {
    c.bench_function("base64_encode", |b| {
        b.iter(|| {
            encode(
                black_box("Hello World! This is a test string"),
                &DecodeMode::Base64,
            )
        })
    });
}

fn bench_hex_decode(c: &mut Criterion) {
    c.bench_function("hex_decode", |b| {
        b.iter(|| decode(black_box("48656c6c6f20576f726c64"), &DecodeMode::Hex, false))
    });
}

fn bench_hex_encode(c: &mut Criterion) {
    c.bench_function("hex_encode", |b| {
        b.iter(|| encode(black_box("Hello World"), &DecodeMode::Hex))
    });
}

fn bench_html_decode(c: &mut Criterion) {
    c.bench_function("html_decode", |b| {
        b.iter(|| {
            decode(
                black_box("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"),
                &DecodeMode::Html,
                false,
            )
        })
    });
}

fn bench_html_encode(c: &mut Criterion) {
    c.bench_function("html_encode", |b| {
        b.iter(|| {
            encode(
                black_box("<script>alert(\"xss\")</script>"),
                &DecodeMode::Html,
            )
        })
    });
}

fn bench_utf8_decode(c: &mut Criterion) {
    c.bench_function("utf8_decode", |b| {
        b.iter(|| {
            decode(
                black_box(r"\u0048\u0065\u006C\u006C\u006F"),
                &DecodeMode::Utf8,
                false,
            )
        })
    });
}

fn bench_double_decode(c: &mut Criterion) {
    c.bench_function("url_double_decode", |b| {
        b.iter(|| decode(black_box("%253Cscript%253E"), &DecodeMode::Url, true))
    });
}

criterion_group!(
    benches,
    bench_url_decode,
    bench_url_encode,
    bench_base64_decode,
    bench_base64_encode,
    bench_hex_decode,
    bench_hex_encode,
    bench_html_decode,
    bench_html_encode,
    bench_utf8_decode,
    bench_double_decode,
);
criterion_main!(benches);
