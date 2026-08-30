use crate::cli::intruder::IntruderArgs;
use crate::shared::error::BurpResult;

pub async fn execute(args: IntruderArgs) -> BurpResult<()> {
    println!("[*] Burpi Intruder");
    println!("[*] Target: {}", args.target);
    println!("[*] Method: {}", args.method);
    println!("[*] Mode: {:?}", args.mode);
    println!("[*] Threads: {}", args.threads);

    if args.wordlist.is_some() {
        println!("[*] Wordlist: provided");
    } else if let Some(ref payloads) = args.payloads {
        let count = payloads.split(',').count();
        println!("[*] Inline payloads: {count}");
    }

    // TODO Phase 3: Implementar intruder engine
    println!("\n[!] Intruder engine not yet implemented. Coming in Phase 3.");

    Ok(())
}
