use crate::cli::repeater::RepeaterArgs;
use crate::shared::error::BurpResult;

pub async fn execute(args: RepeaterArgs) -> BurpResult<()> {
    println!("[*] Burpi Repeater");
    println!("[*] Target: {}", args.target);
    println!("[*] Method: {}", args.method);
    if !args.header.is_empty() {
        println!("[*] Headers: {}", args.header.len());
    }
    if args.data.is_some() {
        println!("[*] Body: present");
    }

    // TODO Phase 3: Implementar repeater engine
    println!("\n[!] Repeater engine not yet implemented. Coming in Phase 3.");

    Ok(())
}
