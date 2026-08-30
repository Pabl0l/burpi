use colored::Colorize;

/// Print intruder analysis results with statistics and anomaly details.
pub fn print_intruder_results(
    total: usize,
    successful: usize,
    failed: usize,
    anomalies: &[String],
) {
    println!("{}", "\n=== INTRUDER RESULTS ===".bright_cyan().bold());

    println!("\n{}:", "Statistics".bright_white().bold());
    println!("  Total requests:    {total}");
    println!(
        "  Successful:        {}",
        successful.to_string().bright_green()
    );
    println!("  Failed:            {}", failed.to_string().bright_red());
    println!("  Anomalies:         {}", anomalies.len());

    if !anomalies.is_empty() {
        println!("\n{}:", "Anomalies Detected".bright_yellow().bold());
        for anomaly in anomalies {
            println!("  {} {}", "•".bright_white(), anomaly.bright_yellow());
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_intruder_results_no_anomalies_doesnt_panic() {
        print_intruder_results(100, 95, 5, &[]);
    }

    #[test]
    fn print_intruder_results_with_anomalies_doesnt_panic() {
        print_intruder_results(
            100,
            90,
            10,
            &[
                "Status change to 200 on /admin".into(),
                "Response length anomaly detected".into(),
            ],
        );
    }
}
