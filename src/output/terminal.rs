// Re-export all terminal display functions for backward compatibility.
// Individual functions are now in focused sub-modules.

pub use crate::output::finding_display::{print_finding_detailed, print_findings};
pub use crate::output::flow_display::{print_flow, print_request, print_response};
pub use crate::output::intruder_display::print_intruder_results;
pub use crate::output::messages::{print_error, print_info, print_success, print_warning};
pub use crate::output::scan_display::{
    print_check_done, print_check_progress, print_scan_banner, print_scan_complete,
    print_scan_summary,
};
