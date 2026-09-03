//! SQL Injection error signatures for different database systems.
//!
//! This module provides error signatures used to detect successful SQL injection
//! attempts across various database management systems.

use super::{create_signature_collection, SignatureCollection};

/// MySQL error signatures
pub const MYSQL_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("you have an error in your sql syntax", "MySQL syntax error"),
    ("mysql_fetch", "MySQL fetch function"),
    ("mysql_num_rows", "MySQL num rows function"),
    ("mysql_query", "MySQL query function"),
    ("mysql_real_query", "MySQL real query function"),
    ("mysql_error", "MySQL error function"),
    ("unclosed quotation mark", "Unclosed quotation mark"),
    (
        "quoted string not properly terminated",
        "Quoted string not terminated",
    ),
    ("sql syntax error", "SQL syntax error"),
    ("sql error", "SQL error"),
    ("syntax error", "Syntax error"),
    (
        "unexpected end of sql command",
        "Unexpected end of SQL command",
    ),
    ("invalid column name", "Invalid column name"),
    ("column count doesn't match", "Column count mismatch"),
    ("table doesn't exist", "Table doesn't exist"),
    ("no such table", "No such table"),
    ("no such column", "No such column"),
    ("duplicate column name", "Duplicate column name"),
    ("duplicate entry", "Duplicate entry"),
    ("data too long", "Data too long"),
    ("truncated", "Truncated"),
];

/// PostgreSQL error signatures
pub const POSTGRESQL_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("pg_query", "PostgreSQL query function"),
    ("pg_exec", "PostgreSQL exec function"),
    ("pg_prepare", "PostgreSQL prepare function"),
    ("pg_execute", "PostgreSQL execute function"),
    ("postgres", "PostgreSQL reference"),
    ("postgresql", "PostgreSQL reference"),
    ("syntax error at or near", "PostgreSQL syntax error"),
    ("relation does not exist", "Relation does not exist"),
    ("column does not exist", "Column does not exist"),
    ("invalid input syntax", "Invalid input syntax"),
    ("null value in column", "Null value in column"),
];

/// SQL Server error signatures
pub const SQLSERVER_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("microsoft oledb", "Microsoft OLEDB"),
    ("odbc sql server", "ODBC SQL Server"),
    ("sql server", "SQL Server"),
    ("microsoft sql", "Microsoft SQL"),
    ("incorrect syntax near", "Incorrect syntax near"),
    (
        "unclosed quotation mark after",
        "Unclosed quotation mark after",
    ),
    ("conversion failed", "Conversion failed"),
    ("data exception", "Data exception"),
    ("arithmetic overflow", "Arithmetic overflow"),
];

/// Oracle error signatures
pub const ORACLE_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("ora-01756", "Oracle error ORA-01756"),
    ("ora-00933", "Oracle error ORA-00933"),
    ("ora-00907", "Oracle error ORA-00907"),
    ("ora-00922", "Oracle error ORA-00922"),
    ("ora-01722", "Oracle error ORA-01722"),
    ("ora-00936", "Oracle error ORA-00936"),
    ("invalid number", "Invalid number"),
    ("missing expression", "Missing expression"),
    ("not a valid month", "Not a valid month"),
];

/// SQLite error signatures
pub const SQLITE_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("sqlite3::", "SQLite3 reference"),
    ("sqlite error", "SQLite error"),
    ("no such table", "No such table"),
    ("no such column", "No such column"),
    ("syntax error", "Syntax error"),
    ("database is locked", "Database is locked"),
];

/// Generic SQL error signatures
pub const GENERIC_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("syntax error in sql", "Syntax error in SQL"),
    ("error executing query", "Error executing query"),
    ("error in sql", "Error in SQL"),
    ("sql exception", "SQL exception"),
    ("database error", "Database error"),
    ("query failed", "Query failed"),
    ("command not properly ended", "Command not properly ended"),
];

/// ASP.NET specific error signatures
pub const ASPNET_ERROR_SIGNATURES: &[(&str, &str)] = &[
    (
        "a potentially dangerous request",
        "ASP.NET dangerous request",
    ),
    (
        "detected a possible sql injection",
        "Detected SQL injection",
    ),
    (
        "exception of type system.data.sqlclient",
        "SQL Client exception",
    ),
    ("sqlclient.sqlexception", "SQL Exception"),
];

/// All SQLi error signatures combined
pub const ALL_SQLI_ERROR_SIGNATURES: &[(&str, &str)] = &[
    // MySQL
    ("you have an error in your sql syntax", "MySQL syntax error"),
    ("mysql_fetch", "MySQL fetch function"),
    ("mysql_num_rows", "MySQL num rows function"),
    ("mysql_query", "MySQL query function"),
    ("mysql_real_query", "MySQL real query function"),
    ("mysql_error", "MySQL error function"),
    // PostgreSQL
    ("pg_query", "PostgreSQL query function"),
    ("pg_exec", "PostgreSQL exec function"),
    ("postgres", "PostgreSQL reference"),
    ("postgresql", "PostgreSQL reference"),
    // SQL Server
    ("microsoft oledb", "Microsoft OLEDB"),
    ("odbc sql server", "ODBC SQL Server"),
    ("sql server", "SQL Server"),
    // Oracle
    ("ora-01756", "Oracle error ORA-01756"),
    ("ora-00933", "Oracle error ORA-00933"),
    // SQLite
    ("sqlite3::", "SQLite3 reference"),
    ("sqlite error", "SQLite error"),
    // Generic
    ("syntax error", "Syntax error"),
    ("sql error", "SQL error"),
    ("error executing query", "Error executing query"),
    ("database error", "Database error"),
    // ASP.NET
    (
        "a potentially dangerous request",
        "ASP.NET dangerous request",
    ),
    (
        "detected a possible sql injection",
        "Detected SQL injection",
    ),
];

/// SQLi false positive patterns (known non-SQL errors)
pub const SQLI_FALSE_POSITIVE_PATTERNS: &[(&str, &str)] = &[
    // ASP.NET ViewState errors
    (
        "the state information is invalid for this page",
        "ASP.NET ViewState error",
    ),
    ("viewstate validation failed", "ViewState validation failed"),
    (
        "validation of viewstate mac failed",
        "ViewState MAC validation failed",
    ),
    ("invalid viewstate", "Invalid ViewState"),
    ("viewstate is invalid", "ViewState is invalid"),
    ("the viewstate is invalid", "The ViewState is invalid"),
    // ASP.NET EventValidation errors
    ("invalid event validation", "Invalid event validation"),
    ("event validation failed", "Event validation failed"),
    (
        "the event validation field is invalid",
        "Event validation field invalid",
    ),
    // Generic validation errors
    ("invalid request", "Invalid request"),
    ("bad request", "Bad request"),
    ("the request was rejected", "Request was rejected"),
    (
        "potentially dangerous request.form",
        "Dangerous Request.Form",
    ),
    // Framework-specific non-SQL errors
    ("null reference exception", "Null reference exception"),
    ("object reference not set", "Object reference not set"),
    ("index out of range", "Index out of range"),
    ("file not found", "File not found"),
    ("resource not found", "Resource not found"),
    // Generic error pages
    (
        "server error in '/' application",
        "Server error in application",
    ),
    ("internal server error", "Internal server error"),
    ("500 internal server error", "500 Internal Server Error"),
    ("an error occurred", "An error occurred"),
    // WAF/IDS messages
    (
        "access denied by server configuration",
        "Access denied by server configuration",
    ),
    ("forbidden", "Forbidden"),
    ("request blocked", "Request blocked"),
    ("firewall detected", "Firewall detected"),
];

/// Create a signature collection for SQLi error detection
pub fn create_sqli_signature_collection() -> SignatureCollection {
    create_signature_collection(ALL_SQLI_ERROR_SIGNATURES)
}

/// Create a signature collection for SQLi false positives
pub fn create_false_positive_collection() -> SignatureCollection {
    create_signature_collection(SQLI_FALSE_POSITIVE_PATTERNS)
}

/// Check if text contains a SQLi error signature
pub fn contains_sqli_error(text: &str) -> bool {
    let collection = create_sqli_signature_collection();
    collection.matches_any(text)
}

/// Check if text contains a SQLi false positive
pub fn is_sqli_false_positive(text: &str) -> bool {
    let collection = create_false_positive_collection();
    collection.matches_any(text)
}

/// Extract a snippet of the error from the body
pub fn extract_error_snippet(body: &str) -> String {
    // Look for SQLi error signatures and extract context
    for (pattern, _) in ALL_SQLI_ERROR_SIGNATURES {
        if let Some(pos) = body.to_lowercase().find(&pattern.to_lowercase()) {
            let start = pos.saturating_sub(50);
            let end = (pos + pattern.len() + 50).min(body.len());
            return body[start..end].trim().to_string();
        }
    }
    // If no specific signature found, return first 200 chars
    body.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_signatures_not_empty() {
        assert!(!MYSQL_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn postgresql_signatures_not_empty() {
        assert!(!POSTGRESQL_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn sqlserver_signatures_not_empty() {
        assert!(!SQLSERVER_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn oracle_signatures_not_empty() {
        assert!(!ORACLE_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn sqlite_signatures_not_empty() {
        assert!(!SQLITE_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn all_signatures_not_empty() {
        assert!(!ALL_SQLI_ERROR_SIGNATURES.is_empty());
        assert!(ALL_SQLI_ERROR_SIGNATURES.len() > 20);
    }

    #[test]
    fn false_positive_patterns_not_empty() {
        assert!(!SQLI_FALSE_POSITIVE_PATTERNS.is_empty());
    }

    #[test]
    fn contains_sqli_error_true() {
        let body = "you have an error in your sql syntax near 'test'";
        assert!(contains_sqli_error(body));
    }

    #[test]
    fn contains_sqli_error_false() {
        let body = "Hello world, everything is fine";
        assert!(!contains_sqli_error(body));
    }

    #[test]
    fn is_sqli_false_positive_true() {
        let body = "viewstate validation failed";
        assert!(is_sqli_false_positive(body));
    }

    #[test]
    fn is_sqli_false_positive_false() {
        let body = "You have an error in your SQL syntax";
        assert!(!is_sqli_false_positive(body));
    }

    #[test]
    fn extract_error_snippet_finds_signature() {
        let body = "Normal HTML\nYou have an error in your SQL syntax\nMore HTML";
        let snippet = extract_error_snippet(body);
        assert!(snippet.contains("error in your SQL syntax"));
    }

    #[test]
    fn extract_error_snippet_truncates_long_body() {
        let body = "A".repeat(300);
        let snippet = extract_error_snippet(&body);
        assert_eq!(snippet.len(), 200);
    }

    #[test]
    fn test_create_sqli_signature_collection() {
        let collection = create_sqli_signature_collection();
        assert!(collection.matches_any("you have an error in your sql syntax"));
    }

    #[test]
    fn test_create_false_positive_collection() {
        let collection = create_false_positive_collection();
        assert!(collection.matches_any("viewstate validation failed"));
    }
}
