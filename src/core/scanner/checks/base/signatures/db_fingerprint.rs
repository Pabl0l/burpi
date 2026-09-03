//! Database fingerprinting from SQL error messages and responses.

use crate::core::scanner::checks::vulnerabilities::sqli::DatabaseType;

/// Fingerprint patterns for each database type.
/// Maps error message patterns to database types.
const DB_FINGERPRINTS: &[(DatabaseType, &[&str])] = &[
    (
        DatabaseType::MySql,
        &[
            "mysql",
            "mariadb",
            "mysqld",
            "mysql_fetch",
            "mysql_num_rows",
            "Warning: mysql_",
            "MySQLSyntaxErrorException",
            "valid MySQL result",
            "check the manual that corresponds to your MySQL",
            "MySqlClient.",
            "com.mysql.jdbc",
            "Unclosed quotation mark after the character string",
            "SQLSTATE[42000]",
        ],
    ),
    (
        DatabaseType::PostgreSql,
        &[
            "postgresql",
            "psql",
            "pg_query",
            "pg_exec",
            "pg_result",
            "WARNING:.",
            "PG::SyntaxError",
            "valid PostgreSQL result",
            "Npgsql.",
            "PG::ConnectionBad",
            "pg_prepare",
            "failed to find",
            "ERROR:  syntax error at or near",
        ],
    ),
    (
        DatabaseType::SqlServer,
        &[
            "mssql",
            "sql server",
            "sqlserver",
            "oledb",
            "odbc sql server",
            "Unclosed quotation mark",
            "Driver.* SQL-Server",
            "OLE DB.* SQL Server",
            "SQL Server",
            "Driver.* JDBC-SQL Server",
            "Incorrect syntax near",
            "Microsoft SQL Native Client error",
            "mssql_query",
            "SQLServer JDBC Driver",
        ],
    ),
    (
        DatabaseType::Oracle,
        &[
            "oracle",
            "ora-",
            "ora_",
            "oracle.jdbc",
            "Oracle error",
            "Oracle.*Driver",
            "Warning.*oci_",
            "Warning.*ora_",
            "quoted string not properly terminated",
            "ORA-01756",
            "oracle.forms.engine",
            "PL/SQL",
            "ODP.NET",
        ],
    ),
    (
        DatabaseType::Sqlite,
        &[
            "sqlite",
            "sqlite3",
            "sqlite_error",
            "SQLITE_ERROR",
            "SQLITE_RANGE",
            "unrecognized token:",
            "SQLite3::",
            "org.sqlite",
            "SQLiteJDBC",
        ],
    ),
];

/// Detect database type from error messages found in responses.
pub fn fingerprint_database(error_messages: &[String]) -> DatabaseType {
    let combined = error_messages.join(" ").to_lowercase();

    let mut scores: Vec<(DatabaseType, usize)> = Vec::new();

    for (db_type, patterns) in DB_FINGERPRINTS {
        let score = patterns
            .iter()
            .filter(|pattern| combined.contains(&pattern.to_lowercase()))
            .count();
        if score > 0 {
            scores.push((*db_type, score));
        }
    }

    // If tied, prefer more specific databases over Generic
    // Return the database with the highest score, or Generic if none
    scores
        .into_iter()
        .max_by_key(|(db_type, score)| (*score, *db_type as u8))
        .map(|(db_type, _)| db_type)
        .unwrap_or(DatabaseType::Generic)
}

/// Detect database type from a single response body.
pub fn fingerprint_from_response(body: &str) -> DatabaseType {
    let body_lower = body.to_lowercase();

    for (db_type, patterns) in DB_FINGERPRINTS {
        let matches = patterns
            .iter()
            .filter(|pattern| body_lower.contains(&pattern.to_lowercase()))
            .count();
        if matches >= 2 {
            // Require at least 2 matching patterns for confidence
            return *db_type;
        }
    }

    DatabaseType::Generic
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_mysql_error() {
        let errors = vec!["Warning: mysql_fetch() expects parameter 1".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::MySql);
    }

    #[test]
    fn fingerprint_postgresql_error() {
        let errors = vec!["ERROR:  syntax error at or near \"1\"".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::PostgreSql);
    }

    #[test]
    fn fingerprint_sqlserver_error() {
        let errors = vec!["Incorrect syntax near '1'".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::SqlServer);
    }

    #[test]
    fn fingerprint_oracle_error() {
        let errors = vec!["ORA-01756: quoted string not properly terminated".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::Oracle);
    }

    #[test]
    fn fingerprint_sqlite_error() {
        let errors = vec!["SQLITE_ERROR: unrecognized token: \"xyz\"".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::Sqlite);
    }

    #[test]
    fn fingerprint_generic_when_no_match() {
        let errors = vec!["Some random error message".to_string()];
        assert_eq!(fingerprint_database(&errors), DatabaseType::Generic);
    }

    #[test]
    fn fingerprint_from_response_mysql() {
        let body = "Warning: mysql_fetch_array() expects parameter 1 to be resource, boolean given in /var/www/html/index.php on line 42";
        assert_eq!(fingerprint_from_response(body), DatabaseType::MySql);
    }

    #[test]
    fn fingerprint_from_response_generic_when_empty() {
        assert_eq!(fingerprint_from_response(""), DatabaseType::Generic);
    }

    #[test]
    fn fingerprint_database_empty_errors() {
        assert_eq!(fingerprint_database(&[]), DatabaseType::Generic);
    }
}
