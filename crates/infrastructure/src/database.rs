use std::time::Duration;

use anyhow::{Result, anyhow, ensure};

use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};

use tokio::time::timeout;

/// PostgreSQL role used by the HTTP API.
pub const API_ROLE: &str = "smartcard_api";

/// PostgreSQL role used by the outbox worker.
pub const WORKER_ROLE: &str = "smartcard_worker";

/// PostgreSQL role owning the schema (migrations and rare maintenance
/// commands such as the re-encryption of MFA secrets).
pub const MIGRATOR_ROLE: &str = "smartcard_migrator";

/// Validated PostgreSQL configuration for the API process.
#[derive(Clone)]
pub struct DatabaseConfig {
    options: PgConnectOptions,

    pub min_connections: u32,
    pub max_connections: u32,

    pub acquire_timeout: Duration,
    pub startup_timeout: Duration,
    pub readiness_timeout: Duration,

    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
}

impl DatabaseConfig {
    pub fn from_url(url: &str) -> Result<Self> {
        ensure!(
            url.starts_with("postgresql://") || url.starts_with("postgres://"),
            "Invalid PostgreSQL connection scheme"
        );

        let options = url
            .parse::<PgConnectOptions>()
            .map_err(|_| anyhow!("Invalid DATABASE_URL"))?
            .disable_statement_logging();

        Ok(Self {
            options,
            min_connections: 1,
            max_connections: 10,
            acquire_timeout: Duration::from_secs(3),
            startup_timeout: Duration::from_secs(10),
            readiness_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(300),
            max_lifetime: Duration::from_secs(1800),
        })
    }

    /// Returns deterministic configuration without opening a connection.
    pub fn for_testing() -> Self {
        Self::from_url(
            "postgresql://smartcard_api:test-only\
             @127.0.0.1:55432/smartcard_test?sslmode=disable",
        )
        .expect("Static testing database configuration must be valid")
    }

    /// Validates the configuration of the API process.
    pub fn validate(&self, require_tls: bool) -> Result<()> {
        self.validate_for_role(API_ROLE, require_tls)
    }

    /// Validates the configuration for a dedicated runtime role.
    pub fn validate_for_role(&self, role: &str, require_tls: bool) -> Result<()> {
        ensure!(
            self.options.get_username() == role,
            "The process must use the {role} database role"
        );

        ensure!(
            self.options
                .get_database()
                .is_some_and(|name| !name.is_empty()),
            "DATABASE_URL must identify a database"
        );

        ensure!(
            (1..=100).contains(&self.max_connections),
            "DB_MAX_CONNECTIONS must be between 1 and 100"
        );

        ensure!(
            self.min_connections <= self.max_connections,
            "DB_MIN_CONNECTIONS must not exceed DB_MAX_CONNECTIONS"
        );

        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(30)).contains(&self.acquire_timeout),
            "Invalid database acquisition timeout"
        );

        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.startup_timeout),
            "Invalid database startup timeout"
        );

        ensure!(
            self.startup_timeout >= self.acquire_timeout,
            "Database startup timeout must not be shorter than acquisition timeout"
        );

        ensure!(
            (Duration::from_millis(100)..=Duration::from_secs(10))
                .contains(&self.readiness_timeout),
            "Invalid database readiness timeout"
        );

        ensure!(
            self.idle_timeout > Duration::ZERO && self.max_lifetime > self.idle_timeout,
            "Invalid database connection lifetime settings"
        );

        ensure!(
            !require_tls || matches!(self.options.get_ssl_mode(), PgSslMode::VerifyFull),
            "Public environments require PostgreSQL sslmode=verify-full"
        );

        Ok(())
    }
}

/// Opens a pool and verifies that it runs with an unprivileged role.
async fn open_pool(config: &DatabaseConfig, role: &str) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .min_connections(config.min_connections)
        .max_connections(config.max_connections)
        .acquire_timeout(config.acquire_timeout)
        .idle_timeout(config.idle_timeout)
        .max_lifetime(config.max_lifetime)
        .connect_with(config.options.clone())
        .await
        .map_err(|_| anyhow!("Failed to initialize PostgreSQL pool"))?;

    let role_allowed = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT
            current_user = $1
            AND NOT rolsuper
            AND NOT rolcreatedb
            AND NOT rolcreaterole
            AND NOT rolreplication
            AND NOT rolbypassrls
        FROM pg_roles
        WHERE rolname = current_user
        "#,
    )
    .bind(role)
    .fetch_one(&pool)
    .await
    .map_err(|_| anyhow!("Failed to verify PostgreSQL role"))?;

    ensure!(
        role_allowed,
        "PostgreSQL runtime role has invalid privileges"
    );

    Ok(pool)
}

/// Creates the API pool and verifies the required database foundation.
pub async fn connect(config: &DatabaseConfig) -> Result<PgPool> {
    let startup = async {
        let pool = open_pool(config, API_ROLE).await?;

        ensure_requirements(&pool, API_REQUIREMENTS, config.readiness_timeout).await?;

        Ok(pool)
    };

    timeout(config.startup_timeout, startup)
        .await
        .map_err(|_| anyhow!("PostgreSQL startup deadline exceeded"))?
}

/// Opens a small pool with the schema owner role for a maintenance
/// command run by an operator. Never used by the API or the worker.
pub async fn connect_maintenance(config: &DatabaseConfig) -> Result<PgPool> {
    timeout(config.startup_timeout, open_pool(config, MIGRATOR_ROLE))
        .await
        .map_err(|_| anyhow!("PostgreSQL startup deadline exceeded"))?
}

/// Creates the worker pool and verifies the worker privileges.
pub async fn connect_worker(config: &DatabaseConfig) -> Result<PgPool> {
    let startup = async {
        let pool = open_pool(config, WORKER_ROLE).await?;

        ensure_requirements(&pool, WORKER_REQUIREMENTS, config.readiness_timeout).await?;

        Ok(pool)
    };

    timeout(config.startup_timeout, startup)
        .await
        .map_err(|_| anyhow!("PostgreSQL startup deadline exceeded"))?
}

/// Tables and privileges the API needs: (relation, privilege).
const API_REQUIREMENTS: &[(&str, &str)] = &[
    ("operations.audit_events", "INSERT"),
    ("operations.outbox", "INSERT"),
    ("operations.idempotency_records", "SELECT"),
    ("iam.users", "INSERT"),
    ("iam.auth_challenges", "INSERT"),
    ("iam.rate_limit_buckets", "INSERT"),
    ("iam.email_envelopes", "INSERT"),
    ("iam.sessions", "INSERT"),
    ("iam.mfa_credentials", "INSERT"),
    ("iam.mfa_recovery_codes", "INSERT"),
    ("iam.user_roles", "INSERT"),
    ("iam.user_roles", "DELETE"),
    ("iam.user_roles", "DELETE"),
    // Card batches (LOT-05.0).
    ("inventory.batches", "INSERT"),
    ("identity.cards", "INSERT"),
    ("identity.card_secrets", "INSERT"),
];

/// Tables and privileges the worker needs: (relation, privilege).
const WORKER_REQUIREMENTS: &[(&str, &str)] = &[
    ("operations.outbox", "SELECT"),
    ("iam.email_envelopes", "DELETE"),
    // Purge of expired data (LOT-04.4).
    ("operations.outbox", "DELETE"),
    ("operations.idempotency_records", "DELETE"),
    ("iam.auth_challenges", "DELETE"),
    ("iam.sessions", "DELETE"),
    ("iam.rate_limit_buckets", "DELETE"),
];

/// Returns the requirements that are not met, as `relation (PRIVILEGE)`.
///
/// A missing table usually means a migration was not applied.
pub async fn missing_requirements(
    pool: &PgPool,
    requirements: &[(&str, &str)],
) -> Result<Vec<String>, sqlx::Error> {
    let relations: Vec<&str> = requirements.iter().map(|(relation, _)| *relation).collect();
    let privileges: Vec<&str> = requirements
        .iter()
        .map(|(_, privilege)| *privilege)
        .collect();

    sqlx::query_scalar::<_, String>(
        r#"
        SELECT requirement.relation || ' (' || requirement.privilege || ')'
        FROM unnest($1::text[], $2::text[])
            WITH ORDINALITY AS requirement(relation, privilege, position)
        WHERE CASE
            WHEN to_regclass(requirement.relation) IS NULL THEN TRUE
            ELSE NOT has_table_privilege(
                current_user,
                to_regclass(requirement.relation),
                requirement.privilege
            )
        END
        ORDER BY requirement.position
        "#,
    )
    .bind(&relations)
    .bind(&privileges)
    .fetch_all(pool)
    .await
}

/// Checks database connectivity and required schema availability.
pub async fn is_ready(pool: &PgPool, deadline: Duration) -> bool {
    requirements_met(pool, API_REQUIREMENTS, deadline).await
}

/// Checks the tables and privileges required by the worker.
pub async fn is_worker_ready(pool: &PgPool, deadline: Duration) -> bool {
    requirements_met(pool, WORKER_REQUIREMENTS, deadline).await
}

async fn requirements_met(
    pool: &PgPool,
    requirements: &[(&str, &str)],
    deadline: Duration,
) -> bool {
    matches!(
        timeout(deadline, missing_requirements(pool, requirements)).await,
        Ok(Ok(missing)) if missing.is_empty()
    )
}

/// Fails startup with the list of unmet requirements.
async fn ensure_requirements(
    pool: &PgPool,
    requirements: &[(&str, &str)],
    deadline: Duration,
) -> Result<()> {
    let missing = timeout(deadline, missing_requirements(pool, requirements))
        .await
        .map_err(|_| anyhow!("Database readiness check timed out"))?
        .map_err(|_| anyhow!("Database readiness check failed"))?;

    ensure!(
        missing.is_empty(),
        "Required database foundation is unavailable: missing {}. \
         Apply migrations with `sqlx migrate run --source migrations` \
         using the smartcard_migrator role.",
        missing.join(", ")
    );

    Ok(())
}

/// Attempts to release all database connections before the deadline.
pub async fn shutdown(pool: &PgPool, deadline: Duration) -> bool {
    timeout(deadline, pool.close()).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_testing_configuration() {
        assert!(DatabaseConfig::for_testing().validate(false).is_ok());
    }

    #[test]
    fn rejects_invalid_database_scheme() {
        assert!(DatabaseConfig::from_url("http://localhost").is_err());
    }

    #[test]
    fn rejects_zero_max_connections() {
        let mut config = DatabaseConfig::for_testing();

        config.max_connections = 0;

        assert!(config.validate(false).is_err());
    }

    #[test]
    fn rejects_inconsistent_pool_limits() {
        let mut config = DatabaseConfig::for_testing();

        config.min_connections = 11;
        config.max_connections = 10;

        assert!(config.validate(false).is_err());
    }

    #[test]
    fn rejects_insecure_public_connection() {
        let config = DatabaseConfig::for_testing();

        assert!(config.validate(true).is_err());
    }

    #[test]
    fn rejects_privileged_runtime_role() {
        let config = DatabaseConfig::from_url(
            "postgresql://smartcard_admin:test-only\
             @localhost/smartcard",
        )
        .unwrap();

        assert!(config.validate(false).is_err());
    }

    #[test]
    fn rejects_inconsistent_timeouts() {
        let mut config = DatabaseConfig::for_testing();

        config.acquire_timeout = Duration::from_secs(20);
        config.startup_timeout = Duration::from_secs(10);

        assert!(config.validate(false).is_err());
    }

    #[test]
    fn validates_dedicated_worker_role() {
        let config = DatabaseConfig::from_url(
            "postgresql://smartcard_worker:test-only\
             @localhost/smartcard",
        )
        .unwrap();

        assert!(config.validate_for_role(WORKER_ROLE, false).is_ok());
        assert!(config.validate(false).is_err());
    }
}
