//! `smartcard-admin`: operator commands run on the server with the API
//! environment (`.env`, `DATABASE_URL` of the `smartcard_api` role).
//!
//! Staff accounts are never created through public routes. The first
//! administrator is bootstrapped here, without any default password:
//! the command prints a one-time enrollment link.
//!
//! `reencrypt-mfa-secrets` is the only command using the schema owner
//! role (`MIGRATION_DATABASE_URL`): the API role cannot rewrite secrets.
use anyhow::{Context, Result, anyhow, bail};
use uuid::Uuid;

use smartcard_backend::{app::load_dotenv, config::settings::Config, context::AppContext};
use smartcard_domain::iam::{DisplayName, EmailAddress};
use smartcard_infrastructure::{
    database::{self, DatabaseConfig, MIGRATOR_ROLE},
    iam::{
        AccountError, NewStaff, RequestMeta, StaffEnrollmentLink,
        mfa_keys::{self, MfaKeyUsage},
    },
};

const USAGE: &str = "\
Usage:
  smartcard-admin create-staff --email <EMAIL> --name <NAME> --role <ROLE> [--role <ROLE>...]
  smartcard-admin reissue-enrollment --email <EMAIL>
  smartcard-admin reencrypt-mfa-secrets [--dry-run]

Staff roles: SALES, FINANCE, PRODUCTION_OPERATOR, INVENTORY_MANAGER,
SUPPORT, PLATFORM_ADMIN, SECURITY_ADMIN, AUDITOR.

The enrollment link is printed once. Give it to the staff member
through a trusted channel: it lets them choose a password and a TOTP
authenticator.

reencrypt-mfa-secrets re-encrypts every TOTP secret with the active key
of CRYPTO_MFA_KEYS, then prints how many secrets each key protects. It
connects with MIGRATION_DATABASE_URL (smartcard_migrator role). Remove
an old key only when it protects no secret any more.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    CreateStaff {
        email: String,
        name: String,
        roles: Vec<String>,
    },
    ReissueEnrollment {
        email: String,
    },
    ReencryptMfaSecrets {
        dry_run: bool,
    },
    Help,
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = match parse(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return Ok(());
        }

        Ok(command) => command,

        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    load_dotenv()?;

    let config = Config::from_env()?;
    if let Command::ReencryptMfaSecrets { dry_run } = command {
        return reencrypt_mfa_secrets(&config, dry_run).await;
    }
    let pool = database::connect(&config.database).await?;
    let context = AppContext::with_database(config, pool.clone())?;
    let iam = context
        .iam()
        .context("IAM service is unavailable without PostgreSQL")?;

    let meta = RequestMeta {
        request_id: format!("cli-{}", Uuid::now_v7()),
        user_agent: Some("smartcard-admin".to_owned()),
        client_ip: None,
    };

    let result = match command {
        Command::CreateStaff { email, name, roles } => {
            let staff = NewStaff {
                email: EmailAddress::parse(&email).map_err(|_| anyhow!("Invalid email address"))?,
                display_name: DisplayName::parse(&name)
                    .map_err(|_| anyhow!("Invalid display name"))?,
                roles,
            };

            iam.create_staff(staff, &meta).await
        }

        Command::ReissueEnrollment { email } => {
            let email =
                EmailAddress::parse(&email).map_err(|_| anyhow!("Invalid email address"))?;

            iam.reissue_staff_enrollment(&email, &meta).await
        }

        Command::ReencryptMfaSecrets { .. } | Command::Help => {
            unreachable!("Handled before connecting with the API role")
        }
    };

    pool.close().await;

    match result {
        Ok(link) => {
            print_link(&link);
            Ok(())
        }

        Err(AccountError::EmailAlreadyUsed) => {
            bail!(
                "An account already uses this email address (staff and customer accounts are separate)"
            )
        }

        Err(AccountError::InvalidRoles) => {
            bail!("At least one role is required, and every role must be an assignable staff role")
        }

        Err(AccountError::NotFound) => bail!("No staff account uses this email address"),

        Err(error) => Err(error).context("Operation failed"),
    }
}

/// Re-encrypts TOTP secrets with the active MFA key.
async fn reencrypt_mfa_secrets(config: &Config, dry_run: bool) -> Result<()> {
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .context("MIGRATION_DATABASE_URL is required (smartcard_migrator role)")?;

    let mut database = DatabaseConfig::from_url(&url).context("Invalid MIGRATION_DATABASE_URL")?;

    database.min_connections = 1;
    database.max_connections = 2;

    let public_environment =
        config.app.environment.is_production() || config.app.environment.is_staging();

    database.validate_for_role(MIGRATOR_ROLE, public_environment)?;

    let pool = database::connect_maintenance(&database).await?;
    let keyring = &config.crypto.mfa_keyring;

    println!("Active MFA key: {}", keyring.active_key_id());
    print_usage("Before", &mfa_keys::mfa_key_usage(&pool).await?);

    if dry_run {
        pool.close().await;
        println!("Dry run: nothing changed.");
        return Ok(());
    }

    let result = mfa_keys::reencrypt_mfa_secrets(&pool, keyring).await;

    let usage = mfa_keys::mfa_key_usage(&pool).await;

    pool.close().await;

    let reencrypted = result.context("Re-encryption stopped")?;

    println!("Re-encrypted secrets: {reencrypted}");
    print_usage("After", &usage?);

    Ok(())
}

fn print_usage(title: &str, usage: &[MfaKeyUsage]) {
    println!("{title}:");

    if usage.is_empty() {
        println!("  no TOTP secret");
    }

    for key in usage {
        println!("  {}: {} secret(s)", key.key_id, key.secrets);
    }
}

fn print_link(link: &StaffEnrollmentLink) {
    let hours = link.expires_in.as_secs() / 3600;

    println!("Staff account: {}", link.user_id);
    println!("Enrollment link (valid {hours} h, shown once, single use):");
    println!();
    println!("  {}", link.url);
    println!();
    println!("Send it through a trusted channel. Anyone holding it can enroll the account.");
}

/// Parses the command line without external dependencies.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Command> {
    let Some(name) = args.next() else {
        return Ok(Command::Help);
    };

    let mut email = None;
    let mut display_name = None;
    let mut roles = Vec::new();

    let command = name.as_str();

    match command {
        "help" | "--help" | "-h" => return Ok(Command::Help),
        "create-staff" | "reissue-enrollment" => {}
        "reencrypt-mfa-secrets" => {
            let dry_run = match args.next().as_deref() {
                None => false,
                Some("--dry-run") => true,
                Some(other) => bail!("Unexpected argument {other} for {command}"),
            };

            if let Some(other) = args.next() {
                bail!("Unexpected argument {other} for {command}");
            }

            return Ok(Command::ReencryptMfaSecrets { dry_run });
        }
        _ => bail!("Unknown command {command}"),
    }

    while let Some(flag) = args.next() {
        let Some(value) = args.next() else {
            bail!("Missing value for {flag}");
        };

        match (command, flag.as_str()) {
            (_, "--email") if email.is_none() => email = Some(value),
            ("create-staff", "--name") if display_name.is_none() => display_name = Some(value),
            ("create-staff", "--role") => roles.push(value.trim().to_ascii_uppercase()),
            _ => bail!("Unexpected argument {flag} for {command}"),
        }
    }

    let email = email.context("--email is required")?;

    match command {
        "create-staff" => Ok(Command::CreateStaff {
            email,
            name: display_name.context("--name is required")?,
            roles,
        }),

        _ => Ok(Command::ReissueEnrollment { email }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> impl Iterator<Item = String> {
        values
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_create_staff() {
        let command = parse(args(&[
            "create-staff",
            "--email",
            "admin@smartcard.tg",
            "--name",
            "Kossi Admin",
            "--role",
            "security_admin",
            "--role",
            "AUDITOR",
        ]))
        .unwrap();

        assert_eq!(
            command,
            Command::CreateStaff {
                email: "admin@smartcard.tg".to_owned(),
                name: "Kossi Admin".to_owned(),
                roles: vec!["SECURITY_ADMIN".to_owned(), "AUDITOR".to_owned()],
            }
        );
    }

    #[test]
    fn parses_reissue_enrollment() {
        assert_eq!(
            parse(args(&["reissue-enrollment", "--email", "a@b.tg"])).unwrap(),
            Command::ReissueEnrollment {
                email: "a@b.tg".to_owned()
            }
        );
    }

    #[test]
    fn rejects_invalid_command_lines() {
        for line in [
            vec!["create-staff", "--email", "a@b.tg"],
            vec!["create-staff", "--email"],
            vec![
                "reissue-enrollment",
                "--role",
                "AUDITOR",
                "--email",
                "a@b.tg",
            ],
            vec!["drop-database"],
            vec!["create-staff", "--email", "a@b.tg", "--email", "c@d.tg"],
        ] {
            assert!(parse(args(&line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn parses_reencrypt_mfa_secrets() {
        assert_eq!(
            parse(args(&["reencrypt-mfa-secrets"])).unwrap(),
            Command::ReencryptMfaSecrets { dry_run: false }
        );
        assert_eq!(
            parse(args(&["reencrypt-mfa-secrets", "--dry-run"])).unwrap(),
            Command::ReencryptMfaSecrets { dry_run: true }
        );

        for line in [
            vec!["reencrypt-mfa-secrets", "--email", "a@b.tg"],
            vec!["reencrypt-mfa-secrets", "--dry-run", "--dry-run"],
        ] {
            assert!(parse(args(&line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn help_needs_no_configuration() {
        assert_eq!(parse(args(&[])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
    }
}
