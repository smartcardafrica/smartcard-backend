//! `smartcard-admin`: operator commands run on the server with the API
//! environment (`.env`, `DATABASE_URL` of the `smartcard_api` role).
//!
//! Staff accounts are never created through public routes. The first
//! administrator is bootstrapped here, without any default password:
//! the command prints a one-time enrollment link.

use anyhow::{Context, Result, anyhow, bail};
use uuid::Uuid;

use smartcard_backend::{app::load_dotenv, config::settings::Config, context::AppContext};
use smartcard_domain::iam::{DisplayName, EmailAddress};
use smartcard_infrastructure::{
    database,
    iam::{AccountError, NewStaff, RequestMeta, StaffEnrollmentLink},
};

const USAGE: &str = "\
Usage:
  smartcard-admin create-staff --email <EMAIL> --name <NAME> --role <ROLE> [--role <ROLE>...]
  smartcard-admin reissue-enrollment --email <EMAIL>

Staff roles: SALES, FINANCE, PRODUCTION_OPERATOR, INVENTORY_MANAGER,
SUPPORT, PLATFORM_ADMIN, SECURITY_ADMIN, AUDITOR.

The enrollment link is printed once. Give it to the staff member
through a trusted channel: it lets them choose a password and a TOTP
authenticator.";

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

        Command::Help => unreachable!("Help is handled before connecting"),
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
    fn help_needs_no_configuration() {
        assert_eq!(parse(args(&[])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
    }
}
