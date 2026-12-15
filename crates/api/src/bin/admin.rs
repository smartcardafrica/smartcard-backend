//! `smartcard-admin`: operator commands run on the server with the API
//! environment (`.env`, `DATABASE_URL` of the `smartcard_api` role).
//!
//! Staff accounts are never created through public routes. The first
//! administrator is bootstrapped here, without any default password:
//! the command prints a one-time enrollment link.
//!
//! `reencrypt-mfa-secrets` is the only command using the schema owner
//! role (`MIGRATION_DATABASE_URL`): the API role cannot rewrite secrets.
//! //!
//! `issue-card-batch` and `export-card-batch` write the supplier file
//! of a batch, with the NFC write passwords in clear: the file is
//! created with owner-only permissions and never overwritten.

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use uuid::Uuid;

use smartcard_backend::{app::load_dotenv, config::settings::Config, context::AppContext};
use smartcard_domain::{
    iam::{DisplayName, EmailAddress},
    identifiers::BatchId,
    inventory::{BatchNotes, MAX_CARDS_PER_ISSUE, SupplierName, TagType},
    reason::ActionReason,
};
use smartcard_infrastructure::{
    cards::{CardBatches, Initiator, NewBatch},
    database::{self, DatabaseConfig, MIGRATOR_ROLE},
    iam::{
        AccountError, NewStaff, RequestMeta, StaffEnrollmentLink,
        mfa_keys::{self, MfaKeyUsage},
    },
};

/// Reason audited for the file written by `issue-card-batch`.
const INITIAL_EXPORT_REASON: &str = "Initial supplier file written by smartcard-admin";

const USAGE: &str = "\
Usage:
  smartcard-admin create-staff --email <EMAIL> --name <NAME> --role <ROLE> [--role <ROLE>...]
  smartcard-admin reissue-enrollment --email <EMAIL>
  smartcard-admin reencrypt-mfa-secrets [--dry-run]
  smartcard-admin issue-card-batch --supplier <NAME> --quantity <N> --base-url <URL> --output <FILE> [--notes <TEXT>]
  smartcard-admin export-card-batch --batch <REFERENCE> --reason <TEXT> --output <FILE>

Staff roles: SALES, FINANCE, PRODUCTION_OPERATOR, INVENTORY_MANAGER,
SUPPORT, PLATFORM_ADMIN, SECURITY_ADMIN, AUDITOR.

The enrollment link is printed once. Give it to the staff member
through a trusted channel: it lets them choose a password and a TOTP
authenticator.

reencrypt-mfa-secrets re-encrypts every TOTP secret with the active key
of CRYPTO_MFA_KEYS, then prints how many secrets each key protects. It
connects with MIGRATION_DATABASE_URL (smartcard_migrator role). Remove
an old key only when it protects no secret any more.

issue-card-batch creates a batch, issues its cards and writes the
supplier CSV file. --base-url must repeat CARDS_PUBLIC_BASE_URL: the
URLs of produced cards can never change. export-card-batch writes the
file of an existing batch again. Both files contain the NFC write
passwords in clear: keep them private, never commit them.";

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
    IssueCardBatch {
        supplier: String,
        quantity: i32,
        base_url: String,
        output: PathBuf,
        notes: Option<String>,
    },
    ExportCardBatch {
        batch: String,
        reason: String,
        output: PathBuf,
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

    if matches!(
        command,
        Command::IssueCardBatch { .. } | Command::ExportCardBatch { .. }
    ) {
        let cards = context
            .cards()
            .context("Card service is unavailable without PostgreSQL")?;

        let outcome = run_card_command(cards, command, &meta).await;

        pool.close().await;

        return outcome;
    }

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
        Command::IssueCardBatch { .. } | Command::ExportCardBatch { .. } => {
            unreachable!("Handled by run_card_command")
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

/// Runs a card batch command as the operator (audited as SYSTEM).
async fn run_card_command(cards: &CardBatches, command: Command, meta: &RequestMeta) -> Result<()> {
    match command {
        Command::IssueCardBatch {
            supplier,
            quantity,
            base_url,
            output,
            notes,
        } => {
            let configured = cards.public_base_url().as_str();

            if base_url != configured {
                bail!(
                    "CARDS_PUBLIC_BASE_URL is {configured}: pass exactly this value to \
                     --base-url to confirm the permanent URL of the cards"
                );
            }

            let batch = NewBatch {
                supplier_name: SupplierName::parse(&supplier).map_err(|_| {
                    anyhow!("Invalid supplier name (1 to 100 characters, one line)")
                })?,
                tag_type: TagType::Ntag216,
                quantity,
                notes: notes
                    .as_deref()
                    .map(BatchNotes::parse)
                    .transpose()
                    .map_err(|_| anyhow!("Invalid notes (1 to 500 characters, one line)"))?,
            };

            // Created first, so an existing file stops the command
            // before any card is issued.
            let file = create_private_file(&output)?;

            let result = issue_batch(cards, batch, meta).await;

            let file_result = match result {
                Ok(csv) => write_file(file, &csv.0).map(|()| csv.1),
                Err(error) => Err(error),
            };

            match file_result {
                Ok(summary) => {
                    println!("{summary}");
                    print_file_warning(&output);
                    Ok(())
                }

                Err(error) => {
                    // Never leave an empty or partial file behind.
                    let _ = std::fs::remove_file(&output);
                    Err(error)
                }
            }
        }

        Command::ExportCardBatch {
            batch,
            reason,
            output,
        } => {
            let reason = ActionReason::parse(&reason)
                .map_err(|_| anyhow!("Invalid reason (10 to 500 characters, one line)"))?;

            let file = create_private_file(&output)?;

            let result = async {
                let summary = cards
                    .batch_by_reference(Initiator::Operator, &batch, meta)
                    .await
                    .context("Unknown batch reference")?;

                let supplier_file = cards
                    .supplier_file(
                        Initiator::Operator,
                        BatchId::from_uuid(summary.id),
                        &reason,
                        meta,
                    )
                    .await
                    .context("Supplier file export failed")?;

                write_file(file, &supplier_file.to_csv())?;

                Ok::<_, anyhow::Error>(supplier_file.rows.len())
            }
            .await;

            match result {
                Ok(rows) => {
                    println!(
                        "Batch {batch}: {rows} card(s) written to {}",
                        output.display()
                    );
                    print_file_warning(&output);
                    Ok(())
                }

                Err(error) => {
                    let _ = std::fs::remove_file(&output);
                    Err(error)
                }
            }
        }

        _ => unreachable!("Only card commands are routed here"),
    }
}

/// Creates the batch, issues every card and builds the supplier file.
/// Returns the CSV and a summary line.
async fn issue_batch(
    cards: &CardBatches,
    batch: NewBatch,
    meta: &RequestMeta,
) -> Result<(String, String)> {
    let quantity = batch.quantity;

    let created = cards
        .create_batch(Initiator::Operator, batch, None, meta)
        .await
        .context("Batch creation failed")?
        .value;

    let id = BatchId::from_uuid(created.id);
    let mut remaining = quantity;

    while remaining > 0 {
        let chunk = remaining.min(MAX_CARDS_PER_ISSUE);

        cards
            .issue_cards(Initiator::Operator, id, chunk, None, meta)
            .await
            .with_context(|| format!("Card issuance failed for batch {}", created.reference))?;

        remaining -= chunk;
    }

    let reason = ActionReason::parse(INITIAL_EXPORT_REASON)
        .map_err(|_| anyhow!("Invalid built-in export reason"))?;

    let file = cards
        .supplier_file(Initiator::Operator, id, &reason, meta)
        .await
        .with_context(|| {
            format!(
                "Supplier file export failed for batch {}",
                created.reference
            )
        })?;

    let summary = format!(
        "Batch {} created: {} card(s), URLs {}/c/<token>/n and /q",
        created.reference,
        file.rows.len(),
        created.public_base_url
    );

    Ok((file.to_csv(), summary))
}

/// Creates a new file readable by its owner only; never overwrites.
fn create_private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();

    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }

    options
        .open(path)
        .with_context(|| format!("Cannot create {} (it must not exist yet)", path.display()))
}

fn write_file(mut file: File, contents: &str) -> Result<()> {
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .context("Cannot write the supplier file")
}

fn print_file_warning(path: &Path) {
    println!();
    println!(
        "{} contains the NFC write passwords in clear. Send it to the supplier \
         through a private channel, keep a protected copy, never commit it.",
        path.display()
    );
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
        "issue-card-batch" | "export-card-batch" => return parse_card_command(command, args),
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

/// Parses `issue-card-batch` and `export-card-batch`.
fn parse_card_command(command: &str, mut args: impl Iterator<Item = String>) -> Result<Command> {
    let allowed: &[&str] = match command {
        "issue-card-batch" => &[
            "--supplier",
            "--quantity",
            "--base-url",
            "--output",
            "--notes",
        ],
        _ => &["--batch", "--reason", "--output"],
    };

    let mut values: Vec<(String, String)> = Vec::new();

    while let Some(flag) = args.next() {
        if !allowed.contains(&flag.as_str()) || values.iter().any(|(seen, _)| *seen == flag) {
            bail!("Unexpected argument {flag} for {command}");
        }

        let Some(value) = args.next() else {
            bail!("Missing value for {flag}");
        };

        values.push((flag, value));
    }

    let mut take = |flag: &str| {
        values
            .iter()
            .position(|(seen, _)| seen == flag)
            .map(|index| values.swap_remove(index).1)
    };

    let output = PathBuf::from(take("--output").context("--output is required")?);

    if command == "issue-card-batch" {
        let quantity = take("--quantity")
            .context("--quantity is required")?
            .parse::<i32>()
            .ok()
            .filter(|quantity| {
                (1..=smartcard_domain::inventory::MAX_BATCH_QUANTITY).contains(quantity)
            })
            .context("--quantity must be between 1 and 10000")?;

        return Ok(Command::IssueCardBatch {
            supplier: take("--supplier").context("--supplier is required")?,
            quantity,
            base_url: take("--base-url").context("--base-url is required")?,
            output,
            notes: take("--notes"),
        });
    }

    Ok(Command::ExportCardBatch {
        batch: take("--batch").context("--batch is required")?,
        reason: take("--reason").context("--reason is required")?,
        output,
    })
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
    fn parses_card_batch_commands() {
        assert_eq!(
            parse(args(&[
                "issue-card-batch",
                "--supplier",
                "Shenzhen NFC",
                "--quantity",
                "100",
                "--base-url",
                "https://tap.smartcardafrica.online",
                "--output",
                "lot.csv",
            ]))
            .unwrap(),
            Command::IssueCardBatch {
                supplier: "Shenzhen NFC".to_owned(),
                quantity: 100,
                base_url: "https://tap.smartcardafrica.online".to_owned(),
                output: PathBuf::from("lot.csv"),
                notes: None,
            }
        );

        assert_eq!(
            parse(args(&[
                "export-card-batch",
                "--output",
                "lot.csv",
                "--batch",
                "B-00001",
                "--reason",
                "Renvoi au fournisseur",
            ]))
            .unwrap(),
            Command::ExportCardBatch {
                batch: "B-00001".to_owned(),
                reason: "Renvoi au fournisseur".to_owned(),
                output: PathBuf::from("lot.csv"),
            }
        );

        for line in [
            vec!["issue-card-batch", "--supplier", "S", "--quantity", "100"],
            vec![
                "issue-card-batch",
                "--supplier",
                "S",
                "--quantity",
                "0",
                "--base-url",
                "https://a.b",
                "--output",
                "f.csv",
            ],
            vec![
                "issue-card-batch",
                "--supplier",
                "S",
                "--quantity",
                "10001",
                "--base-url",
                "https://a.b",
                "--output",
                "f.csv",
            ],
            vec![
                "issue-card-batch",
                "--supplier",
                "S",
                "--supplier",
                "T",
                "--quantity",
                "1",
                "--base-url",
                "https://a.b",
                "--output",
                "f.csv",
            ],
            vec![
                "export-card-batch",
                "--batch",
                "B-00001",
                "--output",
                "f.csv",
            ],
            vec![
                "export-card-batch",
                "--batch",
                "B-00001",
                "--reason",
                "Renvoi au fournisseur",
                "--output",
                "f.csv",
                "--quantity",
                "5",
            ],
            vec!["export-card-batch", "--output"],
        ] {
            assert!(parse(args(&line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn private_files_are_never_overwritten() {
        let directory = std::env::temp_dir().join(format!("smartcard-admin-{}", Uuid::now_v7()));

        std::fs::create_dir(&directory).unwrap();

        let path = directory.join("lot.csv");

        write_file(create_private_file(&path).unwrap(), "secret").unwrap();

        assert!(create_private_file(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(&path).unwrap().permissions().mode();

            assert_eq!(mode & 0o777, 0o600);
        }

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn help_needs_no_configuration() {
        assert_eq!(parse(args(&[])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
    }
}
