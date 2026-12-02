use serde_json::Value;

use smartcard_application::idempotency::IdempotencyDecision;

use sqlx::{Postgres, Transaction};

type StoredRecord = (Vec<u8>, String, Option<i16>, Option<Value>, bool);

/// Reserves an idempotency key in the caller-owned transaction.
pub async fn reserve(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &str,
    request_hash: &[u8; 32],
) -> Result<IdempotencyDecision, sqlx::Error> {
    let inserted = sqlx::query(
        r#"
        INSERT INTO operations.idempotency_records (
            scope,
            key,
            request_hash
        )
        VALUES ($1, $2, $3)
        ON CONFLICT (scope, key) DO NOTHING
        "#,
    )
    .bind(scope)
    .bind(key)
    .bind(&request_hash[..])
    .execute(&mut **transaction)
    .await?;

    if inserted.rows_affected() == 1 {
        return Ok(IdempotencyDecision::New);
    }

    let (stored_hash, state, response_status, response_safe, unexpired) =
        sqlx::query_as::<_, StoredRecord>(
            r#"
        SELECT
            request_hash,
            state,
            response_status,
            response_safe,
            expires_at > clock_timestamp()
        FROM operations.idempotency_records
        WHERE scope = $1
            AND key = $2
        FOR UPDATE
        "#,
        )
        .bind(scope)
        .bind(key)
        .fetch_one(&mut **transaction)
        .await?;

    if !unexpired {
        return Ok(IdempotencyDecision::Expired);
    }

    if stored_hash.as_slice() != &request_hash[..] {
        return Ok(IdempotencyDecision::Conflict);
    }

    match (state.as_str(), response_status, response_safe) {
        ("COMPLETED", Some(status), Some(body)) => Ok(IdempotencyDecision::Replay { status, body }),

        ("IN_PROGRESS", None, None) => Ok(IdempotencyDecision::InProgress),

        _ => Err(sqlx::Error::Protocol(
            "Invalid stored idempotency state".to_owned(),
        )),
    }
}

/// Stores a replay-safe response in the same transaction.
pub async fn complete(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &str,
    status: i16,
    response: &Value,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE operations.idempotency_records
        SET state = 'COMPLETED',
            response_status = $3,
            response_safe = $4
        WHERE scope = $1
            AND key = $2
            AND state = 'IN_PROGRESS'
        "#,
    )
    .bind(scope)
    .bind(key)
    .bind(status)
    .bind(response)
    .execute(&mut **transaction)
    .await?;

    Ok(result.rows_affected() == 1)
}
