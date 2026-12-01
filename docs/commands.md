cargo fmt --all &&
cargo fmt --all -- --check &&
cargo check --all-targets --all-features &&
cargo test --all-targets &&
cargo clippy --all-targets --all-features -- -D warnings

cargo check --workspace
cargo test --workspace

printf '\nPGADMIN_DEFAULT_PASSWORD=%s\n' \
"$(openssl rand -hex 32)" >> .env.postgres

docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    up -d --wait
    
4. Démarrage des services
   PostgreSQL avec pgAdmin

```bash
  docker compose \
      --env-file .env.postgres \
      -f infrastructure/postgres/compose.yml \
      --profile tools \
      up -d --wait
```

PostgreSQL uniquement

````bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    up -d --wait
    ```

    Vérifie l'état du conteneur :

    ```bash
    docker compose \
        -f crates/infrastructure/postgres/compose.yml \
        ps
    ```
    Les secrets doivent être conservés localement dans un fichier ignoré par Git pour pouvoir redémarrer le même environnement sans perdre les identifiants.

6. Migrations PostgreSQL
6.1. Installation de SQLx CLI
cargo install sqlx-cli \
    --version 0.8.6 \
    --no-default-features \
    --features rustls,postgres \
    --locked


Vérification :
sqlx --version
````



Migration :
```bash
export MIGRATION_DATABASE_URL="postgresql://smartcard_migrator:${SMARTCARD_MIGRATOR_PASSWORD}@127.0.0.1:5432/smartcard?sslmode=disable"
DATABASE_URL="$MIGRATION_DATABASE_URL" \
    sqlx migrate run --source migrations
DATABASE_URL="$MIGRATION_DATABASE_URL" \
        sqlx migrate info --source migrations
```
