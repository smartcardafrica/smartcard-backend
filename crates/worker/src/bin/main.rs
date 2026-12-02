use smartcard_worker::app;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app::run().await
}
