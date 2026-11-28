use smartcard_backend::app::App;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    App::run().await
}
