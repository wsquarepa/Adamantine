#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let result = adamantine_cli::app::run().await;
    if let Err(error) = &result
        && let Some((code, message)) = adamantine_cli::exit::code_and_message(error)
    {
        if let Some(message) = message {
            eprintln!("{message}");
        }
        std::process::exit(code);
    }
    result
}
