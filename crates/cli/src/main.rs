use adamantine_app::data_dir::made_before_4_0_0;
use adamantine_app::writer_lock::WriterLockError;
use adamantine_cli::exit;
use adamantine_storage::DbError;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let result = adamantine_cli::app::run().await;
    if let Err(error) = &result {
        if let Some(refusal) = made_before_4_0_0(error.as_ref()) {
            eprintln!("{refusal}");
            std::process::exit(exit::SCHEMA_MISMATCH);
        }
        let code = if matches!(
            error.downcast_ref::<WriterLockError>(),
            Some(WriterLockError::Held { .. })
        ) {
            Some(exit::WRITER_LOCK)
        } else if matches!(
            error.downcast_ref::<DbError>(),
            Some(DbError::SchemaOutdated { .. })
        ) {
            Some(exit::SCHEMA_OUTDATED)
        } else if matches!(
            error.downcast_ref::<DbError>(),
            Some(DbError::Missing { .. })
        ) {
            Some(exit::FAILURE)
        } else {
            None
        };
        if let Some(code) = code {
            eprintln!("{error:#}");
            std::process::exit(code);
        }
    }
    result
}
