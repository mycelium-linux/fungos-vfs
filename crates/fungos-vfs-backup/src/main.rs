use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use fungos_vfs_backup::{
    BackupKey, CheckpointOptions, ContinuationOptions, DEFAULT_CONTINUATION_KEY, RestoreOptions,
    S3Config, adopt_continuation, create_checkpoint, read_continuation, restore_checkpoint,
};

#[derive(Parser)]
#[command(about = "Encrypted joint VFS + Records checkpoint over an S3-compatible replica")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Create {
        #[arg(long)]
        vfs_root: PathBuf,
        #[arg(long)]
        cas: Option<PathBuf>,
        #[arg(long)]
        records_db: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long, default_value = "local")]
        namespace: String,
        /// Commit a durable continuation pointer in the canonical Records DB.
        #[arg(long)]
        continuation: bool,
        #[arg(long, default_value = DEFAULT_CONTINUATION_KEY)]
        continuation_key: String,
        /// Compare-and-swap against this generation. Omit to read the current
        /// generation before uploading; a newer commit fences this attempt.
        #[arg(long)]
        expect_generation: Option<u64>,
    },
    Restore {
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        vfs_root: PathBuf,
        #[arg(long)]
        cas: Option<PathBuf>,
        #[arg(long)]
        records_out: PathBuf,
    },
    /// Resume from the last durable continuation pointer in canonical Records.
    Resume {
        #[arg(long)]
        records_db: PathBuf,
        #[arg(long, default_value = DEFAULT_CONTINUATION_KEY)]
        continuation_key: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        vfs_root: PathBuf,
        #[arg(long)]
        cas: Option<PathBuf>,
        #[arg(long)]
        records_out: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Create {
            vfs_root,
            cas,
            records_db,
            endpoint,
            bucket,
            access_key,
            secret_key,
            region,
            key_file,
            namespace,
            continuation,
            continuation_key,
            expect_generation,
        } => {
            let receipt = create_checkpoint(&CheckpointOptions {
                vfs_root,
                cas,
                records_db,
                s3: S3Config {
                    endpoint,
                    bucket,
                    access_key,
                    secret_key,
                    region,
                },
                key: BackupKey::from_file(&key_file)?,
                namespace,
                continuation: continuation.then_some(ContinuationOptions {
                    key: continuation_key,
                    expected_generation: expect_generation,
                }),
            })?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Command::Resume {
            records_db,
            continuation_key,
            endpoint,
            bucket,
            access_key,
            secret_key,
            region,
            key_file,
            vfs_root,
            cas,
            records_out,
        } => {
            let pointer = read_continuation(&records_db, &continuation_key)?
                .ok_or_else(|| anyhow::anyhow!("no durable continuation pointer"))?;
            let restored_records = records_out.clone();
            let mut receipt = restore_checkpoint(&RestoreOptions {
                backup_id: pointer.backup_id.clone(),
                s3: S3Config {
                    endpoint,
                    bucket,
                    access_key,
                    secret_key,
                    region,
                },
                key: BackupKey::from_file(&key_file)?,
                vfs_root,
                cas,
                records_out,
            })?;
            receipt.continuation = Some(adopt_continuation(
                &restored_records,
                &continuation_key,
                pointer,
                || Ok(()),
            )?);
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Command::Restore {
            backup_id,
            endpoint,
            bucket,
            access_key,
            secret_key,
            region,
            key_file,
            vfs_root,
            cas,
            records_out,
        } => {
            let receipt = restore_checkpoint(&RestoreOptions {
                backup_id,
                s3: S3Config {
                    endpoint,
                    bucket,
                    access_key,
                    secret_key,
                    region,
                },
                key: BackupKey::from_file(&key_file)?,
                vfs_root,
                cas,
                records_out,
            })?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
    }
    Ok(())
}
