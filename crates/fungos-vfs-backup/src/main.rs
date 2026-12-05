use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use fungos_vfs_backup::{
    BackupKey, CheckpointOptions, RestoreOptions, S3Config, create_checkpoint, restore_checkpoint,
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
            })?;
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
