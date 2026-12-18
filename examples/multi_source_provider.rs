//! Bounded multi-source provider fetch for a trusted piece manifest.
//!
//! Usage:
//!   multi_source_provider manifest <base> <manifest.json>
//!   multi_source_provider fetch <manifest.json> <out> <name:start-end=endpoint>...

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use fungos_vfs::{
    ContentId, FetchPolicy, Manifest, Piece, PieceSource, ProviderReplica, Replica, VerifiedRanges,
    empty_have, fetch_multi,
};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct Checkpoint {
    dir: PathBuf,
    object: String,
    lock: Arc<Mutex<()>>,
}

#[derive(Default, Deserialize, Serialize)]
struct Bitmap {
    content_id: String,
    offsets: BTreeSet<u64>,
}

impl Checkpoint {
    fn new(dir: PathBuf, manifest: &Manifest) -> Self {
        fs::create_dir_all(dir.join("parts")).expect("checkpoint parts");
        Self {
            dir,
            object: manifest.content_id.to_string(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn part_path(&self, piece: &Piece) -> PathBuf {
        self.dir
            .join("parts")
            .join(format!("{}-{}.piece", piece.offset, piece.length))
    }

    fn load(&self, manifest: &Manifest) -> (Vec<Option<Vec<u8>>>, VerifiedRanges, usize) {
        let mut have = empty_have(manifest);
        let mut verified = VerifiedRanges::for_manifest(manifest);
        let path = self.dir.join("bitmap.json");
        let Ok(bytes) = fs::read(&path) else {
            return (have, verified, 0);
        };
        let bitmap: Bitmap = serde_json::from_slice(&bytes).unwrap_or_default();
        if bitmap.content_id != self.object {
            return (have, verified, 0);
        }
        let mut restored = 0;
        for (index, piece) in manifest.pieces.iter().enumerate() {
            if !bitmap.offsets.contains(&piece.offset) {
                continue;
            }
            let Ok(piece_bytes) = fs::read(self.part_path(piece)) else {
                continue;
            };
            if piece_bytes.len() == piece.length as usize
                && ContentId::from_bytes(&piece_bytes) == piece.content_id
            {
                have[index] = Some(piece_bytes);
                verified.mark(index);
                restored += 1;
            }
        }
        (have, verified, restored)
    }

    fn record(&self, piece: &Piece, bytes: &[u8]) {
        let _guard = self.lock.lock().unwrap();
        let part = self.part_path(piece);
        let temporary = part.with_extension("tmp");
        fs::write(&temporary, bytes).expect("write checkpoint part");
        fs::rename(&temporary, &part).expect("publish checkpoint part");
        let path = self.dir.join("bitmap.json");
        let mut bitmap = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Bitmap>(&bytes).ok())
            .unwrap_or_else(|| Bitmap {
                content_id: self.object.clone(),
                offsets: BTreeSet::new(),
            });
        bitmap.offsets.insert(piece.offset);
        fs::write(&path, serde_json::to_vec(&bitmap).unwrap()).expect("write checkpoint bitmap");
    }
}

struct Peer {
    name: String,
    object: ContentId,
    endpoint: String,
    client: Mutex<Option<ProviderReplica>>,
    start: u64,
    end: u64,
    bytes: AtomicU64,
    calls: AtomicUsize,
    failures: AtomicUsize,
    micros: AtomicU64,
    checkpoint: Option<Checkpoint>,
}

impl Peer {
    fn new(
        name: String,
        endpoint: &str,
        start: u64,
        end: u64,
        object: ContentId,
        checkpoint: Option<Checkpoint>,
    ) -> Self {
        Self {
            name,
            object,
            endpoint: endpoint.to_owned(),
            client: Mutex::new(None),
            start,
            end,
            bytes: AtomicU64::new(0),
            calls: AtomicUsize::new(0),
            failures: AtomicUsize::new(0),
            micros: AtomicU64::new(0),
            checkpoint,
        }
    }
}

impl PieceSource for Peer {
    fn name(&self) -> &str {
        &self.name
    }

    fn has(&self, piece: &Piece) -> bool {
        piece.offset >= self.start && piece.offset + u64::from(piece.length) <= self.end
    }

    fn piece(&self, piece: &Piece) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        let result = (|| {
            let mut client = self.client.lock().map_err(|_| "client lock poisoned")?;
            if client.is_none() {
                *client = Some(
                    ProviderReplica::connect_with_timeout(&self.endpoint, Duration::from_secs(120))
                        .map_err(|error| error.to_string())?,
                );
            }
            let client = client.as_ref().expect("client connected");
            let mut bytes = Vec::with_capacity(piece.length as usize);
            let mut offset = 0u32;
            while offset < piece.length {
                let length = (piece.length - offset).min(64 * 1024);
                let range = client
                    .fetch_range(&self.object, piece.offset + u64::from(offset), length)
                    .map_err(|error| error.to_string())?;
                bytes.extend_from_slice(&range.bytes);
                offset += length;
            }
            Ok::<Vec<u8>, String>(bytes)
        })();
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.micros.fetch_add(
            started.elapsed().as_micros().try_into().unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let result = result.and_then(|bytes| {
            if bytes.len() != piece.length as usize
                || ContentId::from_bytes(&bytes) != piece.content_id
            {
                return Err(format!("peer {} returned corrupt bytes", self.name));
            }
            self.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            if let Some(checkpoint) = &self.checkpoint {
                checkpoint.record(piece, &bytes);
            }
            Ok(bytes)
        });
        if let Err(error) = &result {
            self.failures.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "peer {} piece {} failed: {}",
                self.name, piece.content_id, error
            );
        }
        result
    }
}

#[derive(Serialize)]
struct PeerReport {
    name: String,
    start: u64,
    end: u64,
    bytes: u64,
    calls: usize,
    failures: usize,
    micros: u64,
    bytes_per_second: u64,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("manifest") if args.len() == 3 => {
            let bytes = fs::read(&args[1]).expect("read base");
            let manifest = Manifest::of(&bytes);
            fs::write(&args[2], serde_json::to_vec(&manifest).unwrap()).expect("write manifest");
            println!("{}", manifest.content_id);
        }
        Some("fetch") if args.len() >= 4 => {
            let manifest: Manifest =
                serde_json::from_slice(&fs::read(&args[1]).expect("read manifest"))
                    .expect("parse manifest");
            let output = Path::new(&args[2]);
            let mut source_args = &args[3..];
            let checkpoint = if source_args.first().is_some_and(|arg| arg == "--checkpoint") {
                if source_args.len() < 3 {
                    panic!("--checkpoint needs a directory and at least one source");
                }
                let checkpoint = Checkpoint::new(PathBuf::from(&source_args[1]), &manifest);
                source_args = &source_args[2..];
                Some(checkpoint)
            } else {
                None
            };
            let mut sources: Vec<Arc<dyn PieceSource>> = Vec::new();
            let mut peers = Vec::new();
            for spec in source_args {
                let (left, endpoint) = spec
                    .split_once('=')
                    .expect("source name:start-end=endpoint");
                let (name, range) = left.split_once(':').expect("source name:start-end");
                let (start, end) = range.split_once('-').expect("source start-end");
                let peer = Arc::new(Peer::new(
                    name.to_owned(),
                    endpoint,
                    start.parse().unwrap(),
                    end.parse().unwrap(),
                    manifest.content_id.clone(),
                    checkpoint.clone(),
                ));
                peers.push(Arc::clone(&peer));
                sources.push(peer);
            }
            let (mut have, mut verified, restored) = match &checkpoint {
                Some(checkpoint) => checkpoint.load(&manifest),
                None => (
                    empty_have(&manifest),
                    VerifiedRanges::for_manifest(&manifest),
                    0,
                ),
            };
            eprintln!(
                "checkpoint restored {restored}/{} pieces",
                manifest.pieces.len()
            );
            let policy = FetchPolicy {
                max_inflight: 8,
                max_per_source: 4,
                max_retries: 40,
                retry_delay: Duration::from_millis(25),
            };
            let started = Instant::now();
            let assembled = fetch_multi(&manifest, &sources, &mut have, &mut verified, policy)
                .expect("multi-source fetch");
            let elapsed = started.elapsed();
            fs::write(output, &assembled).expect("write output");
            let reports: Vec<PeerReport> = peers
                .iter()
                .map(|peer| {
                    let bytes = peer.bytes.load(Ordering::Relaxed);
                    let micros = peer.micros.load(Ordering::Relaxed);
                    PeerReport {
                        name: peer.name.clone(),
                        start: peer.start,
                        end: peer.end,
                        bytes,
                        calls: peer.calls.load(Ordering::Relaxed),
                        failures: peer.failures.load(Ordering::Relaxed),
                        micros,
                        bytes_per_second: bytes.saturating_mul(1_000_000) / micros.max(1),
                    }
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "content_id": manifest.content_id,
                    "size": manifest.size,
                    "pieces": manifest.pieces.len(),
                    "verified": verified.marked(),
                    "restored": restored,
                    "elapsed_micros": elapsed.as_micros(),
                    "peers": reports,
                }))
                .unwrap()
            );
        }
        _ => {
            eprintln!(
                "usage: multi_source_provider manifest <base> <manifest.json> | fetch <manifest.json> <out> <name:start-end=endpoint>..."
            );
            std::process::exit(2);
        }
    }
}
