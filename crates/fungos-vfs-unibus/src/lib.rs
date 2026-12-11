//! Unibus `unibus.content` hydrator for pull-through VFS cache nodes.
//!
//! This is an L2 user of Unibus's L1 transport. It sends bounded content fetch
//! requests and reconstructs the file from correlated data frames.

mod provider;

pub use provider::ContentService;

use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use fungos_vfs::{
    CONTENT_DATA_KIND, CONTENT_ERROR_KIND, CONTENT_FETCH_KIND, ContentData, ContentError,
    ContentFetch, ContentId, Hydrator, MAX_RANGE_BYTES, VfsError,
};
use unibus::{Message, client::Client};

struct Flight {
    status: Mutex<FlightStatus>,
    wake: Condvar,
}

struct FlightStatus {
    started: bool,
    result: Option<Result<Vec<u8>, String>>,
}

pub struct UnibusHydrator {
    client: Arc<Client>,
    destination: Option<String>,
    timeout: Duration,
    /// A cold CID is fetched once even when several callers ask at once.
    flights: Mutex<HashMap<ContentId, Arc<Flight>>>,
}

impl UnibusHydrator {
    pub fn new(client: Arc<Client>, destination: Option<String>) -> Self {
        Self {
            client,
            destination,
            timeout: Duration::from_secs(20),
            flights: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn request_range(
        &self,
        content_id: &ContentId,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, VfsError> {
        let request_id = unibus::envelope::next_request_id();
        let fetch = ContentFetch {
            request_id: request_id.clone(),
            content_id: content_id.clone(),
            offset,
            length,
            locator: None,
        };
        fetch.validate()?;
        let body = serde_json::to_value(&fetch)
            .map_err(|error| VfsError::Transport(format!("encode content request: {error}")))?;
        let mut envelope = self
            .client
            .envelope(
                self.destination.as_deref(),
                Message::new(CONTENT_FETCH_KIND, body),
            )
            .map_err(|error| VfsError::Transport(format!("build content request: {error:#}")))?;
        envelope.payload_bytes = 0;
        self.client
            .send(&envelope, &[])
            .map_err(|error| VfsError::Transport(format!("send content request: {error:#}")))?;

        let deadline = Instant::now() + self.timeout;
        loop {
            if Instant::now() >= deadline {
                return Err(VfsError::Transport(format!(
                    "timed out fetching {content_id} at {offset}"
                )));
            }
            let Some((envelope, payload)) = self.client.try_read().map_err(|error| {
                VfsError::Transport(format!("read content response: {error:#}"))
            })?
            else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            if envelope.message.kind == CONTENT_ERROR_KIND {
                let error: ContentError = serde_json::from_value(envelope.message.body.into())
                    .map_err(|error| {
                        VfsError::Transport(format!("decode content error: {error}"))
                    })?;
                if error.request_id == request_id {
                    return Err(VfsError::Transport(format!(
                        "content {} failed: {} ({})",
                        error.request_id, error.code, error.detail
                    )));
                }
                continue;
            }
            if envelope.message.kind != CONTENT_DATA_KIND {
                continue;
            }
            let data: ContentData = serde_json::from_value(envelope.message.body.into())
                .map_err(|error| VfsError::Transport(format!("decode content data: {error}")))?;
            if data.request_id != request_id {
                continue;
            }
            if data.content_id != *content_id || data.offset != offset {
                return Err(VfsError::Transport(
                    "content response does not match request".into(),
                ));
            }
            if payload.len() > length as usize {
                return Err(VfsError::Transport(
                    "content response exceeds requested range".into(),
                ));
            }
            if data.length as usize != payload.len() {
                return Err(VfsError::Transport(
                    "content response length does not match payload".into(),
                ));
            }
            return Ok(payload);
        }
    }
}

impl UnibusHydrator {
    fn fetch_uncached(&self, content_id: &ContentId, size: u64) -> Result<Vec<u8>, VfsError> {
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        while (bytes.len() as u64) < size {
            let remaining = size - bytes.len() as u64;
            let length = remaining.min(u64::from(MAX_RANGE_BYTES)) as u32;
            let chunk = self.request_range(content_id, bytes.len() as u64, length)?;
            if chunk.is_empty() {
                return Err(VfsError::Transport(format!(
                    "empty content range for {content_id}"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        if ContentId::from_bytes(&bytes) != *content_id {
            return Err(VfsError::InvalidContentId(content_id.to_string()));
        }
        Ok(bytes)
    }
}

impl UnibusHydrator {
    /// Fetch into a CID-specific staging file, resuming a verified prefix.
    ///
    /// The provider protocol is ranged; this path never holds the whole object
    /// in memory. A failed attempt leaves the partial file for the next attempt
    /// to resume. The final hash is checked here, and again when the VFS
    /// publishes the staged file.
    fn fetch_uncached_to_path(
        &self,
        content_id: &ContentId,
        size: u64,
        destination: &Path,
    ) -> Result<(), VfsError> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(destination)?;
        let mut have = file.metadata()?.len();
        if have > size {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            have = 0;
        } else {
            file.seek(SeekFrom::Start(0))?;
        }
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut prefix = have;
        while prefix > 0 {
            let want = usize::try_from(prefix.min(buffer.len() as u64)).unwrap_or(buffer.len());
            let read = file.read(&mut buffer[..want])?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            prefix -= read as u64;
        }
        file.seek(SeekFrom::End(0))?;
        while have < size {
            let remaining = size - have;
            let length = remaining.min(u64::from(MAX_RANGE_BYTES)) as u32;
            let chunk = self.request_range(content_id, have, length)?;
            if chunk.is_empty() {
                return Err(VfsError::Transport(format!(
                    "empty content range for {content_id} at {have}"
                )));
            }
            file.write_all(&chunk)?;
            hasher.update(&chunk);
            have += chunk.len() as u64;
        }
        file.sync_all()?;
        if ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))? != *content_id {
            let _ = fs::remove_file(destination);
            return Err(VfsError::InvalidContentId(content_id.to_string()));
        }
        Ok(())
    }
}

impl Hydrator for UnibusHydrator {
    fn fetch_to_path(
        &self,
        _path: &str,
        content_id: &ContentId,
        size: u64,
        destination: &Path,
    ) -> Result<(), VfsError> {
        self.fetch_uncached_to_path(content_id, size, destination)
    }

    fn fetch(&self, _path: &str, content_id: &ContentId, size: u64) -> Result<Vec<u8>, VfsError> {
        let (flight, leader) = {
            let mut flights = self.flights.lock().expect("hydration flight map");
            let flight = flights
                .entry(content_id.clone())
                .or_insert_with(|| {
                    Arc::new(Flight {
                        status: Mutex::new(FlightStatus {
                            started: false,
                            result: None,
                        }),
                        wake: Condvar::new(),
                    })
                })
                .clone();
            let leader = {
                let mut status = flight.status.lock().expect("hydration flight");
                let leader = !status.started;
                if leader {
                    status.started = true;
                }
                leader
            };
            (flight, leader)
        };

        if !leader {
            let mut status = flight.status.lock().expect("hydration flight wait");
            while status.result.is_none() {
                status = flight.wake.wait(status).expect("hydration flight wait");
            }
            return match &status.result {
                Some(Ok(bytes)) => Ok(bytes.clone()),
                Some(Err(error)) => Err(VfsError::Transport(error.clone())),
                None => Err(VfsError::Transport(
                    "hydration flight ended without a result".into(),
                )),
            };
        }

        let result = self.fetch_uncached(content_id, size);
        let stored = result
            .as_ref()
            .map(|bytes| Ok(bytes.clone()))
            .unwrap_or_else(|error| Err(error.to_string()));
        {
            let mut status = flight.status.lock().expect("hydration flight publish");
            status.result = Some(stored);
            flight.wake.notify_all();
        }
        self.flights
            .lock()
            .expect("hydration flight map")
            .remove(content_id);
        if let Some(status) = flight
            .status
            .lock()
            .expect("hydration flight publish")
            .result
            .as_ref()
        {
            match status {
                Ok(bytes) => return Ok(bytes.clone()),
                Err(error) => return Err(VfsError::Transport(error.clone())),
            }
        }
        Err(VfsError::Transport(
            "hydration flight ended without a result".into(),
        ))
    }
}
