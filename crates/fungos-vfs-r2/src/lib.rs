//! An S3 bucket as a [`Replica`], signed the way R2 and AWS both expect.
//!
//! SigV4 is the part that has to be exactly right and is therefore the part that
//! is tested against published vectors rather than against a live bucket: a
//! signature that is *nearly* right fails with a 403 whose body explains nothing.
//! [`Credentials::sign`] is pure — it takes the request parts and the timestamp
//! and returns the headers — so the test vectors can pin it without a network.
//!
//! Two things this deliberately does not do:
//!
//! - it does not invent a key layout to save a round trip; a bucket holds
//!   `<first two hex>/<hex>`, the same shape as the local store and a disk replica,
//!   so anything that can read one mirror can read the others by hand;
//! - it does not hide the credential source. `R2_ACCESS_KEY_ID`,
//!   `R2_SECRET_ACCESS_KEY` and `R2_ENDPOINT` come from the environment, and a
//!   missing one is a configuration error rather than a request that fails later.

use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::Duration,
};

use fungos_vfs::{ContentId, FetchedRange, Replica, Stored, VfsError};
use ring::{
    digest,
    hmac::{self, Key},
};
use serde::{Deserialize, Serialize};

pub const ACCESS_KEY_ENV: &str = "R2_ACCESS_KEY_ID";
pub const SECRET_KEY_ENV: &str = "R2_SECRET_ACCESS_KEY";
pub const ENDPOINT_ENV: &str = "R2_ENDPOINT";
pub const REGION_ENV: &str = "R2_REGION";

/// The credential pair and region a request is signed with.
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

/// The parts of a request that the signature covers.
pub struct CanonicalRequest<'a> {
    pub method: &'a str,
    /// The path, before encoding.
    pub path: &'a str,
    /// Query parameters, in any order; they are sorted and encoded here.
    pub query: Vec<(&'a str, String)>,
    /// Headers the signature covers. `host` must be among them.
    pub headers: Vec<(&'a str, String)>,
    /// The hex SHA-256 of the body, or the hash of nothing for a bodyless request.
    pub payload_hash: &'a str,
}

/// What a signature produced, including the intermediate strings so a failing
/// request can be explained instead of guessed at.
#[derive(Debug)]
pub struct Signed {
    pub authorization: String,
    pub signed_headers: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

/// The SHA-256 of an empty body: what a GET or a HEAD signs.
pub fn empty_payload_hash() -> String {
    hex(digest::digest(&digest::SHA256, b"").as_ref())
}

pub fn payload_hash(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Percent-encode everything but the unreserved set, which is what SigV4 means by
/// "URI-encoded". Keys here are hex, so this is a correctness detail rather than a
/// common path — and it is still done, because a key that needs encoding is
/// exactly the one that would otherwise sign differently from how it is sent.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            b'/' => out.push('/'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    let key = Key::new(hmac::HMAC_SHA256, key);
    hex(hmac::sign(&key, data).as_ref())
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, data).as_ref().to_vec()
}

impl Credentials {
    /// Sign a request for `amz_date` — `20130524T000000Z`, passed in rather than
    /// read from the clock so the test vectors can pin it.
    pub fn sign(&self, request: &CanonicalRequest<'_>, amz_date: &str) -> Result<Signed, VfsError> {
        let date = amz_date
            .get(..8)
            .ok_or_else(|| VfsError::Config(format!("timestamp {amz_date:?} is not IS08601")))?;

        let mut headers = request.headers.clone();
        if !headers.iter().any(|(name, _)| *name == "host") {
            return Err(VfsError::Config(
                "a signed request must include the host header".to_owned(),
            ));
        }
        headers.sort_by(|left, right| left.0.cmp(right.0));
        let canonical_headers: String = headers
            .iter()
            .map(|(name, value)| format!("{}:{}\n", name.to_ascii_lowercase(), value.trim()))
            .collect();
        let signed_headers = headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(";");

        let mut query = request
            .query
            .iter()
            .map(|(name, value)| (encode_query(name), encode_query(value)))
            .collect::<Vec<_>>();
        query.sort();
        let canonical_query = query
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            request.method,
            encode(request.path),
            canonical_query,
            canonical_headers,
            signed_headers,
            request.payload_hash
        );

        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref())
        );

        let mut key = hmac_bytes(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date.as_bytes(),
        );
        key = hmac_bytes(&key, self.region.as_bytes());
        key = hmac_bytes(&key, b"s3");
        key = hmac_bytes(&key, b"aws4_request");
        let signature = hmac_hex(&key, string_to_sign.as_bytes());

        Ok(Signed {
            authorization: format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, \
                 Signature={signature}",
                self.access_key
            ),
            signed_headers,
            canonical_request,
            string_to_sign,
        })
    }
}

/// Bounded multipart part size used by the R2 provider.
pub const MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;

/// One uploaded multipart part, persisted so an interrupted upload can resume.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultipartPart {
    pub part_number: u32,
    pub etag: String,
    pub bytes: u64,
}

/// The durable local journal for one R2 multipart upload.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultipartJournal {
    pub content_id: ContentId,
    pub source_size: u64,
    pub upload_id: String,
    pub parts: Vec<MultipartPart>,
}

/// Independent remote readback proof. This is not a durability quorum by
/// itself; it records that the exact CID was fetched back from this destination.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R2ReadbackReceipt {
    pub content_id: ContentId,
    pub readback_content_id: ContentId,
    pub size: u64,
    pub destination: String,
    pub storage_domain: String,
    pub etag: String,
    pub verified_at_ms: i64,
}

/// A bucket as content storage.
pub struct R2Replica {
    name: String,
    endpoint: String,
    bucket: String,
    credentials: Credentials,
    client: reqwest::blocking::Client,
    writable: bool,
}

/// A timestamp in the shape SigV4 wants, from the system clock.
fn now_stamp() -> Result<(String, String), VfsError> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| VfsError::Config(format!("clock before the epoch: {error}")))?
        .as_secs();
    // Days since the epoch, then a civil date: no dependency for two conversions.
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    let second_of_day = seconds % 86_400;
    let stamp = format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60
    );
    Ok((stamp.clone(), stamp))
}

/// Howard Hinnant's days-to-civil-date, the standard loop-free conversion.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_position = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * month_position + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if month_position < 10 {
        month_position + 3
    } else {
        month_position - 9
    })
    .unwrap_or(1);
    (year + i64::from(month <= 2), month, day)
}

impl R2Replica {
    pub fn new(
        name: impl Into<String>,
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        credentials: Credentials,
    ) -> Self {
        Self {
            name: name.into(),
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            bucket: bucket.into(),
            credentials,
            client: reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            writable: true,
        }
    }

    /// Credentials from the environment, refusing to invent any of the three
    /// facts a request needs.
    pub fn from_env(name: impl Into<String>, bucket: impl Into<String>) -> Result<Self, VfsError> {
        let read = |variable: &str| {
            std::env::var(variable).map_err(|_| {
                VfsError::Config(format!(
                    "{variable} is not set: the bucket has no credentials"
                ))
            })
        };
        let credentials = Credentials {
            access_key: read(ACCESS_KEY_ENV)?,
            secret_key: read(SECRET_KEY_ENV)?,
            region: std::env::var(REGION_ENV).unwrap_or_else(|_| "auto".to_owned()),
        };
        Ok(Self::new(name, read(ENDPOINT_ENV)?, bucket, credentials))
    }

    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }

    /// Where `id` lives in the bucket: the same sharded layout as the local store
    /// and a disk replica.
    #[must_use]
    pub fn key_for(id: &ContentId) -> String {
        let hex = id.hex();
        format!("{}/{hex}", &hex[..2])
    }

    fn url(&self, key: &str) -> String {
        format!("{}/{}/{}", self.endpoint, self.bucket, key)
    }

    fn host(&self) -> Result<String, VfsError> {
        let url = reqwest::Url::parse(&self.endpoint)
            .map_err(|error| VfsError::Config(format!("{}: {error}", self.endpoint)))?;
        url.host_str()
            .map(|host| match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            })
            .ok_or_else(|| VfsError::Config(format!("{} has no host", self.endpoint)))
    }

    /// Signed request with query parameters, used by the S3 multipart API.
    fn send_query(
        &self,
        method: &str,
        key: &str,
        mut query: Vec<(&str, String)>,
        extra: Vec<(&str, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::blocking::Response, VfsError> {
        let (stamp, _) = now_stamp()?;
        let payload = body.clone().unwrap_or_default();
        let hash = payload_hash(&payload);
        let mut headers = vec![
            ("host", self.host()?),
            ("x-amz-content-sha256", hash.clone()),
            ("x-amz-date", stamp.clone()),
        ];
        headers.extend(extra.iter().map(|(name, value)| (*name, value.clone())));
        let signed = self.credentials.sign(
            &CanonicalRequest {
                method,
                path: &format!("/{}/{}", self.bucket, key),
                query: query.clone(),
                headers: headers.clone(),
                payload_hash: &hash,
            },
            &stamp,
        )?;
        query.sort_by(|left, right| left.0.cmp(right.0));
        let query_string = query
            .iter()
            .map(|(name, value)| format!("{}={}", encode_query(name), encode_query(value)))
            .collect::<Vec<_>>()
            .join("&");
        let url = if query_string.is_empty() {
            self.url(key)
        } else {
            format!("{}?{query_string}", self.url(key))
        };
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|error| VfsError::Config(format!("method {method}: {error}")))?,
            url,
        );
        for (name, value) in &headers {
            if *name == "host" {
                continue;
            }
            request = request.header(*name, value.as_str());
        }
        request = request
            .header("x-amz-date", stamp.as_str())
            .header("authorization", signed.authorization.as_str());
        if let Some(body) = body {
            request = request.body(body);
        }
        request
            .send()
            .map_err(|error| VfsError::Transport(format!("{} {method} {key}: {error}", self.name)))
    }

    fn send(
        &self,
        method: &str,
        key: &str,
        extra: Vec<(&str, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::blocking::Response, VfsError> {
        self.send_query(method, key, Vec::new(), extra, body)
    }

    #[must_use]
    pub fn storage_domain(&self) -> String {
        format!("{}/{}", self.host().unwrap_or_default(), self.bucket)
    }

    fn readback(&self, id: &ContentId, size: u64) -> Result<R2ReadbackReceipt, VfsError> {
        let mut offset = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut readback_bytes = 0u64;
        while offset < size {
            let length = (size - offset).min(64 * 1024) as u32;
            let range = self.fetch_range(id, offset, length)?;
            if range.bytes.is_empty() {
                return Err(VfsError::Transport(format!(
                    "{} readback stalled at {offset}",
                    self.name
                )));
            }
            hasher.update(&range.bytes);
            readback_bytes += range.bytes.len() as u64;
            offset += range.bytes.len() as u64;
        }
        if readback_bytes != size {
            return Err(VfsError::InvalidContentId(format!(
                "{} readback was {readback_bytes} bytes, expected {size}",
                self.name
            )));
        }
        let observed = ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))?;
        if observed != *id {
            return Err(VfsError::InvalidContentId(observed.to_string()));
        }
        Ok(R2ReadbackReceipt {
            content_id: id.clone(),
            readback_content_id: observed,
            size,
            destination: self.name.clone(),
            storage_domain: self.storage_domain(),
            etag: String::new(),
            verified_at_ms: now_ms(),
        })
    }

    fn journal_write(path: &Path, journal: &MultipartJournal) -> Result<(), VfsError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec(journal)
            .map_err(|error| VfsError::Config(format!("multipart journal encode: {error}")))?;
        fs::write(&tmp, bytes)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn journal_load(
        path: &Path,
        id: &ContentId,
        source_size: u64,
    ) -> Result<Option<MultipartJournal>, VfsError> {
        match fs::read(path) {
            Ok(bytes) => {
                let journal: MultipartJournal = serde_json::from_slice(&bytes)
                    .map_err(|error| VfsError::Config(format!("{}: {error}", path.display())))?;
                if journal.content_id != *id || journal.source_size != source_size {
                    return Err(VfsError::InvalidContentId(format!(
                        "multipart journal {} does not describe this source",
                        path.display()
                    )));
                }
                Ok(Some(journal))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    /// Upload a file with bounded multipart parts and a resumable journal.
    ///
    /// The journal is local state, not a remote receipt. Completion is followed
    /// by a ranged readback of the exact CID; only that receipt proves the bytes
    /// came back from this destination.
    pub fn put_multipart_from_path(
        &self,
        id: &ContentId,
        source: &Path,
        journal_path: &Path,
    ) -> Result<(Stored, R2ReadbackReceipt), VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        let source_size = fs::metadata(source)?.len();
        if source_size == 0 {
            return Err(VfsError::Config("empty multipart source".into()));
        }
        let key = Self::key_for(id);
        if self
            .send("HEAD", &key, Vec::new(), None)
            .is_ok_and(|response| response.status().is_success())
        {
            return Ok((Stored::AlreadyPresent, self.readback(id, source_size)?));
        }
        let mut journal = Self::journal_load(journal_path, id, source_size)?.unwrap_or_else(|| {
            MultipartJournal {
                content_id: id.clone(),
                source_size,
                upload_id: String::new(),
                parts: Vec::new(),
            }
        });
        if journal.upload_id.is_empty() {
            let response = self.send_query(
                "POST",
                &key,
                vec![("uploads", String::new())],
                Vec::new(),
                None,
            )?;
            let response = response.error_for_status().map_err(|error| {
                VfsError::Transport(format!("{} initiate multipart: {error}", self.name))
            })?;
            let body = response
                .text()
                .map_err(|error| VfsError::Transport(error.to_string()))?;
            let Some(upload_id) = xml_tag(&body, "UploadId") else {
                return Err(VfsError::Transport(format!(
                    "{} multipart response had no UploadId",
                    self.name
                )));
            };
            journal.upload_id = upload_id;
            Self::journal_write(journal_path, &journal)?;
        }
        let mut file = File::open(source)?;
        let existing = journal.parts.len() as u64;
        for part_index in existing..source_size.div_ceil(MULTIPART_PART_BYTES as u64) {
            let offset = part_index * MULTIPART_PART_BYTES as u64;
            let length = (source_size - offset).min(MULTIPART_PART_BYTES as u64) as usize;
            let mut bytes = vec![0u8; length];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut bytes)?;
            let part_number = u32::try_from(part_index + 1).unwrap_or(u32::MAX);
            let response = self.send_query(
                "PUT",
                &key,
                vec![
                    ("partNumber", part_number.to_string()),
                    ("uploadId", journal.upload_id.clone()),
                ],
                vec![("content-type", "application/octet-stream".to_owned())],
                Some(bytes),
            )?;
            let response = response.error_for_status().map_err(|error| {
                VfsError::Transport(format!("{} upload part {part_number}: {error}", self.name))
            })?;
            let etag = response
                .headers()
                .get("etag")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            if etag.is_empty() {
                return Err(VfsError::Transport(format!(
                    "{} upload part {part_number} had no ETag",
                    self.name
                )));
            }
            journal.parts.push(MultipartPart {
                part_number,
                etag,
                bytes: length as u64,
            });
            Self::journal_write(journal_path, &journal)?;
        }
        let parts = journal
            .parts
            .iter()
            .map(|part| {
                format!(
                    "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                    part.part_number, part.etag
                )
            })
            .collect::<String>();
        let body = format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>");
        let response = self.send_query(
            "POST",
            &key,
            vec![("uploadId", journal.upload_id.clone())],
            vec![("content-type", "application/xml".to_owned())],
            Some(body.into_bytes()),
        )?;
        let response = response.error_for_status().map_err(|error| {
            VfsError::Transport(format!("{} complete multipart: {error}", self.name))
        })?;
        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let mut receipt = self.readback(id, source_size)?;
        receipt.etag = etag;
        let _ = fs::remove_file(journal_path);
        Ok((Stored::Added, receipt))
    }

    /// Upload and independently read back the exact CID, returning the receipt.
    pub fn put_verified_from_path(
        &self,
        id: &ContentId,
        source: &Path,
        journal_path: &Path,
    ) -> Result<R2ReadbackReceipt, VfsError> {
        let size = fs::metadata(source)?.len();
        if size <= MULTIPART_PART_BYTES as u64 {
            let bytes = fs::read(source)?;
            self.put(id, &bytes)?;
            return self.readback(id, size);
        }
        self.put_multipart_from_path(id, source, journal_path)
            .map(|(_, receipt)| receipt)
    }

    fn missing(&self, id: &ContentId) -> VfsError {
        VfsError::NotHydrated(format!("{} does not hold {id}", self.name))
    }
}

impl Replica for R2Replica {
    fn name(&self) -> &str {
        &self.name
    }

    fn fetch(&self, id: &ContentId, _size: u64) -> Result<Vec<u8>, VfsError> {
        let key = Self::key_for(id);
        let response = self.send("GET", &key, Vec::new(), None)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(self.missing(id));
        }
        let response = response
            .error_for_status()
            .map_err(|error| VfsError::Transport(format!("{} GET {key}: {error}", self.name)))?;
        let bytes = response
            .bytes()
            .map_err(|error| VfsError::Transport(format!("{} GET {key}: {error}", self.name)))?
            .to_vec();
        if ContentId::from_bytes(&bytes) != *id {
            return Err(VfsError::InvalidContentId(format!(
                "{} holds bytes under {key} that hash to something else",
                self.name
            )));
        }
        Ok(bytes)
    }

    /// A ranged GET. A bucket answers ranges natively, which is the difference
    /// between one 64 KiB request and one whole-object request per range.
    fn fetch_range(
        &self,
        id: &ContentId,
        offset: u64,
        length: u32,
    ) -> Result<FetchedRange, VfsError> {
        let key = Self::key_for(id);
        let end = offset.saturating_add(u64::from(length)).saturating_sub(1);
        let response = self.send(
            "GET",
            &key,
            vec![("range", format!("bytes={offset}-{end}"))],
            None,
        )?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(self.missing(id));
        }
        let status = response.status();
        let response = response
            .error_for_status()
            .map_err(|error| VfsError::Transport(format!("{} GET {key}: {error}", self.name)))?;
        let bytes = response
            .bytes()
            .map_err(|error| VfsError::Transport(format!("{} GET {key}: {error}", self.name)))?
            .to_vec();
        // 200 means the bucket ignored the range and sent everything, which is a
        // correct answer to a question nobody asked: slice it here.
        Ok(if status == reqwest::StatusCode::PARTIAL_CONTENT {
            FetchedRange {
                eof: bytes.len() < length as usize,
                bytes,
            }
        } else {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let stop = start.saturating_add(length as usize).min(bytes.len());
            FetchedRange {
                eof: stop >= bytes.len(),
                bytes: bytes[start..stop].to_vec(),
            }
        })
    }

    fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<Stored, VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        if ContentId::from_bytes(bytes) != *id {
            return Err(VfsError::InvalidContentId(format!(
                "{id} does not match the bytes sent"
            )));
        }
        let key = Self::key_for(id);
        // A HEAD first, so a repeat backup costs one request instead of a full
        // upload and reports honestly.
        if self
            .send("HEAD", &key, Vec::new(), None)
            .is_ok_and(|response| response.status().is_success())
        {
            return Ok(Stored::AlreadyPresent);
        }
        self.send(
            "PUT",
            &key,
            vec![("content-type", "application/octet-stream".to_owned())],
            Some(bytes.to_vec()),
        )?
        .error_for_status()
        .map_err(|error| VfsError::Transport(format!("{} PUT {key}: {error}", self.name)))?;
        Ok(Stored::Added)
    }

    fn put_from_path(&self, id: &ContentId, source: &Path) -> Result<Stored, VfsError> {
        let size = fs::metadata(source)?.len();
        if size <= MULTIPART_PART_BYTES as u64 {
            let bytes = fs::read(source)?;
            return self.put(id, &bytes);
        }
        let journal = std::env::temp_dir().join(format!("fungos-r2-{}.json", id.hex()));
        self.put_multipart_from_path(id, source, &journal)
            .map(|(stored, _)| stored)
    }

    fn writable(&self) -> bool {
        self.writable
    }
}

fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].to_string())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The credentials and timestamp from the AWS SigV4 examples, so the vectors
    /// below mean something.
    fn example() -> Credentials {
        Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            region: "us-east-1".to_owned(),
        }
    }

    /// AWS's published `GET Object` example, which botocore 1.34.69 also reproduces
    /// exactly — two independent sources agreeing on one vector is what makes it
    /// worth pinning.
    #[test]
    fn the_published_get_object_vector_reproduces() {
        let credentials = example();
        let payload = empty_payload_hash();
        let signed = credentials
            .sign(
                &CanonicalRequest {
                    method: "GET",
                    path: "/test.txt",
                    query: Vec::new(),
                    headers: vec![
                        ("host", "examplebucket.s3.amazonaws.com".to_owned()),
                        ("range", "bytes=0-9".to_owned()),
                        ("x-amz-content-sha256", payload.clone()),
                        ("x-amz-date", "20130524T000000Z".to_owned()),
                    ],
                    payload_hash: &payload,
                },
                "20130524T000000Z",
            )
            .unwrap();
        assert!(
            signed.authorization.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{}",
            signed.authorization
        );
        assert_eq!(
            signed.signed_headers,
            "host;range;x-amz-content-sha256;x-amz-date"
        );
    }

    /// A `PUT` with a body and a signed non-`x-amz` header.
    ///
    /// The expected signature is **not** from memory: it is what botocore 1.34.69
    /// produces for these exact request parts, computed with a frozen clock
    /// (`20130524T000000Z`) and
    /// `S3SigV4Auth(creds, "s3", "us-east-1").signature(...)`. A remembered
    /// constant is how a signing test ends up asserting a bug.
    #[test]
    fn a_put_with_a_body_signs_the_way_botocore_does() {
        let credentials = example();
        let hash = payload_hash(b"Welcome to Amazon S3.");
        let signed = credentials
            .sign(
                &CanonicalRequest {
                    method: "PUT",
                    path: "/test$file.text",
                    query: Vec::new(),
                    headers: vec![
                        ("host", "examplebucket.s3.amazonaws.com".to_owned()),
                        ("x-amz-content-sha256", hash.clone()),
                        ("x-amz-date", "20130524T000000Z".to_owned()),
                        ("x-amz-storage-class", "REDUCED_REDUNDANCY".to_owned()),
                    ],
                    payload_hash: &hash,
                },
                "20130524T000000Z",
            )
            .unwrap();
        assert_eq!(
            hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        assert!(
            signed.authorization.ends_with(
                "Signature=1ee3a9a719bf9cd67d34043a52b3d1f8b674e378dc99c0748019b43f49b5b9bb"
            ),
            "{}",
            signed.authorization
        );
        assert_eq!(
            signed.signed_headers,
            "host;x-amz-content-sha256;x-amz-date;x-amz-storage-class"
        );
    }

    #[test]
    fn the_key_layout_matches_a_disk_replica() {
        let id = ContentId::from_bytes(b"same shape everywhere");
        let key = R2Replica::key_for(&id);
        assert_eq!(key, format!("{}/{}", &id.hex()[..2], id.hex()));
    }

    #[test]
    fn a_signature_without_a_host_is_refused() {
        let error = example()
            .sign(
                &CanonicalRequest {
                    method: "GET",
                    path: "/x",
                    query: Vec::new(),
                    headers: Vec::new(),
                    payload_hash: &empty_payload_hash(),
                },
                "20130524T000000Z",
            )
            .unwrap_err();
        assert!(format!("{error}").contains("host"), "{error}");
    }

    #[test]
    fn the_clock_converts_to_a_stamp_in_the_sigv4_shape() {
        let (stamp, _) = now_stamp().unwrap();
        assert_eq!(stamp.len(), 16, "{stamp}");
        assert!(stamp.ends_with('Z'), "{stamp}");
        assert_eq!(&stamp[8..9], "T", "{stamp}");
        // 2024-02-29 and a leap year boundary, because date maths is where this
        // kind of code goes wrong.
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn multipart_upload_resumes_and_reads_back_the_exact_cid() {
        use std::{
            collections::BTreeMap,
            io::{Read, Write},
            net::{TcpListener, TcpStream},
            sync::{
                Arc, Mutex,
                atomic::{AtomicBool, Ordering},
            },
            thread,
            time::Duration,
        };

        struct S3 {
            addr: String,
            bucket: String,
            objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            parts: Arc<Mutex<BTreeMap<(String, u32), Vec<u8>>>>,
            fail_part_two: Arc<AtomicBool>,
            stop: Arc<AtomicBool>,
            thread: Option<thread::JoinHandle<()>>,
        }
        impl S3 {
            fn start() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let addr = listener.local_addr().unwrap().to_string();
                let bucket = "test-bucket".to_string();
                let objects = Arc::new(Mutex::new(BTreeMap::new()));
                let parts = Arc::new(Mutex::new(BTreeMap::new()));
                let fail_part_two = Arc::new(AtomicBool::new(true));
                let stop = Arc::new(AtomicBool::new(false));
                let objects_for = Arc::clone(&objects);
                let parts_for = Arc::clone(&parts);
                let fail_for = Arc::clone(&fail_part_two);
                let stop_for = Arc::clone(&stop);
                let bucket_for = bucket.clone();
                let thread = thread::spawn(move || {
                    while !stop_for.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                handle(stream, &objects_for, &parts_for, &fail_for, &bucket_for)
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(2))
                            }
                            Err(_) => break,
                        }
                    }
                });
                Self {
                    addr,
                    bucket,
                    objects,
                    parts,
                    fail_part_two,
                    stop,
                    thread: Some(thread),
                }
            }
            fn endpoint(&self) -> String {
                format!("http://{}", self.addr)
            }
            fn replica(&self) -> R2Replica {
                R2Replica::new(
                    "r2",
                    self.endpoint(),
                    self.bucket.clone(),
                    Credentials {
                        access_key: "test".into(),
                        secret_key: "test".into(),
                        region: "auto".into(),
                    },
                )
            }
            fn allow_part_two(&self) {
                self.fail_part_two.store(false, Ordering::SeqCst);
            }
            fn object(&self, key: &str) -> Option<Vec<u8>> {
                self.objects.lock().unwrap().get(key).cloned()
            }
        }
        impl Drop for S3 {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::SeqCst);
                if let Some(thread) = self.thread.take() {
                    let _ = thread.join();
                }
            }
        }
        fn response(stream: &mut TcpStream, status: u16, headers: &[(&str, &str)], body: &[u8]) {
            let reason = if status == 206 {
                "Partial Content"
            } else if status == 200 {
                "OK"
            } else if status == 404 {
                "Not Found"
            } else {
                "Error"
            };
            let mut head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
        fn handle(
            mut stream: TcpStream,
            objects: &Mutex<BTreeMap<String, Vec<u8>>>,
            parts: &Mutex<BTreeMap<(String, u32), Vec<u8>>>,
            fail: &AtomicBool,
            bucket: &str,
        ) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 8192];
            let header_end = loop {
                if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    break position;
                }
                match stream.read(&mut chunk) {
                    Ok(0) => return,
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    Err(_) => return,
                }
            };
            let header = String::from_utf8_lossy(&buffer[..header_end]).to_string();
            let mut lines = header.lines();
            let Some(request_line) = lines.next() else {
                return;
            };
            let mut fields = request_line.split_whitespace();
            let method = fields.next().unwrap_or("");
            let target = fields.next().unwrap_or("");
            let mut content_length = 0usize;
            let mut range = None;
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                    if name.eq_ignore_ascii_case("range") {
                        range = Some(value.trim().to_owned());
                    }
                }
            }
            let body_start = header_end + 4;
            let mut body = buffer[body_start..].to_vec();
            while body.len() < content_length {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => body.extend_from_slice(&chunk[..read]),
                    Err(_) => break,
                }
            }
            body.truncate(content_length);
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let key_prefix = format!("/{bucket}/");
            if !path.starts_with(&key_prefix) {
                response(&mut stream, 404, &[], b"");
                return;
            }
            let key = path[key_prefix.len()..].to_owned();
            let mut params = BTreeMap::new();
            for pair in query.split('&').filter(|pair| !pair.is_empty()) {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                params.insert(name.to_owned(), value.to_owned());
            }
            match method {
                "POST" if params.contains_key("uploads") => response(&mut stream, 200, &[("ETag", "\"complete\"")], b"<InitiateMultipartUploadResult><UploadId>upload-1</UploadId></InitiateMultipartUploadResult>"),
                "PUT" if params.contains_key("uploadId") && params.contains_key("partNumber") => {
                    let number = params["partNumber"].parse::<u32>().unwrap_or(0);
                    if number == 2 && fail.load(Ordering::SeqCst) { response(&mut stream, 500, &[], b"part failure"); return; }
                    parts.lock().unwrap().insert((params["uploadId"].clone(), number), body);
                    response(&mut stream, 200, &[("ETag", "\"part\"")], b"");
                }
                "POST" if params.contains_key("uploadId") => {
                    let upload = &params["uploadId"];
                    let mut assembled = Vec::new();
                    let lock = parts.lock().unwrap();
                    let mut selected: Vec<_> = lock.iter().filter(|((id, _), _)| id == upload).map(|((_, n), b)| (*n, b.clone())).collect();
                    selected.sort_by_key(|(n, _)| *n);
                    for (_, bytes) in selected { assembled.extend_from_slice(&bytes); }
                    objects.lock().unwrap().insert(key.clone(), assembled);
                    response(&mut stream, 200, &[("ETag", "\"complete\"")], b"<CompleteMultipartUploadResult/>");
                }
                "HEAD" => if objects.lock().unwrap().contains_key(&key) { response(&mut stream, 200, &[], b"") } else { response(&mut stream, 404, &[], b"") },
                "GET" => {
                    let Some(bytes) = objects.lock().unwrap().get(&key).cloned() else { response(&mut stream, 404, &[], b""); return; };
                    if let Some(range) = range {
                        let range = range.trim_start_matches("bytes=");
                        let (start, end) = range.split_once('-').unwrap_or((range, ""));
                        let start = start.parse::<usize>().unwrap_or(0);
                        let end = end.parse::<usize>().unwrap_or(bytes.len().saturating_sub(1)).min(bytes.len().saturating_sub(1));
                        response(&mut stream, 206, &[("Content-Range", &format!("bytes {start}-{end}/{}", bytes.len()))], &bytes[start..=end]);
                    } else { response(&mut stream, 200, &[], &bytes); }
                }
                _ => response(&mut stream, 404, &[], b""),
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("large.bin");
        let bytes: Vec<u8> = (0..10 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        fs::write(&source, &bytes).unwrap();
        let id = ContentId::from_bytes(&bytes);
        let server = S3::start();
        let replica = server.replica();
        let journal = temp.path().join("upload.json");
        let first = replica.put_multipart_from_path(&id, &source, &journal);
        assert!(
            first.is_err(),
            "part 2 failure must leave a resumable journal"
        );
        assert!(journal.is_file());
        server.allow_part_two();
        let (stored, receipt) = replica
            .put_multipart_from_path(&id, &source, &journal)
            .unwrap();
        assert_eq!(stored, Stored::Added);
        assert_eq!(receipt.readback_content_id, id);
        assert_eq!(receipt.size, bytes.len() as u64);
        assert_eq!(server.object(&R2Replica::key_for(&id)).unwrap(), bytes);
        assert!(!journal.exists());
    }
}
