//! Unibus transport for the durability probe.
//!
//! This is the only part of durability that talks to the network. It asks one
//! configured node whether it holds a content id and never requests bytes.

use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use fungos_vfs::{
    CONTENT_AVAILABLE_KIND, CONTENT_ERROR_KIND, ContentAvailable, ContentAvailableRequest,
    ContentError, ContentId, ProbeAnswer,
};
use unibus::{Message, client::Client};

pub struct UnibusProbe {
    client: Arc<Client>,
    timeout: Duration,
}

impl UnibusProbe {
    pub fn new(client: Arc<Client>, timeout: Duration) -> Self {
        Self { client, timeout }
    }

    /// Ask one destination about one content id.
    ///
    /// Every failure is `unknown`, never `absent`: a timeout says the node did
    /// not answer, not that the bytes are gone.
    pub fn probe(&self, destination: &str, content_id: &ContentId) -> ProbeAnswer {
        let request_id = unibus::envelope::next_request_id();
        let request = ContentAvailableRequest {
            request_id: request_id.clone(),
            content_id: content_id.clone(),
        };
        if let Err(error) = request.validate() {
            return ProbeAnswer::Unknown(format!("invalid availability request: {error}"));
        }
        let body = match serde_json::to_value(&request) {
            Ok(body) => body,
            Err(error) => {
                return ProbeAnswer::Unknown(format!("encode availability request: {error}"));
            }
        };
        let mut envelope = match self.client.envelope(
            Some(destination),
            Message::new(CONTENT_AVAILABLE_KIND, body),
        ) {
            Ok(envelope) => envelope,
            Err(error) => {
                return ProbeAnswer::Unknown(format!("build availability request: {error:#}"));
            }
        };
        envelope.payload_bytes = 0;
        if let Err(error) = self.client.send(&envelope, &[]) {
            return ProbeAnswer::Unknown(format!("send availability request: {error:#}"));
        }

        let deadline = Instant::now() + self.timeout;
        loop {
            if Instant::now() >= deadline {
                return ProbeAnswer::Unknown(format!(
                    "timeout after {}ms",
                    self.timeout.as_millis()
                ));
            }
            let frame = match self.client.try_read() {
                Ok(frame) => frame,
                Err(error) => {
                    return ProbeAnswer::Unknown(format!("read availability reply: {error:#}"));
                }
            };
            let Some((envelope, payload)) = frame else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            if !payload.is_empty() {
                continue;
            }
            match envelope.message.kind.as_str() {
                CONTENT_ERROR_KIND => {
                    let error: ContentError = match serde_json::from_value(
                        serde_json::Value::Object(envelope.message.body),
                    ) {
                        Ok(error) => error,
                        Err(_) => continue,
                    };
                    if error.request_id != request_id {
                        continue;
                    }
                    return if error.code == "not_found" {
                        ProbeAnswer::Absent
                    } else {
                        ProbeAnswer::Unknown(format!(
                            "{}: {} ({})",
                            error.code, error.detail, error.request_id
                        ))
                    };
                }
                CONTENT_AVAILABLE_KIND => {
                    let reply: ContentAvailable = match serde_json::from_value(
                        serde_json::Value::Object(envelope.message.body),
                    ) {
                        Ok(reply) => reply,
                        Err(error) => {
                            return ProbeAnswer::Unknown(format!(
                                "decode availability reply: {error}"
                            ));
                        }
                    };
                    if !reply.request_id.is_empty() && reply.request_id != request_id {
                        continue;
                    }
                    if reply.content_id != *content_id {
                        return ProbeAnswer::Unknown(
                            "availability reply content id does not match the request".into(),
                        );
                    }
                    return match reply.hydration.as_str() {
                        "present" => ProbeAnswer::Present {
                            pinned: reply.pinned,
                        },
                        "placeholder" => ProbeAnswer::Placeholder {
                            pinned: reply.pinned,
                        },
                        other => ProbeAnswer::Unknown(format!(
                            "availability reply has unknown hydration {other:?}"
                        )),
                    };
                }
                _ => continue,
            }
        }
    }
}
