//! Host-to-host RPC over HTTP using `reqwest` (MIT OR Apache-2.0).
//!
//! Requests are only ever sent to a peer `rpc_addr` that came from the fleet
//! registry (never a user-supplied URL), redirects are disabled, and every
//! call carries a short-lived, replay-protected request HMAC. The shared key is
//! never transmitted, so a poisoned fleet RPC address cannot exfiltrate a
//! cluster-wide bearer credential.

use axum::{
    body::Body,
    http::{
        header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL},
        HeaderMap, Request, Response, Uri,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Write},
    time::Duration,
};
use tarit_types::Timestamp;
use tarit_types::{
    CreateVmRequest, EgressPolicyRecord, EgressUpdateRequest, OrchError, PutEgressPolicyRequest,
    VmRecord,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async_tls_with_config, tungstenite::client::IntoClientRequest, Connector,
    MaybeTlsStream, WebSocketStream,
};
use uuid::Uuid;

use crate::{
    cluster::PeerTarget,
    config::{ApiIdentity, PeerTlsConfig},
    peer_tls,
};

pub struct PeerClient {
    secret: String,
    source_host_id: String,
    source_session_id: Uuid,
    allow_insecure_http: bool,
    http: Client,
    stream_http: reqwest::Client,
    websocket_tls: Option<std::sync::Arc<rustls::ClientConfig>>,
}

pub type PeerWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const IDENTITY_SIGNATURE_VERSION: &str = "tarit-peer-identity-v1";
// v2 binds the forwarded identity envelope into the request signature.
const REQUEST_SIGNATURE_VERSION: &str = "tarit-peer-request-v2";
pub(crate) const RESTORE_REQUIRE_HOOK_PATH: &str = "/internal/v1/restore-require-hook";
const STREAMING_PAYLOAD: &str = "STREAMING-UNSIGNED-PAYLOAD";

struct RequestSignature<'a> {
    target: &'a PeerTarget,
    method: &'a str,
    canonical_path: &'a str,
    payload_hash: &'a str,
}

struct SignedIdentity {
    issued_at: i64,
    nonce: String,
    signature: String,
}

pub struct ShareWebSocketRequest<'a> {
    pub request_uri: &'a Uri,
    pub headers: &'a HeaderMap,
    pub protocols: &'a [String],
    pub trusted_proto: &'static str,
}

// Covers the supervisor's 10 s VMM exchange margin, peer verification and
// transit, and a wake that outlasts the owner's wait for the operation gate.
const EXEC_RESPONSE_MARGIN: Duration = Duration::from_secs(60);

/// Deadline for ordinary peer RPCs.
const PEER_RPC_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a forwarded exec can take on its owner. The owner waits for the
/// VM's operation gate until `request_timeout_ms - timeout_ms` has passed
/// (`ops::exec_gate_deadline`), then runs the command for up to `timeout_ms`.
/// Never shorter than the ordinary RPC deadline, so a forwarded exec waits at
/// least as long as it did before.
pub(crate) fn exec_rpc_timeout(timeout_ms: u64, request_timeout_ms: u64) -> Duration {
    (Duration::from_millis(timeout_ms.max(request_timeout_ms)) + EXEC_RESPONSE_MARGIN)
        .max(PEER_RPC_TIMEOUT)
}

/// Sent with a forwarded async exec, asking the owner to keep its exec route
/// open for the long wait instead of its ordinary API deadline. Its value is
/// `exec_wait_marker` of the request's own `X-Tarit-Peer-Signature`, so only a
/// peer holding the secret can attach it, and only to that signed request. An
/// owner that does not know it, or cannot verify it, applies its ordinary
/// deadline, as before.
pub(crate) const LONG_EXEC_WAIT_HEADER: &str = "x-tarit-exec-wait";
const EXEC_WAIT_MARKER_VERSION: &str = "tarit-exec-wait-v1";

fn exec_wait_mac(secret: &str, request_signature: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    for component in [EXEC_WAIT_MARKER_VERSION, request_signature] {
        mac.update(component.as_bytes());
        mac.update(b"\n");
    }
    mac
}

pub(crate) fn exec_wait_marker(secret: &str, request_signature: &str) -> String {
    URL_SAFE_NO_PAD.encode(
        exec_wait_mac(secret, request_signature)
            .finalize()
            .into_bytes(),
    )
}

/// Whether `marker` was made by a holder of `secret` for this request signature.
pub(crate) fn exec_wait_marker_is_valid(
    secret: &str,
    request_signature: &str,
    marker: &str,
) -> bool {
    URL_SAFE_NO_PAD.decode(marker).is_ok_and(|marker| {
        exec_wait_mac(secret, request_signature)
            .verify_slice(&marker)
            .is_ok()
    })
}

/// The ordinary peer client allows this long again for the response body once
/// the headers have arrived; a long exec wait keeps that allowance.
const PEER_BODY_READ_ALLOWANCE: Duration = PEER_RPC_TIMEOUT;

#[derive(Serialize)]
struct RemoteExecRequest {
    command: String,
    timeout_ms: u64,
}

#[derive(Deserialize)]
struct RemoteExecResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
    duration_ms: u64,
}

#[derive(Serialize)]
struct RemoteSnapshotRequest {
    diff: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    fork_child_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
struct RemoteRestoreRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    target_memory_mib: Option<u64>,
    snapshot_path: &'a str,
    id: Uuid,
    owner_key: &'a str,
    api_key_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ArtifactTransferDescriptor {
    pub artifact_id: Uuid,
    pub content_digest: String,
    pub size_bytes: u64,
    pub immutable_image_digest: String,
    pub agent_digest: String,
    pub boot_manifest_digest: String,
    pub kernel_digest: String,
    pub kernel_bytes: u64,
    pub rootfs_digest: String,
    pub rootfs_bytes: u64,
    pub image_source_ref: String,
    pub provenance_key_digest: Option<String>,
    pub provenance_verified_at: Option<Timestamp>,
    pub creation_revision: u64,
    pub integrity_manifest_digest: String,
    pub chunk_size_bytes: u64,
    pub chunk_count: u64,
    pub source_vm_id: Uuid,
    pub memory_mib: u64,
    pub vcpus: u8,
    pub cmdline: String,
    pub rootfs_read_only: bool,
    pub has_overlay: bool,
    pub ram_bytes: u64,
    pub overlay_bytes: u64,
    pub integrity_bytes: u64,
}

/// Per-node deadline for one tenant's snapshot list. Listing reads the owner
/// node's local store, so a node that has not answered by then is reported as
/// unavailable in the partial list rather than holding the whole
/// `GET /v1/snapshots` for the client's general 120 s budget.
pub(crate) const SNAPSHOT_LIST_PEER_TIMEOUT: Duration = Duration::from_secs(10);

impl PeerClient {
    #[cfg(test)]
    pub fn new(secret: String) -> Self {
        Self::new_for_host(secret, true, "test-source".into(), Uuid::nil(), None)
            .expect("build test peer client")
    }

    pub fn new_for_host(
        secret: String,
        allow_insecure_http: bool,
        source_host_id: String,
        source_session_id: Uuid,
        tls: Option<&PeerTlsConfig>,
    ) -> Result<Self, OrchError> {
        let mut http_builder = Client::builder()
            .timeout(PEER_RPC_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            // SSRF hardening: never follow redirects to an attacker-chosen host.
            .redirect(reqwest::redirect::Policy::none());
        let mut stream_builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            // The owner-side proxy enforces per-direction idle timeouts.
            // Deliberately keep reqwest's default of no total deadline so
            // healthy long-lived streams (SSE/downloads) are not truncated.
            ;
        let websocket_tls = match tls {
            Some(tls) => {
                let identity = peer_tls::reqwest_identity(tls).map_err(|error| {
                    OrchError::Internal(format!("peer TLS identity: {error:#}"))
                })?;
                http_builder = http_builder
                    .tls_built_in_root_certs(false)
                    .identity(identity.clone());
                stream_builder = stream_builder
                    .tls_built_in_root_certs(false)
                    .identity(identity);
                for root in peer_tls::reqwest_roots(tls)
                    .map_err(|error| OrchError::Internal(format!("peer TLS roots: {error:#}")))?
                {
                    http_builder = http_builder.add_root_certificate(root.clone());
                    stream_builder = stream_builder.add_root_certificate(root);
                }
                Some(peer_tls::client_config(tls).map_err(|error| {
                    OrchError::Internal(format!("peer WebSocket TLS: {error:#}"))
                })?)
            }
            None => None,
        };
        let http = http_builder
            .build()
            .map_err(|error| OrchError::Internal(format!("build peer HTTP client: {error}")))?;
        let stream_http = stream_builder
            .build()
            .map_err(|error| OrchError::Internal(format!("build peer stream client: {error}")))?;
        Ok(Self {
            secret,
            source_host_id,
            source_session_id,
            allow_insecure_http,
            http,
            stream_http,
            websocket_tls,
        })
    }

    fn validate_rpc_addr(&self, rpc_addr: &str) -> Result<(), OrchError> {
        let url = reqwest::Url::parse(rpc_addr)
            .map_err(|error| OrchError::Internal(format!("invalid peer RPC address: {error}")))?;
        let valid_origin = matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.port_or_known_default().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(url.path(), "" | "/");
        if !valid_origin {
            return Err(OrchError::Internal(
                "peer RPC address must be a normalized HTTP(S) origin".into(),
            ));
        }
        if url.scheme() != "https" && !self.allow_insecure_http {
            return Err(OrchError::Internal(
                "refusing plaintext peer RPC transport".into(),
            ));
        }
        Ok(())
    }

    fn peer_url(rpc_addr: &str, path: &str) -> String {
        let base = rpc_addr.trim_end_matches('/');
        format!("{base}{path}")
    }

    fn payload_hash(body: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(body))
    }

    fn canonical_path(url: &reqwest::Url) -> String {
        match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_string(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn request_signature(
        &self,
        method: &str,
        canonical_path: &str,
        payload_hash: &str,
        issued_at: i64,
        nonce: &str,
        target_host_id: &str,
        source_session_id: Uuid,
        target_session_id: Uuid,
        identity_signature: &str,
    ) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts arbitrary key lengths");
        let source_session_id = source_session_id.to_string();
        let target_session_id = target_session_id.to_string();
        for component in [
            REQUEST_SIGNATURE_VERSION,
            method,
            canonical_path,
            payload_hash,
            &issued_at.to_string(),
            nonce,
            &self.source_host_id,
            target_host_id,
            &source_session_id,
            &target_session_id,
            // Binding the forwarded identity envelope (empty when absent)
            // prevents splicing a signed request together with an identity
            // captured from a different request by the same source host.
            identity_signature,
        ] {
            mac.update(component.as_bytes());
            mac.update(b"\n");
        }
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    fn sign_identity(&self, identity: &ApiIdentity) -> SignedIdentity {
        let issued_at = Timestamp::now().unix_timestamp();
        let nonce = Uuid::new_v4().to_string();
        let signature = self.identity_signature(identity, issued_at, &nonce);
        SignedIdentity {
            issued_at,
            nonce,
            signature,
        }
    }

    fn with_request_signature(
        &self,
        request: reqwest::blocking::RequestBuilder,
        target: &PeerTarget,
        method: &str,
        canonical_path: &str,
        payload_hash: &str,
        identity: Option<&ApiIdentity>,
    ) -> reqwest::blocking::RequestBuilder {
        self.with_signature_and_marker(
            request,
            target,
            method,
            canonical_path,
            payload_hash,
            identity,
            false,
        )
    }

    /// `with_request_signature`, adding the long exec wait marker when asked.
    #[allow(clippy::too_many_arguments)]
    fn with_signature_and_marker(
        &self,
        request: reqwest::blocking::RequestBuilder,
        target: &PeerTarget,
        method: &str,
        canonical_path: &str,
        payload_hash: &str,
        identity: Option<&ApiIdentity>,
        long_exec_wait: bool,
    ) -> reqwest::blocking::RequestBuilder {
        let signed_identity = identity.map(|identity| (identity, self.sign_identity(identity)));
        let identity_signature = signed_identity
            .as_ref()
            .map(|(_, signed)| signed.signature.as_str())
            .unwrap_or("");
        let issued_at = Timestamp::now().unix_timestamp();
        let nonce = Uuid::new_v4().to_string();
        let request = request
            .header("X-Tarit-Peer-Version", REQUEST_SIGNATURE_VERSION)
            .header("X-Tarit-Peer-Source", &self.source_host_id)
            .header("X-Tarit-Peer-Target", &target.host_id)
            .header(
                "X-Tarit-Peer-Source-Session",
                self.source_session_id.to_string(),
            )
            .header(
                "X-Tarit-Peer-Target-Session",
                target.boot_session_id.to_string(),
            )
            .header("X-Tarit-Peer-Timestamp", issued_at)
            .header("X-Tarit-Peer-Nonce", &nonce)
            .header("X-Tarit-Peer-Body-SHA256", payload_hash);
        let signature = self.request_signature(
            method,
            canonical_path,
            payload_hash,
            issued_at,
            &nonce,
            &target.host_id,
            self.source_session_id,
            target.boot_session_id,
            identity_signature,
        );
        let request = if long_exec_wait {
            request.header(
                LONG_EXEC_WAIT_HEADER,
                exec_wait_marker(&self.secret, &signature),
            )
        } else {
            request
        };
        let request = request.header("X-Tarit-Peer-Signature", signature);
        match signed_identity {
            Some((identity, signed)) => request
                .header("X-Tarit-Tenant", &identity.tenant)
                .header("X-Tarit-Role", identity.role.as_str())
                .header("X-Tarit-Api-Key-Id", &identity.api_key_id)
                .header("X-Tarit-Identity-Timestamp", signed.issued_at)
                .header("X-Tarit-Identity-Nonce", &signed.nonce)
                .header("X-Tarit-Identity-Signature", &signed.signature),
            None => request,
        }
    }

    fn insert_request_signature_headers(
        &self,
        headers: &mut HeaderMap,
        target: &PeerTarget,
        method: &str,
        canonical_path: &str,
        payload_hash: &str,
        identity_signature: &str,
    ) -> Result<(), OrchError> {
        let issued_at = Timestamp::now().unix_timestamp();
        let nonce = Uuid::new_v4().to_string();
        let signature = self.request_signature(
            method,
            canonical_path,
            payload_hash,
            issued_at,
            &nonce,
            &target.host_id,
            self.source_session_id,
            target.boot_session_id,
            identity_signature,
        );
        let source_session_id = self.source_session_id.to_string();
        let target_session_id = target.boot_session_id.to_string();
        for (name, value) in [
            ("x-tarit-peer-version", REQUEST_SIGNATURE_VERSION),
            ("x-tarit-peer-source", self.source_host_id.as_str()),
            ("x-tarit-peer-target", target.host_id.as_str()),
            ("x-tarit-peer-source-session", source_session_id.as_str()),
            ("x-tarit-peer-target-session", target_session_id.as_str()),
            ("x-tarit-peer-nonce", nonce.as_str()),
            ("x-tarit-peer-body-sha256", payload_hash),
            ("x-tarit-peer-signature", signature.as_str()),
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(value)
                    .map_err(|_| OrchError::Internal("invalid peer HMAC header".into()))?,
            );
        }
        headers.insert(
            HeaderName::from_static("x-tarit-peer-timestamp"),
            HeaderValue::from_str(&issued_at.to_string())
                .map_err(|_| OrchError::Internal("invalid peer HMAC timestamp".into()))?,
        );
        Ok(())
    }

    fn share_url(rpc_addr: &str, share_id: Uuid, request_uri: &Uri) -> Result<String, OrchError> {
        if request_uri.scheme().is_some() || request_uri.authority().is_some() {
            return Err(OrchError::BadRequest(
                "share request URI must be origin-form".into(),
            ));
        }
        let path_and_query = request_uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        if !path_and_query.starts_with('/') {
            return Err(OrchError::BadRequest(
                "share request path must start with '/'".into(),
            ));
        }
        if request_uri.path().contains('\\')
            || request_uri.path().split('/').any(is_dot_path_segment)
        {
            return Err(OrchError::BadRequest(
                "share request path contains a dot segment".into(),
            ));
        }
        let route = format!("/internal/v1/shares/{share_id}");
        let peer_path = if request_uri.path() == "/" {
            route
        } else {
            format!("{route}{path_and_query}")
        };
        let peer_path = match request_uri.query() {
            Some(query) if request_uri.path() == "/" => format!("{peer_path}?{query}"),
            _ => peer_path,
        };
        let url = Self::peer_url(rpc_addr, &peer_path);
        let base = reqwest::Url::parse(rpc_addr)
            .map_err(|error| OrchError::Internal(format!("invalid peer RPC address: {error}")))?;
        if base.query().is_some() || base.fragment().is_some() {
            return Err(OrchError::Internal(
                "peer RPC address cannot contain a query or fragment".into(),
            ));
        }
        let parsed = reqwest::Url::parse(&url)
            .map_err(|error| OrchError::Internal(format!("invalid peer RPC address: {error}")))?;
        let expected_prefix = format!(
            "{}/internal/v1/shares/{share_id}",
            base.path().trim_end_matches('/')
        );
        if parsed.path() != expected_prefix
            && !parsed
                .path()
                .strip_prefix(&expected_prefix)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return Err(OrchError::BadRequest(
                "share request path escaped the peer route".into(),
            ));
        }
        Ok(url)
    }

    /// Forward an already-authorized share request to the trusted VM owner.
    ///
    /// `rpc_addr` is supplied by the fleet ownership resolver, never by the
    /// external request. The returned body is a live stream tied to the peer
    /// response, so dropping it cancels the peer read.
    pub async fn proxy_share_http(
        &self,
        target: &PeerTarget,
        share_id: Uuid,
        identity: &ApiIdentity,
        request: Request<Body>,
        trusted_proto: &'static str,
    ) -> Result<Response<Body>, OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let (parts, body) = request.into_parts();
        let url = Self::share_url(&target.rpc_addr, share_id, &parts.uri)?;
        let parsed_url = reqwest::Url::parse(&url)
            .map_err(|error| OrchError::Internal(format!("invalid peer share URL: {error}")))?;
        let canonical_path = Self::canonical_path(&parsed_url);
        let headers = self.share_headers(
            &parts.headers,
            identity,
            trusted_proto,
            RequestSignature {
                target,
                method: parts.method.as_str(),
                canonical_path: &canonical_path,
                payload_hash: STREAMING_PAYLOAD,
            },
        )?;
        let response = self
            .stream_http
            .request(parts.method, url)
            .headers(headers)
            .body(reqwest::Body::wrap_stream(body.into_data_stream().map(
                |result| result.map_err(|error| io::Error::other(error.to_string())),
            )))
            .send()
            .await
            .map_err(|error| OrchError::Internal(format!("peer share request: {error}")))?;
        let status = response.status();
        let headers = Self::sanitized_share_response_headers(response.headers());
        let mut builder = Response::builder().status(status);
        *builder
            .headers_mut()
            .ok_or_else(|| OrchError::Internal("peer share response headers".into()))? = headers;
        builder
            .body(Body::from_stream(response.bytes_stream().map(|result| {
                result.map_err(|error| io::Error::other(error.to_string()))
            })))
            .map_err(|error| OrchError::Internal(format!("peer share response: {error}")))
    }

    /// Open the peer half of a share WebSocket bridge. The outer gateway owns
    /// the client upgrade and bridges its frames to this authenticated stream.
    pub async fn connect_share_websocket(
        &self,
        target: &PeerTarget,
        share_id: Uuid,
        identity: &ApiIdentity,
        request: ShareWebSocketRequest<'_>,
    ) -> Result<(PeerWebSocket, Option<String>), OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let ShareWebSocketRequest {
            request_uri,
            headers,
            protocols,
            trusted_proto,
        } = request;
        let url = Self::share_url(&target.rpc_addr, share_id, request_uri)?;
        let mut url = reqwest::Url::parse(&url)
            .map_err(|error| OrchError::Internal(format!("invalid peer WebSocket URL: {error}")))?;
        match url.scheme() {
            "http" => {
                url.set_scheme("ws").expect("ws is a valid URL scheme");
            }
            "https" => {
                url.set_scheme("wss").expect("wss is a valid URL scheme");
            }
            scheme => {
                return Err(OrchError::Internal(format!(
                    "peer WebSocket URL has unsupported scheme {scheme}"
                )));
            }
        }
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|error| OrchError::Internal(format!("peer WebSocket request: {error}")))?;
        let canonical_path = Self::canonical_path(&url);
        let empty_hash = Self::payload_hash(&[]);
        let mut peer_headers = self.share_headers(
            headers,
            identity,
            trusted_proto,
            RequestSignature {
                target,
                method: "GET",
                canonical_path: &canonical_path,
                payload_hash: &empty_hash,
            },
        )?;
        let handshake_headers = peer_headers
            .keys()
            .filter(|name| name.as_str().starts_with("sec-websocket-"))
            .cloned()
            .collect::<Vec<_>>();
        for name in handshake_headers {
            peer_headers.remove(name);
        }
        for (name, value) in &peer_headers {
            request.headers_mut().append(name.clone(), value.clone());
        }
        if !protocols.is_empty() {
            request.headers_mut().insert(
                SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_str(&protocols.join(", "))
                    .map_err(|_| OrchError::BadRequest("invalid WebSocket protocols".into()))?,
            );
        }
        let connector = self
            .websocket_tls
            .as_ref()
            .map(|config| Connector::Rustls(std::sync::Arc::clone(config)));
        let (socket, response) = connect_async_tls_with_config(request, None, false, connector)
            .await
            .map_err(|error| match error {
                tokio_tungstenite::tungstenite::Error::Http(response)
                    if response.status() == axum::http::StatusCode::TOO_MANY_REQUESTS =>
                {
                    OrchError::Overloaded {
                        message: "owner share admission full".into(),
                        retry_after_secs: 1,
                    }
                }
                error => OrchError::Internal(format!("peer WebSocket connect: {error}")),
            })?;
        let protocol = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok((socket, protocol))
    }

    fn share_headers(
        &self,
        headers: &HeaderMap,
        identity: &ApiIdentity,
        trusted_proto: &'static str,
        signature: RequestSignature<'_>,
    ) -> Result<HeaderMap, OrchError> {
        let connection_headers = crate::proxy_headers::connection_headers(headers);
        let mut sanitized = HeaderMap::new();
        for (name, value) in headers {
            if Self::is_share_hop_header(name, &connection_headers) {
                continue;
            }
            sanitized.append(name.clone(), value.clone());
        }
        sanitized.insert("x-forwarded-proto", HeaderValue::from_static(trusted_proto));
        let identity_signature = self.insert_signed_identity_headers(&mut sanitized, identity)?;
        self.insert_request_signature_headers(
            &mut sanitized,
            signature.target,
            signature.method,
            signature.canonical_path,
            signature.payload_hash,
            &identity_signature,
        )?;
        Ok(sanitized)
    }

    fn post_json<B: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        target: &PeerTarget,
        path: &str,
        body: &B,
        identity: Option<&ApiIdentity>,
        what: &str,
    ) -> Result<R, OrchError> {
        self.post_json_with_timeout(target, path, body, identity, what, None)
    }

    fn post_json_with_timeout<B: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        target: &PeerTarget,
        path: &str,
        body: &B,
        identity: Option<&ApiIdentity>,
        what: &str,
        long_exec_wait: Option<Duration>,
    ) -> Result<R, OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let body = serde_json::to_vec(body)
            .map_err(|e| OrchError::Internal(format!("peer {what} encode: {e}")))?;
        let payload_hash = Self::payload_hash(&body);
        let req = self
            .http
            .post(Self::peer_url(&target.rpc_addr, path))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        // A per-request timeout spans the response body too, so add the
        // ordinary body allowance: every response main would read in time
        // (headers within 120 s, then the body within 120 s) still fits.
        let req = match long_exec_wait {
            Some(wait) => req.timeout(wait + PEER_BODY_READ_ALLOWANCE),
            None => req,
        };
        let req = self.with_signature_and_marker(
            req,
            target,
            "POST",
            path,
            &payload_hash,
            identity,
            long_exec_wait.is_some(),
        );
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer {what} request: {e}")))?;
        Self::decode(resp, what)
    }

    fn empty_request(
        &self,
        target: &PeerTarget,
        method: reqwest::Method,
        path: &str,
        identity: Option<&ApiIdentity>,
    ) -> Result<reqwest::blocking::RequestBuilder, OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let payload_hash = Self::payload_hash(&[]);
        let request = self
            .http
            .request(method.clone(), Self::peer_url(&target.rpc_addr, path));
        Ok(self.with_request_signature(
            request,
            target,
            method.as_str(),
            path,
            &payload_hash,
            identity,
        ))
    }

    pub fn download_artifact_component(
        &self,
        target: &PeerTarget,
        artifact_id: Uuid,
        component: &str,
        identity: &ApiIdentity,
        destination: &mut File,
        max_bytes: u64,
    ) -> Result<(u64, String), OrchError> {
        if !matches!(
            component,
            "ram" | "overlay" | "integrity" | "kernel" | "rootfs"
        ) {
            return Err(OrchError::BadRequest(
                "invalid artifact transfer component".into(),
            ));
        }
        let path = format!("/internal/v1/artifacts/{artifact_id}/{component}");
        let request = self.empty_request(target, reqwest::Method::GET, &path, Some(identity))?;
        let mut response = request
            .send()
            .map_err(|error| OrchError::Internal(format!("peer artifact request: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().unwrap_or_default();
            return Err(match status.as_u16() {
                401 => OrchError::Unauthorized,
                403 => OrchError::Forbidden("peer artifact denied".into()),
                404 => OrchError::NotFound("peer artifact not found".into()),
                409 => OrchError::Conflict("peer artifact conflict".into()),
                _ => OrchError::Internal(format!(
                    "peer artifact HTTP {status}: {}",
                    body.chars().take(256).collect::<String>()
                )),
            });
        }
        let declared_length = response.content_length();
        if declared_length.is_some_and(|length| length > max_bytes) {
            return Err(OrchError::Unprocessable(
                "peer artifact component exceeds its authenticated size bound".into(),
            ));
        }
        let mut total = 0u64;
        let mut digest = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = response
                .read(&mut buffer)
                .map_err(|error| OrchError::Internal(format!("read peer artifact: {error}")))?;
            if read == 0 {
                break;
            }
            total = total
                .checked_add(read as u64)
                .ok_or_else(|| OrchError::Unprocessable("peer artifact size overflow".into()))?;
            if total > max_bytes {
                return Err(OrchError::Unprocessable(
                    "peer artifact component exceeds its authenticated size bound".into(),
                ));
            }
            digest.update(&buffer[..read]);
            destination
                .write_all(&buffer[..read])
                .map_err(|error| OrchError::Internal(format!("write peer artifact: {error}")))?;
        }
        if let Some(expected) = declared_length {
            if total != expected {
                return Err(OrchError::Unprocessable(
                    "peer artifact component was truncated".into(),
                ));
            }
        }
        destination
            .sync_all()
            .map_err(|error| OrchError::Internal(format!("sync peer artifact: {error}")))?;
        Ok((total, format!("sha256:{:x}", digest.finalize())))
    }

    pub fn artifact_descriptor(
        &self,
        target: &PeerTarget,
        artifact_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<ArtifactTransferDescriptor, OrchError> {
        let path = format!("/internal/v1/artifacts/{artifact_id}");
        let response = self
            .empty_request(target, reqwest::Method::GET, &path, Some(identity))?
            .send()
            .map_err(|error| OrchError::Internal(format!("peer artifact request: {error}")))?;
        Self::decode(response, "artifact descriptor")
    }

    pub fn localize_artifact_remote(
        &self,
        target: &PeerTarget,
        artifact_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<(), OrchError> {
        let path = format!("/internal/v1/artifacts/{artifact_id}");
        let response = self
            .empty_request(target, reqwest::Method::POST, &path, Some(identity))?
            .send()
            .map_err(|error| OrchError::Internal(format!("peer artifact localization: {error}")))?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let body = response.text().unwrap_or_default();
        Err(match status.as_u16() {
            401 => OrchError::Unauthorized,
            403 => OrchError::Forbidden("peer artifact localization denied".into()),
            404 => OrchError::NotFound("peer artifact localization source not found".into()),
            409 => OrchError::Conflict("peer artifact localization conflict".into()),
            422 => OrchError::Unprocessable("peer artifact localization rejected".into()),
            503 => OrchError::Unavailable("peer artifact localization unavailable".into()),
            _ => OrchError::Internal(format!(
                "peer artifact localization HTTP {status}: {}",
                body.chars().take(256).collect::<String>()
            )),
        })
    }

    fn decode<R: for<'de> Deserialize<'de>>(
        resp: reqwest::blocking::Response,
        what: &str,
    ) -> Result<R, OrchError> {
        let status = resp.status();
        if !status.is_success() {
            let retry_after_secs = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1);
            let body = resp.text().unwrap_or_default();
            if status.as_u16() == 429 {
                return Err(OrchError::Overloaded {
                    message: format!("peer {what}: {body}"),
                    retry_after_secs,
                });
            }
            if status.as_u16() == 409 {
                return Err(OrchError::Conflict(format!("peer {what}: {body}")));
            }
            if status.as_u16() == 404 {
                return Err(OrchError::NotFound(format!("peer {what}: {body}")));
            }
            if status.as_u16() == 400 {
                return Err(OrchError::BadRequest(format!("peer {what}: {body}")));
            }
            if status.as_u16() == 422 {
                return Err(OrchError::Unprocessable(format!("peer {what}: {body}")));
            }
            if status.as_u16() == 403 {
                return Err(OrchError::Forbidden(format!("peer {what}: {body}")));
            }
            if status.as_u16() == 401 {
                return Err(OrchError::Unauthorized);
            }
            return Err(OrchError::Internal(format!(
                "peer {what} HTTP {status}: {body}"
            )));
        }
        resp.json::<R>()
            .map_err(|e| OrchError::Internal(format!("peer {what} decode: {e}")))
    }

    /// Place a new VM on a peer (cross-node placement when local is at capacity).
    pub fn create_remote(
        &self,
        target: &PeerTarget,
        req: &CreateVmRequest,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(target, "/internal/v1/vms", req, Some(identity), "create")
    }

    /// Restore a snapshot on the peer that holds its file (node-local restore).
    pub fn restore_remote(
        &self,
        target: &PeerTarget,
        snapshot_path: &str,
        id: Uuid,
        identity: &ApiIdentity,
        target_memory_mib: Option<u64>,
        require_hook: bool,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(
            target,
            // Older peers may ignore an unknown optional JSON field. A new
            // endpoint makes an explicit growth request fail closed on them.
            if require_hook {
                RESTORE_REQUIRE_HOOK_PATH
            } else if target_memory_mib.is_some() {
                "/internal/v1/restore-memory-target"
            } else {
                "/internal/v1/restore"
            },
            &RemoteRestoreRequest {
                target_memory_mib,
                snapshot_path,
                id,
                owner_key: &identity.tenant,
                api_key_id: &identity.api_key_id,
            },
            Some(identity),
            "restore",
        )
    }

    /// Forward an exec to its owner. With `long_wait` (async exec) the result
    /// is awaited that long, and the owner is asked to keep its exec route open
    /// as long, so a long command's output is not lost. Without it (synchronous
    /// exec) the ordinary RPC deadline applies, as before.
    pub fn exec_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        command: &str,
        timeout_ms: u64,
        long_wait: Option<Duration>,
        identity: &ApiIdentity,
    ) -> Result<(i32, String, String, u64), OrchError> {
        let body: RemoteExecResponse = self.post_json_with_timeout(
            target,
            &format!("/internal/v1/vms/{vm_id}/exec"),
            &RemoteExecRequest {
                command: command.to_string(),
                timeout_ms,
            },
            Some(identity),
            "exec",
            long_wait,
        )?;
        Ok((body.exit_code, body.stdout, body.stderr, body.duration_ms))
    }

    pub fn pause_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/pause"),
            &serde_json::json!({}),
            Some(identity),
            "pause",
        )
    }

    pub fn suspend_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/suspend"),
            &serde_json::json!({}),
            Some(identity),
            "suspend",
        )
    }

    pub fn hibernate_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/hibernate"),
            &serde_json::json!({}),
            Some(identity),
            "hibernate",
        )
    }

    pub fn resume_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/resume"),
            &serde_json::json!({}),
            Some(identity),
            "resume",
        )
    }

    pub fn snapshot_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        diff: bool,
        name: Option<String>,
        identity: &ApiIdentity,
    ) -> Result<tarit_types::SnapshotResponse, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/snapshot"),
            &RemoteSnapshotRequest {
                diff,
                fork_child_id: None,
                name,
            },
            Some(identity),
            "snapshot",
        )
    }

    pub fn snapshot_remote_for_fork(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        child_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<tarit_types::PeerSnapshotResponse, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/snapshot"),
            &RemoteSnapshotRequest {
                diff: false,
                fork_child_id: Some(child_id),
                name: None,
            },
            Some(identity),
            "fork snapshot",
        )
    }

    pub fn egress_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        body: &EgressUpdateRequest,
        identity: &ApiIdentity,
    ) -> Result<serde_json::Value, OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let path = format!("/internal/v1/vms/{vm_id}/egress");
        let encoded = serde_json::to_vec(body)
            .map_err(|e| OrchError::Internal(format!("peer egress encode: {e}")))?;
        let payload_hash = Self::payload_hash(&encoded);
        let req = self
            .http
            .patch(Self::peer_url(&target.rpc_addr, &path))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded);
        let req =
            self.with_request_signature(req, target, "PATCH", &path, &payload_hash, Some(identity));
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer egress request: {e}")))?;
        Self::decode(resp, "egress")
    }

    pub fn list_snapshots_remote(
        &self,
        target: &PeerTarget,
        identity: &ApiIdentity,
    ) -> Result<Vec<crate::api::PublicSnapshot>, OrchError> {
        self.list_snapshots_remote_within(target, identity, SNAPSHOT_LIST_PEER_TIMEOUT)
    }

    fn list_snapshots_remote_within(
        &self,
        target: &PeerTarget,
        identity: &ApiIdentity,
        timeout: Duration,
    ) -> Result<Vec<crate::api::PublicSnapshot>, OrchError> {
        let request = self.empty_request(
            target,
            reqwest::Method::GET,
            "/internal/v1/snapshots",
            Some(identity),
        )?;
        let response = request
            .timeout(timeout)
            .send()
            .map_err(|error| OrchError::Unavailable(format!("peer snapshot list: {error}")))?;
        if response.status().as_u16() == 503 {
            return Err(OrchError::Unavailable(
                "peer snapshot list unavailable".into(),
            ));
        }
        Self::decode(response, "snapshot list")
    }

    pub fn delete_snapshot_remote(
        &self,
        target: &PeerTarget,
        id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<(), OrchError> {
        let path = format!("/internal/v1/snapshots/{id}");
        let request = self.empty_request(target, reqwest::Method::DELETE, &path, Some(identity))?;
        let response = request
            .send()
            .map_err(|error| OrchError::Unavailable(format!("peer snapshot delete: {error}")))?;
        if response.status().is_success() {
            return Ok(());
        }
        if response.status().as_u16() == 503 {
            return Err(OrchError::Unavailable(
                "peer snapshot delete unavailable".into(),
            ));
        }
        // Decode preserves the owner-side lifecycle/authentication error. A
        // successful delete is 204 and deliberately has no JSON body.
        Self::decode::<serde_json::Value>(response, "snapshot delete").map(|_| ())
    }

    pub fn get_egress_policy_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<EgressPolicyRecord, OrchError> {
        let path = format!("/internal/v1/vms/{vm_id}/egress-policy");
        let req = self.empty_request(target, reqwest::Method::GET, &path, Some(identity))?;
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer egress policy get: {e}")))?;
        Self::decode(resp, "egress policy get")
    }

    pub fn put_egress_policy_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        body: &PutEgressPolicyRequest,
        identity: &ApiIdentity,
    ) -> Result<EgressPolicyRecord, OrchError> {
        self.validate_rpc_addr(&target.rpc_addr)?;
        let path = format!("/internal/v1/vms/{vm_id}/egress-policy");
        let encoded = serde_json::to_vec(body)
            .map_err(|e| OrchError::Internal(format!("peer egress policy encode: {e}")))?;
        let payload_hash = Self::payload_hash(&encoded);
        let req = self
            .http
            .put(Self::peer_url(&target.rpc_addr, &path))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded);
        let req =
            self.with_request_signature(req, target, "PUT", &path, &payload_hash, Some(identity));
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer egress policy put: {e}")))?;
        Self::decode(resp, "egress policy put")
    }

    pub fn get_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<VmRecord, OrchError> {
        let path = format!("/internal/v1/vms/{vm_id}");
        let req = self.empty_request(target, reqwest::Method::GET, &path, Some(identity))?;
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer get request: {e}")))?;
        Self::decode(resp, "get")
    }

    pub fn status_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<serde_json::Value, OrchError> {
        let path = format!("/internal/v1/vms/{vm_id}/status");
        let req = self.empty_request(target, reqwest::Method::GET, &path, Some(identity))?;
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer status request: {e}")))?;
        Self::decode(resp, "status")
    }

    pub fn balloon_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<crate::api::PublicBalloonState, OrchError> {
        let path = format!("/internal/v1/vms/{vm_id}/balloon");
        let request = self.empty_request(target, reqwest::Method::GET, &path, Some(identity))?;
        let response = request
            .send()
            .map_err(|error| OrchError::Internal(format!("peer balloon request: {error}")))?;
        Self::decode(response, "balloon")
    }

    pub fn set_balloon_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        target_mib: u64,
        identity: &ApiIdentity,
    ) -> Result<crate::api::PublicBalloonState, OrchError> {
        self.post_json(
            target,
            &format!("/internal/v1/vms/{vm_id}/balloon"),
            &crate::api::BalloonTargetRequest { target_mib },
            Some(identity),
            "set balloon",
        )
    }

    pub fn stop_remote(
        &self,
        target: &PeerTarget,
        vm_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<(), OrchError> {
        let path = format!("/internal/v1/vms/{vm_id}");
        let req = self.empty_request(target, reqwest::Method::DELETE, &path, Some(identity))?;
        let resp = req
            .send()
            .map_err(|e| OrchError::Internal(format!("peer stop request: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            if status.as_u16() == 404 {
                return Err(OrchError::NotFound("peer stop: vm not found".into()));
            }
            if status.as_u16() == 403 {
                return Err(OrchError::Forbidden("peer stop: forbidden".into()));
            }
            return Err(OrchError::Internal(format!("peer stop HTTP {status}")));
        }
        Ok(())
    }

    pub fn delete_volume_remote(
        &self,
        target: &PeerTarget,
        volume_id: Uuid,
        identity: &ApiIdentity,
    ) -> Result<(), OrchError> {
        let path = format!("/internal/v1/volumes/{volume_id}");
        let req = self.empty_request(target, reqwest::Method::DELETE, &path, Some(identity))?;
        let resp = req
            .send()
            .map_err(|error| OrchError::Internal(format!("peer volume delete request: {error}")))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        match status.as_u16() {
            404 => Err(OrchError::NotFound("peer volume delete: not found".into())),
            409 => Err(OrchError::Conflict(
                "peer volume delete: volume is attached or lifecycle changed".into(),
            )),
            403 => Err(OrchError::Forbidden("peer volume delete: forbidden".into())),
            _ => Err(OrchError::Internal(format!(
                "peer volume delete HTTP {status}"
            ))),
        }
    }

    fn insert_signed_identity_headers(
        &self,
        headers: &mut HeaderMap,
        identity: &ApiIdentity,
    ) -> Result<String, OrchError> {
        let signed = self.sign_identity(identity);
        headers.insert(
            "x-tarit-tenant",
            HeaderValue::from_str(&identity.tenant)
                .map_err(|_| OrchError::Internal("invalid peer tenant header".into()))?,
        );
        headers.insert(
            "x-tarit-role",
            HeaderValue::from_static(identity.role.as_str()),
        );
        headers.insert(
            "x-tarit-api-key-id",
            HeaderValue::from_str(&identity.api_key_id)
                .map_err(|_| OrchError::Internal("invalid peer identity header".into()))?,
        );
        headers.insert(
            "x-tarit-identity-timestamp",
            HeaderValue::from_str(&signed.issued_at.to_string())
                .map_err(|_| OrchError::Internal("invalid peer identity timestamp".into()))?,
        );
        headers.insert(
            "x-tarit-identity-nonce",
            HeaderValue::from_str(&signed.nonce)
                .map_err(|_| OrchError::Internal("invalid peer identity nonce".into()))?,
        );
        headers.insert(
            "x-tarit-identity-signature",
            HeaderValue::from_str(&signed.signature)
                .map_err(|_| OrchError::Internal("invalid peer identity signature".into()))?,
        );
        Ok(signed.signature)
    }

    fn identity_signature(&self, identity: &ApiIdentity, issued_at: i64, nonce: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts arbitrary key lengths");
        mac.update(IDENTITY_SIGNATURE_VERSION.as_bytes());
        mac.update(b"\n");
        mac.update(self.source_host_id.as_bytes());
        mac.update(b"\n");
        mac.update(issued_at.to_string().as_bytes());
        mac.update(b"\n");
        mac.update(nonce.as_bytes());
        mac.update(b"\n");
        mac.update(identity.tenant.as_bytes());
        mac.update(b"\n");
        mac.update(identity.role.as_str().as_bytes());
        mac.update(b"\n");
        mac.update(identity.api_key_id.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    fn is_share_hop_header(name: &HeaderName, connection_headers: &HashSet<HeaderName>) -> bool {
        crate::proxy_headers::is_hop_by_hop(name, connection_headers)
            || matches!(
                name.as_str(),
                "host"
                    | "forwarded"
                    | "x-real-ip"
                    | "x-api-key"
                    | "x-peer-secret"
                    | "x-tarit-share-token"
            )
            || name.as_str().starts_with("x-forwarded-")
            || name.as_str().starts_with("x-tarit-")
    }

    fn sanitized_share_response_headers(headers: &HeaderMap) -> HeaderMap {
        let connection_headers = crate::proxy_headers::connection_headers(headers);
        headers
            .iter()
            .filter(|(name, _)| {
                !crate::proxy_headers::is_hop_by_hop(name, &connection_headers)
                    && !matches!(name.as_str(), "forwarded" | "x-real-ip")
                    && !name.as_str().starts_with("x-forwarded-")
                    && !name.as_str().starts_with("x-tarit-")
            })
            .fold(HeaderMap::new(), |mut sanitized, (name, value)| {
                sanitized.append(name.clone(), value.clone());
                sanitized
            })
    }
}

fn is_dot_path_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let Some(high) = bytes.get(index + 1).and_then(|byte| hex_value(*byte)) else {
                return true;
            };
            let Some(low) = bytes.get(index + 2).and_then(|byte| hex_value(*byte)) else {
                return true;
            };
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    matches!(decoded.as_slice(), b"." | b"..")
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiRole;

    #[test]
    fn exec_override_outlives_default_rpc_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for marked in [false, true] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = [0; 8192];
                let read = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..read]).to_string();
                assert!(request.starts_with("POST /internal/v1/vms/"));
                // Only the long exec wait asks the owner for the long deadline,
                // with a marker bound to this request's signature.
                let header = |name: &str| {
                    request.lines().find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case(name)
                            .then(|| value.trim().to_string())
                    })
                };
                let marker = header(LONG_EXEC_WAIT_HEADER);
                assert_eq!(marker.is_some(), marked);
                if let Some(marker) = marker {
                    let signature = header("x-tarit-peer-signature").unwrap();
                    assert!(exec_wait_marker_is_valid(
                        "peer-secret",
                        &signature,
                        &marker
                    ));
                    assert!(!exec_wait_marker_is_valid(
                        "other-secret",
                        &signature,
                        &marker
                    ));
                    assert!(!exec_wait_marker_is_valid("peer-secret", "other", &marker));
                }
                std::thread::sleep(Duration::from_millis(150));
                let body = r#"{"exit_code":0,"stdout":"retained","stderr":"","duration_ms":150}"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            }
        });
        let mut client = PeerClient::new("peer-secret".into());
        let target = PeerTarget {
            host_id: "owner".into(),
            boot_session_id: Uuid::new_v4(),
            rpc_addr: format!("http://{address}"),
        };
        let identity = ApiIdentity {
            api_key_id: "key".into(),
            tenant: "tenant".into(),
            role: ApiRole::User,
            max_vms: None,
        };
        // Accelerate only the ordinary client budget; exec must override it.
        client.http = Client::builder()
            .timeout(Duration::from_millis(50))
            .no_proxy()
            .build()
            .unwrap();
        let ordinary: Result<RemoteExecResponse, _> = client.post_json(
            &target,
            "/internal/v1/vms/test/exec",
            &serde_json::json!({}),
            Some(&identity),
            "ordinary",
        );
        assert!(
            ordinary.is_err(),
            "ordinary RPC retains its short client deadline"
        );
        let result = client
            .exec_remote(
                &target,
                Uuid::new_v4(),
                "echo retained",
                200,
                Some(exec_rpc_timeout(200, 1_000)),
                &identity,
            )
            .unwrap();
        assert_eq!(result.1, "retained");
        server.join().unwrap();
        // The wait covers the owner's gate wait plus the command, whichever
        // of the request deadline and the command timeout is longer.
        assert_eq!(
            exec_rpc_timeout(tarit_types::MAX_EXEC_TIMEOUT_MS, 180_000),
            Duration::from_secs(3600 + 60)
        );
        assert_eq!(
            exec_rpc_timeout(1_000, 180_000),
            Duration::from_secs(180 + 60)
        );
        // A short forwarder deadline never waits less than before.
        assert_eq!(exec_rpc_timeout(5_000, 30_000), PEER_RPC_TIMEOUT);
    }

    #[test]
    fn artifact_download_is_bounded_streamed_and_hashed() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let body = b"verified artifact bytes".to_vec();
        let expected = body.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 8192];
            let read = stream.read(&mut request).unwrap();
            assert!(String::from_utf8_lossy(&request[..read])
                .starts_with("GET /internal/v1/artifacts/"));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });
        let client = PeerClient::new("peer-secret".into());
        let target = PeerTarget {
            host_id: "node-b".into(),
            boot_session_id: Uuid::new_v4(),
            rpc_addr: format!("http://{address}"),
        };
        let identity = ApiIdentity {
            api_key_id: "key-a".into(),
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
        };
        let path = std::env::temp_dir().join(format!("tarit-peer-download-{}", Uuid::new_v4()));
        let mut destination = File::create(&path).unwrap();
        let (size, digest) = client
            .download_artifact_component(
                &target,
                Uuid::new_v4(),
                "ram",
                &identity,
                &mut destination,
                expected.len() as u64,
            )
            .unwrap();
        drop(destination);
        server.join().unwrap();
        assert_eq!(size, expected.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert_eq!(digest, format!("sha256:{:x}", Sha256::digest(&expected)));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn snapshot_list_gives_up_on_a_node_that_never_answers() {
        use std::net::TcpListener;
        // A registered node that accepts the connection but never replies
        // (wedged, or stopped mid-request) must count as unavailable within
        // the snapshot-list deadline, not the client's 120 s budget.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = release_rx.recv();
            drop(stream);
        });
        let client = PeerClient::new("peer-secret".into());
        let target = PeerTarget {
            host_id: "node-b".into(),
            boot_session_id: Uuid::new_v4(),
            rpc_addr: format!("http://{address}"),
        };
        let identity = ApiIdentity {
            api_key_id: "key-a".into(),
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
        };
        let started = std::time::Instant::now();
        let result =
            client.list_snapshots_remote_within(&target, &identity, Duration::from_millis(300));
        let elapsed = started.elapsed();
        release_tx.send(()).unwrap();
        server.join().unwrap();
        assert!(
            matches!(result, Err(OrchError::Unavailable(_))),
            "{result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "silent node held the list for {elapsed:?}"
        );
    }

    #[test]
    fn share_url_rejects_backslash_traversal() {
        let uri = r"/\..\..\vms".parse::<Uri>().unwrap();

        assert!(PeerClient::share_url("http://127.0.0.1:8080", Uuid::new_v4(), &uri).is_err());
    }

    #[test]
    fn share_url_uses_the_exact_root_route_and_preserves_queries() {
        let id = Uuid::nil();

        assert_eq!(
            PeerClient::share_url("http://owner.example/", id, &"/".parse::<Uri>().unwrap())
                .unwrap(),
            format!("http://owner.example/internal/v1/shares/{id}")
        );
        assert_eq!(
            PeerClient::share_url(
                "http://owner.example/",
                id,
                &"/?x=preserve".parse::<Uri>().unwrap(),
            )
            .unwrap(),
            format!("http://owner.example/internal/v1/shares/{id}?x=preserve")
        );
        assert_eq!(
            PeerClient::share_url(
                "http://owner.example/",
                id,
                &"/nested/path?x=preserve".parse::<Uri>().unwrap(),
            )
            .unwrap(),
            format!("http://owner.example/internal/v1/shares/{id}/nested/path?x=preserve")
        );
    }

    #[test]
    fn share_request_sanitization_strips_client_api_key() {
        let client = PeerClient::new("peer-secret".into());
        let identity = ApiIdentity {
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: "key-id".into(),
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("client-secret"));
        headers.insert("accept", HeaderValue::from_static("text/plain"));

        let target = PeerTarget {
            host_id: "owner".into(),
            boot_session_id: Uuid::nil(),
            rpc_addr: "https://owner.example".into(),
        };
        let sanitized = client
            .share_headers(
                &headers,
                &identity,
                "https",
                RequestSignature {
                    target: &target,
                    method: "GET",
                    canonical_path: "/internal/v1/shares/test",
                    payload_hash: STREAMING_PAYLOAD,
                },
            )
            .unwrap();

        assert!(!sanitized.contains_key("x-api-key"));
        assert!(!sanitized.contains_key("x-peer-secret"));
        assert!(!sanitized
            .values()
            .any(|value| value.as_bytes() == b"peer-secret"));
        assert!(sanitized.contains_key("x-tarit-peer-signature"));
        assert_eq!(sanitized.get("accept").unwrap(), "text/plain");
    }

    #[test]
    fn identity_signature_is_bound_to_source_host() {
        let identity = ApiIdentity {
            tenant: "tenant-a".into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: "key-id".into(),
        };
        let a = PeerClient::new_for_host(
            "peer-secret".into(),
            true,
            "node-a".into(),
            Uuid::nil(),
            None,
        )
        .unwrap();
        let b = PeerClient::new_for_host(
            "peer-secret".into(),
            true,
            "node-b".into(),
            Uuid::nil(),
            None,
        )
        .unwrap();
        assert_ne!(
            a.identity_signature(&identity, 123, "nonce"),
            b.identity_signature(&identity, 123, "nonce")
        );
    }

    #[test]
    fn request_signature_is_bound_to_both_boot_sessions() {
        let source_session = Uuid::new_v4();
        let target_session = Uuid::new_v4();
        let client = PeerClient::new_for_host(
            "peer-secret".into(),
            true,
            "node-a".into(),
            source_session,
            None,
        )
        .unwrap();
        let sign = |source_session, target_session| {
            client.request_signature(
                "GET",
                "/internal/v1/vms/test",
                "body",
                123,
                "nonce",
                "node-b",
                source_session,
                target_session,
                "identity",
            )
        };
        let current = sign(source_session, target_session);
        assert_ne!(current, sign(Uuid::new_v4(), target_session));
        assert_ne!(current, sign(source_session, Uuid::new_v4()));
    }
}
