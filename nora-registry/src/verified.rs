// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Compile-time integrity witnesses for stored artifacts (typestate).
//!
//! NORA already enforces its integrity guarantees at runtime: the buffered
//! [`Storage::get`](crate::storage::Storage::get) gate hash-pin-verifies bytes
//! before returning them (`#582`/`#604`), the streaming docker path
//! tamper-detects at EOF, and `put` couples the body write with a hash-pin
//! record on every backend. This module pushes those guarantees one step
//! **left** — into the type system — and, just as importantly, makes the
//! *known holes* impossible to hide.
//!
//! # The honest tiers (grounded in live code)
//!
//! A served-bytes value carries a zero-sized [`Integrity`] witness `S`:
//!
//! - [`Verified`] — the bytes were SHA-256-checked against an expected digest
//!   and **matched**. This is *sound by construction*: the only constructor,
//!   [`Blob::<Verified>::verify`], performs the hash itself, so possessing a
//!   `Blob<Verified>` is a proof that `sha256(bytes) == expected`. No `unsafe`,
//!   no privileged constructor, no cross-crate seal to trust. What `expected`
//!   *means* is the caller's to state: for a hash-pinned cache read it is the
//!   digest NORA recorded at store time (tamper-evidence against on-disk
//!   corruption — `src/storage/mod.rs`), and for a content-addressed
//!   artifact (a docker blob, whose key *is* its digest) it is the canonical
//!   upstream digest.
//!
//! - [`TamperEvident`] — streamed bytes whose digest is verified only at EOF
//!   (`src/registry/docker.rs`, `VerifyingReader`). A mismatch aborts the
//!   response, but bytes already streamed cannot be un-sent. Strictly weaker
//!   than [`Verified`]; named so it can never be silently treated as the strong
//!   tier.
//!
//! - [`Unverified`] — raw bytes with no NORA-side integrity guarantee: a
//!   streaming `get_reader`/`get_range` read, an in-memory buffer, or
//!   proxy-upstream bytes that were never NORA-stored.
//!
//! # Why this is push-left, not theatre
//!
//! A serve sink that demands `Blob<Verified>` (see [`verified_body`]) *cannot*
//! be handed raw or merely-tamper-evident bytes — that is a compile error, not
//! a runtime check that a future refactor might skip. And the open-world hole
//! (an object stored with no pin) is forced into the open by [`GateOutcome`]:
//! a caller of
//! [`Storage::get_verified`](crate::storage::Storage::get_verified) must
//! `match` and decide what to do with [`GateOutcome::Unpinned`] — it can never
//! be mistaken for a cryptographically verified read.
//!
//! Compile-fail proofs live in `tests/typestate_compile_fail.rs` (trybuild);
//! the positive direction is unit-tested below.

use std::marker::PhantomData;

/// Sealed so no code outside this module can add an integrity tier or impl the
/// [`Integrity`] trait for a forged marker.
mod sealed {
    pub trait Sealed {}
}

/// The integrity tier of a [`Blob`]. Sealed: the variants are exactly
/// [`Unverified`], [`TamperEvident`], and [`Verified`].
pub trait Integrity: sealed::Sealed {
    /// Short tier name, for logs and metrics.
    const TIER: &'static str;
    /// `true` only for the strong (digest-matched) tier.
    const IS_VERIFIED: bool;
}

/// Raw bytes with no NORA-side integrity guarantee (streaming read, in-memory
/// buffer, or never-NORA-stored upstream bytes). Uninhabited — used only as a
/// type tag.
#[derive(Debug)]
pub enum Unverified {}

/// Streamed bytes verified at EOF only: a mismatch aborts the response but
/// cannot un-send bytes already sent. Weaker than [`Verified`]. Uninhabited.
#[derive(Debug)]
pub enum TamperEvident {}

/// Bytes whose SHA-256 matched an expected digest. The strong tier; mintable
/// only by [`Blob::<Verified>::verify`], which performs the check. Uninhabited.
#[derive(Debug)]
pub enum Verified {}

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for TamperEvident {}
impl sealed::Sealed for Verified {}

impl Integrity for Unverified {
    const TIER: &'static str = "unverified";
    const IS_VERIFIED: bool = false;
}
impl Integrity for TamperEvident {
    const TIER: &'static str = "tamper-evident";
    const IS_VERIFIED: bool = false;
}
impl Integrity for Verified {
    const TIER: &'static str = "verified";
    const IS_VERIFIED: bool = true;
}

/// A payload `T` tagged with its compile-time [`Integrity`] tier `S`.
///
/// The payload is private: the only way to obtain a `T` back is [`into_inner`],
/// and the only way to obtain a [`Verified`]-tagged blob is the hash-checking
/// [`verify`] constructor — so the tier on a `Blob` always reflects a real
/// integrity check (or its honest absence).
///
/// [`into_inner`]: Blob::into_inner
/// [`verify`]: Blob::verify
#[derive(Debug)]
pub struct Blob<S: Integrity, T = axum::body::Bytes> {
    payload: T,
    _tier: PhantomData<S>,
}

impl<S: Integrity, T> Blob<S, T> {
    /// The tier name (`"verified"`, `"tamper-evident"`, `"unverified"`).
    #[must_use]
    pub fn tier(&self) -> &'static str {
        S::TIER
    }

    /// Borrow the payload without consuming the witness.
    #[must_use]
    pub fn payload(&self) -> &T {
        &self.payload
    }

    /// Consume the witness and return the payload.
    ///
    /// This is the *only* way out of a `Blob`, so an `into_inner` at a serve
    /// site is the single auditable point where a tier guarantee is discharged.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.payload
    }
}

impl<T> Blob<Unverified, T> {
    /// Tag raw bytes as [`Unverified`]. Always available — making "I have not
    /// checked these" the easy, honest default.
    #[must_use]
    pub fn raw(payload: T) -> Self {
        Self {
            payload,
            _tier: PhantomData,
        }
    }
}

impl<T> Blob<TamperEvident, T> {
    /// Tag bytes as [`TamperEvident`]: the caller asserts they were produced by
    /// a streaming verifier that checks the digest at EOF (the docker
    /// `VerifyingReader` path). Weaker than [`Verified`] by construction — the
    /// bytes may already be on the wire when a mismatch is detected — which is
    /// exactly why it is a *distinct* tier the type system will not let you pass
    /// where [`Verified`] is required.
    #[must_use]
    pub fn from_eof_verifier(payload: T) -> Self {
        Self {
            payload,
            _tier: PhantomData,
        }
    }
}

impl<T: AsRef<[u8]>> Blob<Verified, T> {
    /// Mint a [`Verified`] blob, or fail.
    ///
    /// Computes `sha256(payload)` and compares it to `expected_sha256_hex`
    /// (case-insensitive, optional `sha256:` prefix). On match, returns the blob
    /// — and possessing it is a *proof* that the bytes hash to `expected`. On
    /// mismatch, returns [`IntegrityError::DigestMismatch`] and **no witness is
    /// produced**: there is no way to obtain a `Blob<Verified>` for bytes that
    /// failed the check.
    ///
    /// This is the parse-don't-validate / smart-constructor pattern: the type
    /// `Blob<Verified>` cannot exist without the check having succeeded.
    pub fn verify(payload: T, expected_sha256_hex: &str) -> Result<Self, IntegrityError> {
        use sha2::{Digest, Sha256};
        let expected = expected_sha256_hex
            .strip_prefix("sha256:")
            .unwrap_or(expected_sha256_hex)
            .to_ascii_lowercase();
        let actual = hex::encode(Sha256::digest(payload.as_ref()));
        if actual == expected {
            Ok(Self {
                payload,
                _tier: PhantomData,
            })
        } else {
            Err(IntegrityError::DigestMismatch { expected, actual })
        }
    }
}

/// Verification failed while trying to mint a [`Verified`] blob.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IntegrityError {
    /// The bytes did not hash to the expected digest.
    #[error("integrity verification failed: expected {expected}, got {actual}")]
    DigestMismatch {
        /// The digest the caller expected (lowercase hex, no prefix).
        expected: String,
        /// The digest the bytes actually produced (lowercase hex).
        actual: String,
    },
}

/// The honest outcome of a buffered, integrity-gated read
/// ([`Storage::get_verified`](crate::storage::Storage::get_verified)).
///
/// A caller cannot get bytes out without `match`ing, so the open-world hole is
/// impossible to ignore: either the bytes matched a recorded pin
/// ([`Verified`](GateOutcome::Verified)), or no pin existed for the key and they
/// were served without a cryptographic check
/// ([`Unpinned`](GateOutcome::Unpinned)).
#[derive(Debug)]
pub enum GateOutcome<T = axum::body::Bytes> {
    /// A pin existed and the bytes matched it: cryptographically [`Verified`].
    Verified(Blob<Verified, T>),
    /// No pin existed for this key — served open-world (no cryptographic
    /// guarantee). The honest name for the gate's no-pin branch.
    Unpinned(Blob<Unverified, T>),
}

impl<T> GateOutcome<T> {
    /// `true` if the read was cryptographically verified against a pin.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(self, GateOutcome::Verified(_))
    }

    /// Discharge the witness to the raw payload, *accepting* the open-world
    /// case. Naming it `accept_open_world` (rather than a silent `unwrap`) keeps
    /// the decision visible at the call site.
    #[must_use]
    pub fn accept_open_world(self) -> T {
        match self {
            GateOutcome::Verified(b) => b.into_inner(),
            GateOutcome::Unpinned(b) => b.into_inner(),
        }
    }
}

/// A serve sink that accepts **only** cryptographically [`Verified`] bytes.
///
/// Routing a response body through this function makes "serve unverified bytes
/// on the verified path" a compile error: a [`Blob<Unverified>`](Blob) or
/// [`Blob<TamperEvident>`](Blob) simply does not fit the parameter. It is the
/// type-level counterpart of the runtime fail-closed gate.
///
/// # The verified path type-checks
///
/// ```
/// use nora_registry::verified::{verified_body, Blob, Verified};
/// // sha256("abc")
/// let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// let blob = Blob::<Verified, _>::verify(b"abc".to_vec(), digest)
///     .expect("abc hashes to the digest above");
/// assert_eq!(verified_body(blob), b"abc".to_vec());
/// ```
///
/// # Raw bytes do NOT compile on the verified path
///
/// ```compile_fail
/// use nora_registry::verified::{verified_body, Blob};
/// let raw = Blob::raw(b"abc".to_vec());
/// let _ = verified_body(raw); // expected Blob<Verified>, found Blob<Unverified>
/// ```
///
/// # Tamper-evident (streamed) bytes do NOT compile either
///
/// ```compile_fail
/// use nora_registry::verified::{verified_body, Blob};
/// let te = Blob::from_eof_verifier(b"abc".to_vec());
/// let _ = verified_body(te); // expected Blob<Verified>, found Blob<TamperEvident>
/// ```
///
/// # A `Verified` witness cannot be forged
///
/// There is no non-checking constructor, and the payload field is private, so
/// the hash-checking [`Blob::<Verified>::verify`] is the only way in:
///
/// ```compile_fail
/// use nora_registry::verified::{Blob, Verified};
/// let _: Blob<Verified, Vec<u8>> = Blob::raw(b"abc".to_vec()); // raw is Unverified
/// ```
#[must_use]
pub fn verified_body<T>(blob: Blob<Verified, T>) -> T {
    blob.into_inner()
}

// ---------------------------------------------------------------------------
// Streaming serve sink: the type-level witness on the STREAMING path (#849).
//
// The buffered path above discharges a compile-time witness (`verified_body`
// takes only `Blob<Verified>`). Streaming can't carry a whole-`Blob` value, so
// the guarantee is restored one level up: only a stream that was wired through an
// EOF-verifying wrapper implements `VerifiedByteStream`, and `stream_body` — the
// single verified `Body::from_stream` site — accepts only that. Handing a raw
// reader stream to it is a compile error, exactly like `verified_body(raw)`.
// ---------------------------------------------------------------------------

/// Seal for [`VerifiedByteStream`]. NORA's own EOF-verifying stream types attest it where
/// they are defined (raw `VerifyingStream`, docker `ReaderStream<VerifyingReader<_>>`).
/// `pub` (but doc-hidden) only because those types live in the `nora` binary crate while
/// this trait lives in the `nora_registry` library — the handlers must be able to impl it.
/// The guarantee that matters holds regardless: a *new* NORA stream does not fit
/// [`stream_body`] without a deliberate, visible `impl` (a raw reader stream is a compile
/// error), and the single `Body::from_stream` serve site is [`stream_body`].
#[doc(hidden)]
pub mod stream_sealed {
    /// The seal.
    pub trait Sealed {}
}

/// A byte stream whose bytes flow through an EOF-verifying wrapper — it hashes while
/// streaming and aborts the body on a digest mismatch (tamper-evident). The streaming
/// analogue of holding a [`Blob<Verified>`], and, like it, unforgeable outside NORA:
/// [`stream_body`] accepts only this type, so serving a raw reader stream on an
/// integrity path is a **compile error**.
pub trait VerifiedByteStream:
    futures::Stream<Item = Result<axum::body::Bytes, std::io::Error>>
    + Send
    + 'static
    + stream_sealed::Sealed
{
}

/// The sole streaming serve sink for integrity-checked bytes — the compile-time
/// counterpart of [`verified_body`]. A raw reader stream does not implement
/// [`VerifiedByteStream`], so it cannot be turned into a response body here.
///
/// # A raw stream does NOT compile on the verified streaming path
///
/// ```compile_fail
/// use nora_registry::verified::stream_body;
/// // a plain ReaderStream (no EOF digest check) is not a VerifiedByteStream
/// let raw = tokio_util::io::ReaderStream::new(tokio::io::empty());
/// let _ = stream_body(raw); // the trait bound `VerifiedByteStream` is not satisfied
/// ```
pub fn stream_body<S: VerifiedByteStream>(stream: S) -> axum::body::Body {
    axum::body::Body::from_stream(stream)
}

/// An `AsyncRead` that verifies its content digest at EOF — docker's `VerifyingReader`,
/// which recomputes SHA-256 as bytes flow and errors the read on mismatch. The reader
/// analogue of [`VerifiedByteStream`]; accepted only by [`reader_stream_body`].
pub trait VerifiedByteReader:
    tokio::io::AsyncRead + Send + Unpin + 'static + stream_sealed::Sealed
{
}

/// The docker-blob streaming sink: frames a [`VerifiedByteReader`] into a response body.
/// Like [`stream_body`], a raw reader (no EOF digest check) does not implement the trait,
/// so serving it here is a **compile error**. This is where the single `Body::from_stream`
/// for the reader path lives.
///
/// # A raw reader does NOT compile on the verified streaming path
///
/// ```compile_fail
/// use nora_registry::verified::reader_stream_body;
/// // a plain AsyncRead (no EOF digest check) is not a VerifiedByteReader
/// let _ = reader_stream_body(tokio::io::empty()); // trait bound `VerifiedByteReader` unmet
/// ```
pub fn reader_stream_body<R: VerifiedByteReader>(reader: R) -> axum::body::Body {
    axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(reader))
}

/// What a streamed pin mismatch does beside the log and the aborted body: the binary registers the
/// count of its integrity-failure metric here (this crate has no metrics of its own). Set once.
static ON_STREAMED_MISMATCH: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Register what a streamed pin mismatch also does (see [`ON_STREAMED_MISMATCH`]); a second call
/// is ignored.
pub fn on_streamed_mismatch(hook: fn()) {
    let _ = ON_STREAMED_MISMATCH.set(hook);
}

/// Frame stream that hashes every frame and, when an integrity pin is
/// present, withholds the FINAL frame until the digest has been checked at
/// EOF — a mismatch aborts the body one frame short of completion, so a
/// tampered object can never arrive at the client as a complete download.
/// (The streaming counterpart of the buffered `get_verified` gate.) Serves raw
/// artifacts and the Hugging Face file cache; it lives here, beside the sinks, so
/// neither handler imports the other.
pub struct VerifyingStream {
    frames:
        tokio_util::io::ReaderStream<std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>>,
    /// Expected pin + running hash; `None` = unpinned key, no check.
    hashing: Option<(String, sha2::Sha256)>,
    key: String,
    /// One-frame holdback buffer (only used while `hashing` is active).
    held: Option<axum::body::Bytes>,
    done: bool,
}

impl futures::Stream for VerifyingStream {
    type Item = Result<axum::body::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use sha2::Digest;
        use std::task::Poll;

        loop {
            if self.done {
                return Poll::Ready(None);
            }
            match std::pin::Pin::new(&mut self.frames).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if let Some((_, hasher)) = self.hashing.as_mut() {
                        hasher.update(&chunk);
                        // Holdback applies only when a pin will be checked.
                        match self.held.replace(chunk) {
                            Some(prev) => return Poll::Ready(Some(Ok(prev))),
                            None => continue, // primed the holdback, read on
                        }
                    }
                    return Poll::Ready(Some(Ok(chunk)));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    if let Some((expected, hasher)) = self.hashing.take() {
                        let computed = hex::encode(hasher.finalize());
                        if computed != expected {
                            // Counted by the binary as its buffered read counts it, so the operator
                            // sees a streamed mismatch in the metric too (GHSA-x5jx-6r5j-hjj9).
                            if let Some(hook) = ON_STREAMED_MISMATCH.get() {
                                hook();
                            }
                            tracing::error!(
                                key = %self.key,
                                expected = %expected,
                                computed = %computed,
                                "SECURITY: integrity pin mismatch on streamed read — aborting body"
                            );
                            return Poll::Ready(Some(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "integrity pin mismatch",
                            ))));
                        }
                    }
                    return match self.held.take() {
                        Some(last) => Poll::Ready(Some(Ok(last))),
                        None => Poll::Ready(None),
                    };
                }
            }
        }
    }
}

/// Wraps a storage reader: hashes every frame and, with `pin` set, checks the
/// digest at EOF before the final frame goes out. `key` names the object in logs.
pub fn verify_while_streaming(
    reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    pin: Option<String>,
    key: String,
) -> VerifyingStream {
    use sha2::Digest;
    VerifyingStream {
        frames: tokio_util::io::ReaderStream::with_capacity(reader, 256 * 1024),
        hashing: pin.map(|p| (p, sha2::Sha256::new())),
        key,
        held: None,
        done: false,
    }
}

// #849: `VerifyingStream` is an EOF-verifying stream, so it may be served through the
// `stream_body` sole-sink. A raw `ReaderStream` (no digest check) does not carry these
// impls, so it cannot be handed to `stream_body` — a compile-time serve-integrity witness.
impl stream_sealed::Sealed for VerifyingStream {}
impl VerifiedByteStream for VerifyingStream {}

/// The explicit open-world streaming arm: partial-content / byte-range serves, where a
/// partial range has no whole-file digest to check against. Named — never silent — the
/// streaming counterpart of [`GateOutcome::Unpinned`]: the call site states that these
/// bytes are served without a NORA-side cryptographic check.
pub fn open_world_stream_body<S>(stream: S) -> axum::body::Body
where
    S: futures::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send + 'static,
{
    axum::body::Body::from_stream(stream)
}

// ---------------------------------------------------------------------------
// Write-side witness: "store unpinned" — the S3 hole, named in the type.
// ---------------------------------------------------------------------------

/// Durability tier of a completed store. Sealed, like [`Integrity`].
pub trait Durability: sealed::Sealed {
    /// Short tier name.
    const TIER: &'static str;
}

/// Body **and** hash-pin both landed durably. Uninhabited.
#[derive(Debug)]
pub enum Pinned {}

/// Stored without a digest, so no pin was recorded and the artifact is served
/// open-world. Names that hole in the type system. Uninhabited.
#[derive(Debug)]
pub enum Unpinnable {}

impl sealed::Sealed for Pinned {}
impl sealed::Sealed for Unpinnable {}
impl Durability for Pinned {
    const TIER: &'static str = "pinned";
}
impl Durability for Unpinnable {
    const TIER: &'static str = "unpinnable";
}

/// Receipt for a completed [`Storage::put`](crate::storage::Storage::put),
/// carrying the [`Durability`] tier it achieved.
#[derive(Debug)]
pub struct StoreReceipt<P: Durability> {
    key: String,
    _tier: PhantomData<P>,
}

impl<P: Durability> StoreReceipt<P> {
    /// The storage key that was written.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
    /// The durability tier name.
    #[must_use]
    pub fn tier(&self) -> &'static str {
        P::TIER
    }
}

impl StoreReceipt<Pinned> {
    /// Mint a [`Pinned`] receipt — call only after both the body and the
    /// hash-pin have durably landed.
    #[must_use]
    pub fn pinned(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            _tier: PhantomData,
        }
    }
}

impl StoreReceipt<Unpinnable> {
    /// Mint an [`Unpinnable`] receipt — the store recorded no pin.
    #[must_use]
    pub fn unpinnable(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            _tier: PhantomData,
        }
    }
}

/// An operation that requires a durable integrity pin (e.g. an immutable
/// publish that must be re-verifiable). Accepts **only** a
/// [`StoreReceipt<Pinned>`] — passing an [`StoreReceipt<Unpinnable>`] is a
/// compile error, so the open-world hole cannot be silently relied upon.
///
/// # A pinned store type-checks
///
/// ```
/// use nora_registry::verified::{require_pinned, StoreReceipt};
/// let local = StoreReceipt::pinned("raw/x");
/// assert_eq!(require_pinned(local), "raw/x");
/// ```
///
/// # An unpinnable store does NOT compile here
///
/// ```compile_fail
/// use nora_registry::verified::{require_pinned, StoreReceipt};
/// let unpinned = StoreReceipt::unpinnable("raw/x");
/// let _ = require_pinned(unpinned); // expected StoreReceipt<Pinned>, found <Unpinnable>
/// ```
pub fn require_pinned(receipt: StoreReceipt<Pinned>) -> String {
    receipt.key
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha_hex(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[test]
    fn verify_mints_on_match() {
        let data = b"hello-world".to_vec();
        let blob = Blob::<Verified, _>::verify(data.clone(), &sha_hex(&data))
            .expect("matching digest must mint a Verified blob");
        assert_eq!(blob.tier(), "verified");
        assert_eq!(verified_body(blob), data);
    }

    #[test]
    fn verify_accepts_sha256_prefix_and_uppercase() {
        let data = b"prefixed".to_vec();
        let with_prefix = format!("sha256:{}", sha_hex(&data).to_uppercase());
        assert!(Blob::<Verified, _>::verify(data, &with_prefix).is_ok());
    }

    #[test]
    fn verify_refuses_on_mismatch() {
        let data = b"genuine".to_vec();
        let wrong = sha_hex(b"tampered");
        let err = Blob::<Verified, _>::verify(data, &wrong).unwrap_err();
        match err {
            IntegrityError::DigestMismatch { expected, actual } => {
                assert_eq!(expected, wrong);
                assert_eq!(actual, sha_hex(b"genuine"));
            }
        }
    }

    #[test]
    fn raw_and_tamper_evident_carry_their_tiers() {
        assert_eq!(Blob::raw(b"x".to_vec()).tier(), "unverified");
        assert_eq!(
            Blob::from_eof_verifier(b"x".to_vec()).tier(),
            "tamper-evident"
        );
    }

    #[test]
    fn gate_outcome_forces_open_world_to_be_visible() {
        let data = b"payload".to_vec();
        let verified = GateOutcome::Verified(
            Blob::<Verified, _>::verify(data.clone(), &sha_hex(&data)).unwrap(),
        );
        assert!(verified.is_verified());
        assert_eq!(verified.accept_open_world(), data);

        let open: GateOutcome<Vec<u8>> = GateOutcome::Unpinned(Blob::raw(b"no-pin".to_vec()));
        assert!(!open.is_verified());
        assert_eq!(open.accept_open_world(), b"no-pin".to_vec());
    }

    #[test]
    fn store_receipt_tiers() {
        assert_eq!(StoreReceipt::pinned("raw/a").tier(), "pinned");
        assert_eq!(StoreReceipt::unpinnable("raw/b").tier(), "unpinnable");
        assert_eq!(require_pinned(StoreReceipt::pinned("raw/c")), "raw/c");
    }
}
