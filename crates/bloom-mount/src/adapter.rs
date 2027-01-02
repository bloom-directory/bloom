//! `embednfs::FileSystem` adapter for [`bloom_vfs::Vfs`].
//!
//! Maps NFS RPCs onto the four `Handler` async methods (`lookup`,
//! `read`, `write`, `list`). Handles are full VFS paths so attribute
//! lookups stay cheap — the kernel calls `getattr` constantly and we
//! don't want to round-trip through the router twice for every call.
//!
//! ## Path semantics
//!
//! - `BloomHandle::Root` corresponds to `/` and is always a directory.
//! - `BloomHandle::Path { entry, path }` carries the parsed [`VfsPath`]
//!   plus the [`Entry`] metadata returned by lookup or readdir. This keeps
//!   subsequent metadata calls from re-running a dynamic Petal route.
//!   Stale-cache risk is acceptable because the VFS namespace is
//!   functionally immutable during a single mount session.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use embednfs::{
    AccessMask, Attrs, CloseSupport, CommitSupport, CreateKind, CreateRequest, CreateResult,
    DirEntry, DirPage, FileSystem, FsError, FsResult, FsStats, ObjectType, OpenRequest,
    OpenSupport, ReadResult, RequestContext, SetAttrs, Symlinks, Timestamp, WriteResult,
    WriteStability,
};
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use lru::LruCache;
use parking_lot::Mutex;
use tokio::time::Instant;
use tracing::{debug, trace, warn};

use bloom_vfs::owner_wait::WriteError;
use bloom_vfs::{Entry, EntryKind, Handler, HandlerError, Vfs, VfsPath, percent_decode_segment};

/// Maximum bytes we'll buffer for a single open file before forcing a
/// flush (or rejecting further writes with FBIG). 8 MiB matches the
/// spec hint and is large enough for any plausible JSON/TOML/EIP-712
/// body the daemon expects through the mount surface.
pub(crate) const MAX_WRITE_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Largest payload a client hands us in one WRITE: the `wsize` the mount asks
/// for (`build_mount_opts` in `lib.rs`), which this must track. A WRITE this
/// long means the client filled its transfer buffer, so the payload probably
/// continues in the next WRITE. NFS WRITE carries no EOF marker and the mount
/// is `sync`, so this is the only signal that an offset-zero contiguous buffer
/// is not yet the whole command. A client that mounts with a larger `wsize`
/// loses nothing but the early error: its payload is dispatched at CLOSE.
pub(crate) const MAX_WRITE_CHUNK_BYTES: usize = 64 * 1024;

/// How long a failed command write stays on record so the client's close-time
/// re-send of the same bytes is answered instead of dispatched again. Kept
/// short, and consumed by the first repeat, so a deliberate retry of the same
/// body still reaches the handler.
pub(crate) const FAILED_WRITE_REPLAY_WINDOW: Duration = Duration::from_secs(1);

/// Paths kept in the failed-write record. One entry per file being written;
/// bounded so a client writing to many paths cannot grow it without end.
pub(crate) const FAILED_WRITE_CAPACITY: usize = 64;

/// TTL for the mount-side render cache that bridges GETATTR and the
/// imminent READ. Long enough to cover the kernel's
/// LOOKUP→GETATTR→OPEN→READ sequence on both Linux and macOS, short
/// enough that a stale cached body cannot serve a follow-up read after
/// the user has time to do something else.
pub(crate) const RENDER_CACHE_TTL: Duration = Duration::from_millis(750);

/// Maximum number of cached render results held in [`MountRenderCache`].
/// LRU eviction keeps memory bounded even if a client walks a large
/// directory tree.
pub(crate) const RENDER_CACHE_CAPACITY: usize = 1024;

/// Hard ceiling on a single render attempt. Beyond this we map to
/// `FsError::Io` so the client surface is EIO with a logged reason
/// rather than hanging past the kernel's retry threshold.
pub(crate) const RENDER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a repeated confirm on a mount waits for the owner. Shorter than
/// the 50 s `bloom vfs` waits: the write holds an NFS request slot meanwhile.
pub(crate) const OWNER_WAIT: Duration = Duration::from_secs(30);
/// How many writes may wait for the owner at once, of the connection's 64
/// request slots.
pub(crate) const OWNER_WAITERS: usize = 8;

/// Directory snapshots bridge the GETATTR used to compute NFS's cookie
/// verifier with every READDIR page in the same enumeration.
pub(crate) const DIRECTORY_CACHE_CAPACITY: usize = 1024;
pub(crate) const DIRECTORY_CACHE_IDLE_TTL: Duration = Duration::from_secs(2);
pub(crate) const DIRECTORY_CACHE_MAX_AGE: Duration = Duration::from_secs(30);
/// Directory GETATTR revalidates a cached listing at this cadence so daemon,
/// CLI, or another mount's mutations advance NFS's change token promptly.
pub(crate) const DIRECTORY_CACHE_REVALIDATE_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const DIRECTORY_LIST_TIMEOUT: Duration = Duration::from_secs(30);

/// Time without further writes after which a buffer may be reaped.
/// Picked to match the typical NFSv4 client behaviour: kernels with
/// `wsize=4096` issue a burst of WRITEs followed by a COMMIT once the
/// userspace `close(2)` returns. The COMMIT path is the primary flush
/// trigger for UNSTABLE writes; this idle window is only used to
/// discard stale incomplete buffers on a later read of the same path.
pub(crate) const WRITE_IDLE_FLUSH: Duration = Duration::from_secs(5);

/// Opaque handle exported over NFS.
///
/// Stable across server restarts within a single process: the kernel
/// caches handles and we want a `getattr` after a `lookup` to keep
/// returning the same object. Handles are equal iff their stringified
/// path is equal (root compares equal to root).
#[derive(Debug, Clone)]
pub enum BloomHandle {
    Root,
    Path {
        /// Metadata already returned while resolving this handle. Keeping it
        /// on the handle avoids a second VFS lookup for GETATTR/ACCESS.
        entry: Entry,
        path: VfsPath,
    },
}

impl PartialEq for BloomHandle {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Root, Self::Root) => true,
            (Self::Path { path: left, .. }, Self::Path { path: right, .. }) => left == right,
            _ => false,
        }
    }
}

impl Eq for BloomHandle {}

impl Hash for BloomHandle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Root => 0_u8.hash(state),
            Self::Path { path, .. } => {
                1_u8.hash(state);
                path.hash(state);
            }
        }
    }
}

/// Stable 64-bit fileid derived from the path string. The kernel uses
/// this to keep its inode cache coherent; a deterministic hash means
/// the same VFS path always points at the same `fileid`.
fn fileid_for(path: &VfsPath) -> u64 {
    let s = path.to_string_path();
    let h = blake3_like_hash(s.as_bytes());
    // Reserve 0/1 (bad-fileid sentinels in some clients).
    h.max(2)
}

/// Tiny non-crypto hash. We don't depend on blake3 here to keep the
/// crate's dep set lean — `embednfs` already pulls plenty.
fn blake3_like_hash(bytes: &[u8]) -> u64 {
    // FNV-1a 64-bit. Good enough for fileid stability; collisions are
    // tolerable since the kernel re-resolves on `lookup` mismatch.
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn mount_write_path_uses_wallet_signer(path: &VfsPath) -> bool {
    let segs = path.segments();
    match segs {
        [
            root,
            _wallet,
            _account,
            chains,
            _chain,
            outbox,
            pending,
            _id,
            action,
        ] if root == "wallets"
            && chains == "chains"
            && outbox == "outbox"
            && pending == "pending"
            && matches!(action.as_str(), "cancel" | "replace") =>
        {
            true
        }
        [root, _wallet, sign, kind]
            if root == "wallets"
                && sign == "sign"
                && matches!(kind.as_str(), "message" | "hash" | "typed_data") =>
        {
            true
        }
        // Policy updates and sealed-approval lifecycle writes flow through to
        // the VFS wallets handler. It delegates authority to Broker and never
        // routes them through the disabled raw wallet-signer lane, so the mount
        // must forward them to `vfs.write` rather than deny on flush.
        _ => false,
    }
}

/// The name a VFS segment is listed under. LOOKUP, CREATE and the other
/// name-taking operations percent-decode what the kernel sends, so READDIR
/// must escape the bytes decoding would otherwise change (`%`) or that cannot
/// appear in a directory entry name (`/`, NUL). Everything else is listed
/// verbatim, so `percent_decode_segment(listed_name(s)) == s`.
fn listed_name(segment: &str) -> String {
    let mut listed = String::with_capacity(segment.len());
    for character in segment.chars() {
        match character {
            '%' => listed.push_str("%25"),
            '/' => listed.push_str("%2F"),
            '\0' => listed.push_str("%00"),
            other => listed.push(other),
        }
    }
    listed
}

/// Convert a `HandlerError` from the VFS into the matching NFS error.
fn map_err(e: HandlerError) -> FsError {
    match e {
        HandlerError::NotFound(_) => FsError::NotFound,
        HandlerError::NotADir(_) => FsError::NotDirectory,
        HandlerError::NotAFile(_) => FsError::IsDirectory,
        HandlerError::PermissionDenied
        | HandlerError::Denied(_)
        | HandlerError::ApprovalPending(_) => FsError::AccessDenied,
        HandlerError::OperationNotPermitted | HandlerError::Refused(_) => FsError::PermissionDenied,
        HandlerError::Invalid(_) => FsError::InvalidInput,
        HandlerError::Unsupported(_) => FsError::Unsupported,
        HandlerError::Backend(_) => FsError::Io,
        HandlerError::Io(_) => FsError::Io,
    }
}

/// Build a stable fallback timestamp. The VFS doesn't expose mtime per
/// entry today; change attributes carry cache invalidation instead.
fn epoch_ts() -> Timestamp {
    Timestamp {
        seconds: 0,
        nanos: 0,
    }
}

/// Build a `Timestamp` from a system time, falling back to the Unix epoch.
fn system_time_to_ts(time: SystemTime) -> Timestamp {
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    Timestamp {
        seconds: dur.as_secs() as i64,
        nanos: dur.subsec_nanos(),
    }
}

fn stable_attrs(object_type: ObjectType, fileid: u64) -> Attrs {
    let mut attrs = Attrs::new(object_type, fileid);
    // Report the identity that serves the in-process NFS filesystem. Leaving
    // embednfs' uid/gid defaults at zero makes owner-writable (0644) command
    // sinks unwritable when the daemon runs unprivileged: the kernel sees
    // root ownership, root is squashed by NFS, and the daemon user only gets
    // the read-only "other" bits. Bloom's VFS already enforces path-level
    // write policy; these attrs must make its owner mode reachable by the
    // actual serving process.
    attrs.uid = rustix::process::geteuid().as_raw();
    attrs.gid = rustix::process::getegid().as_raw();
    let ts = epoch_ts();
    attrs.atime = ts;
    attrs.mtime = ts;
    attrs.ctime = ts;
    attrs.birthtime = ts;
    attrs
}

/// Build attrs for an Entry returned by `list` / `lookup`.
///
/// File `change` is bumped on every call. Bloom's file content is
/// computed lazily from chain state — the same path can return new
/// bytes between calls (balance.raw, gas/suggest, head). Linux's NFS
/// client validates page-cache pages against `change`: if it doesn't
/// move, the cached pages stay live regardless of `mtime` or the
/// `noac` mount option. Returning a fresh change here forces the
/// kernel to re-issue READ on every access, and the router-level
/// `PathCache` (TTL per path) absorbs the cost so dynamic reads stay
/// snappy without serving stale bytes.
fn entry_to_attrs(path: &VfsPath, e: &Entry, size: u64) -> Attrs {
    let ot = match e.kind {
        EntryKind::Dir => ObjectType::Directory,
        EntryKind::File => ObjectType::File,
        EntryKind::Symlink => ObjectType::Symlink,
    };
    let size = if e.kind == EntryKind::Symlink && size == 0 {
        e.link_target
            .as_ref()
            .map(|target| target.len() as u64)
            .unwrap_or(0)
    } else {
        size
    };
    let mut a = stable_attrs(ot, fileid_for(path));
    a.size = size;
    a.space_used = size;
    a.mode = e.mode;
    let ts = e.modified.map(system_time_to_ts).unwrap_or_else(epoch_ts);
    a.mtime = ts;
    a.atime = ts;
    a.ctime = ts;
    if matches!(e.kind, EntryKind::File | EntryKind::Symlink) {
        a.change = file_change_now();
    }
    a
}

/// Monotonically-increasing change id for files. Uses nanosecond
/// wall-clock with an atomic floor so two calls within the same nano
/// still produce distinct values.
fn file_change_now() -> u64 {
    static FLOOR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut prev = FLOOR.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let next = now.max(prev.wrapping_add(1));
        match FLOOR.compare_exchange_weak(
            prev,
            next,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => return next,
            Err(observed) => prev = observed,
        }
    }
}

/// Per-path buffered write state. Holds the assembled file contents
/// (sparse during in-flight writes, contiguous at flush time) plus a
/// last-write timestamp so the idle-flush task can collect stragglers.
///
/// Writes can arrive out of order — the kernel is free to issue
/// `WRITE off=4096`, `WRITE off=0`, `WRITE off=8192` in any sequence.
/// We tolerate that by sizing `bytes` to the high-water mark and
/// tracking the set of filled byte ranges in `filled` (a sorted map
/// keyed by start offset). The buffer is flushable once the union of
/// those ranges is exactly `[0, bytes.len())`.
#[derive(Debug)]
struct WriteBuffer {
    /// Logical file contents, indexed by offset. Bytes inside a range
    /// recorded in `filled` are valid; bytes outside remain at their
    /// default zero and must not be flushed.
    bytes: Vec<u8>,
    /// Sorted, non-overlapping, non-adjacent map of filled byte
    /// ranges keyed by start offset (value is end offset, exclusive).
    /// Adjacent and overlapping ranges are merged on insert so the
    /// "is contiguous prefix" check is a single map lookup.
    filled: BTreeMap<usize, usize>,
    /// Timestamp of the most recent write. Stale-buffer cleanup compares
    /// against this so an abandoned partial write can be reaped on a later
    /// read of the same path.
    last_write: Instant,
    /// Total bytes the client has handed us across all WRITEs (count
    /// of bytes received, not max-offset). Tracked for the FBIG cap so
    /// pathological out-of-order patterns can't blow past the limit.
    received: usize,
}

impl WriteBuffer {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            filled: BTreeMap::new(),
            last_write: Instant::now(),
            received: 0,
        }
    }

    /// Apply a chunk at the requested offset. Grows `bytes` as needed
    /// and merges the new `[off, end)` range into `filled`. Returns
    /// `Err(FsError::FileTooLarge)` if accepting the chunk would push
    /// the buffer past `MAX_WRITE_BUFFER_BYTES`.
    fn apply(&mut self, offset: u64, data: &[u8]) -> FsResult<()> {
        let off = usize::try_from(offset).map_err(|_| FsError::FileTooLarge)?;
        let end = off.checked_add(data.len()).ok_or(FsError::FileTooLarge)?;
        if end > MAX_WRITE_BUFFER_BYTES {
            return Err(FsError::FileTooLarge);
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[off..end].copy_from_slice(data);
        self.merge_range(off, end);
        self.last_write = Instant::now();
        self.received = self.received.saturating_add(data.len());
        Ok(())
    }

    /// Merge `[start, end)` into `filled`, coalescing with any
    /// adjacent or overlapping ranges. After this returns, `filled`
    /// remains a valid disjoint, non-adjacent set keyed by start
    /// offset.
    fn merge_range(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        let mut new_start = start;
        let mut new_end = end;
        // Absorb any range whose start <= new_end (i.e. overlapping
        // or adjacent on the right) and whose end >= new_start (i.e.
        // overlapping or adjacent on the left). Collect keys first
        // because we mutate the map while iterating.
        let to_remove: Vec<usize> = self
            .filled
            .range(..=new_end)
            .filter_map(|(&s, &e)| if e >= new_start { Some(s) } else { None })
            .collect();
        for key in to_remove {
            let existing_end = self.filled.remove(&key).expect("just observed");
            new_start = new_start.min(key);
            new_end = new_end.max(existing_end);
        }
        self.filled.insert(new_start, new_end);
    }

    /// Returns true if the buffered contents form a contiguous prefix
    /// starting at offset 0 — i.e. it's safe to flush.
    fn is_complete(&self) -> bool {
        if self.bytes.is_empty() {
            return false;
        }
        match self.filled.iter().next() {
            Some((&start, &end)) => start == 0 && end == self.bytes.len(),
            None => false,
        }
    }

    fn should_flush_after_write(&self, requested: WriteStability) -> bool {
        self.is_complete()
            && matches!(
                requested,
                WriteStability::DataSync | WriteStability::FileSync
            )
    }
}

/// Always-on TTL cache that bridges a GETATTR-time render with the
/// READ that immediately follows. Independent of the VFS-side
/// [`bloom_vfs::PathCache`] (which is opt-in via `Handler::cache_ttl`):
/// this one fires for every renderable file so the size returned in
/// GETATTR matches the bytes returned in READ, byte-for-byte.
///
/// Bounded with simple LRU eviction so a client walking a large tree
/// cannot blow through process memory.
struct MountRenderCache {
    inner: Mutex<LruCache<VfsPath, MountRenderEntry>>,
}

#[derive(Clone)]
struct MountRenderEntry {
    result: MountRenderResult,
    expires_at: Instant,
}

#[derive(Clone)]
enum MountRenderResult {
    Bytes(RenderedFile),
    Error(FsError),
}

/// One coherent file snapshot exported through GETATTR and the following READ.
///
/// The handle's `Entry` is intentionally only a lookup-time identity snapshot.
/// Mutable projections can replace their bytes and metadata while that handle
/// remains open, so cache the fresh metadata alongside the rendered bytes.
#[derive(Clone)]
struct RenderedFile {
    entry: Entry,
    bytes: Bytes,
}

impl MountRenderCache {
    fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("capacity > 0");
        Self {
            inner: Mutex::new(LruCache::new(cap)),
        }
    }

    fn get(&self, path: &VfsPath) -> Option<MountRenderResult> {
        let mut g = self.inner.lock();
        let expired = g.peek(path).map(|e| e.expires_at <= Instant::now());
        match expired {
            Some(true) => {
                g.pop(path);
                None
            }
            Some(false) => g.get(path).map(|e| e.result.clone()),
            None => None,
        }
    }

    fn put(&self, path: &VfsPath, rendered: RenderedFile, ttl: Duration) {
        let entry = MountRenderEntry {
            result: MountRenderResult::Bytes(rendered),
            expires_at: Instant::now() + ttl,
        };
        self.inner.lock().put(path.clone(), entry);
    }

    fn put_error(&self, path: &VfsPath, error: FsError, ttl: Duration) {
        let entry = MountRenderEntry {
            result: MountRenderResult::Error(error),
            expires_at: Instant::now() + ttl,
        };
        self.inner.lock().put(path.clone(), entry);
    }

    /// Drop any cached render for `path` — called after a successful write so a
    /// follow-up GETATTR/READ/READDIR re-renders the live body instead of
    /// serving the pre-write bytes still sitting in the cache within its TTL.
    fn invalidate(&self, path: &VfsPath) {
        self.inner.lock().pop(path);
    }
}

/// Shared future type for in-flight render dedup. Concurrent GETATTR /
/// READ calls for the same path coalesce onto a single render so a
/// cold expensive leaf (e.g. `chains/<c>/tx/<h>/error.json`) cannot
/// stampede when NFS clients retry slow ops.
///
/// Distinguishes a lookup failure (path disappeared after LOOKUP) from a
/// read failure on a path whose fresh lookup still succeeded.
#[derive(Clone, Debug)]
enum RenderError {
    Lookup(FsError),
    Read { entry: Entry, error: FsError },
}

impl RenderError {
    fn fs_error(&self) -> FsError {
        match self {
            Self::Lookup(error) | Self::Read { error, .. } => *error,
        }
    }
}

/// `RenderError` is cloneable, so native and Petal `HandlerError` values can be
/// mapped through Bloom's existing NFS semantics before the future is shared.
type RenderFuture = Shared<BoxFuture<'static, Result<RenderedFile, RenderError>>>;

/// One stable, ordered directory view used by GETATTR and every READDIR page.
struct DirectorySnapshot {
    entries: Arc<[Entry]>,
    change: u64,
}

/// Why a directory listing is being loaded into the mount cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectoryFill {
    /// READDIR enumeration, which must keep one verifier across its pages.
    Readdir,
    /// GETATTR revalidating the directory's `change`.
    Revalidation,
}

struct MountDirectoryEntry {
    entries: Option<Arc<[Entry]>>,
    change: u64,
    /// `change` was issued by GETATTR before any listing and carried onto
    /// the first READDIR. Clients may hold LOOKUP results (including
    /// negative ones) validated against it that the listing has since
    /// outdated, so the next revalidation replaces it once.
    change_predates_listing: bool,
    created_at: Instant,
    last_used_at: Instant,
    last_validated_at: Instant,
}

/// Short-lived mount cache for NFS directory enumeration. This is separate
/// from the VFS read cache: list pagination and cookie verifiers have their own
/// coherence requirements, and handlers should not need NFS-specific caches.
struct MountDirectoryCache {
    inner: Mutex<LruCache<VfsPath, MountDirectoryEntry>>,
    generation: AtomicU64,
}

impl MountDirectoryCache {
    fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("capacity > 0");
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            generation: AtomicU64::new(1),
        }
    }

    fn entry_expired(entry: &MountDirectoryEntry, now: Instant) -> bool {
        now.duration_since(entry.last_used_at) > DIRECTORY_CACHE_IDLE_TTL
            || now.duration_since(entry.created_at) > DIRECTORY_CACHE_MAX_AGE
    }

    fn get(&self, path: &VfsPath) -> Option<Arc<DirectorySnapshot>> {
        let now = Instant::now();
        let mut cache = self.inner.lock();
        let expired = cache
            .peek(path)
            .map(|entry| Self::entry_expired(entry, now));
        match expired {
            Some(true) => {
                cache.pop(path);
                trace!(path = %path, "mount.directory_cache.expired");
                None
            }
            Some(false) => {
                let entry = cache.get_mut(path).expect("entry observed above");
                entry.last_used_at = now;
                let Some(entries) = &entry.entries else {
                    trace!(path = %path, change = entry.change, "mount.directory_cache.metadata_hit");
                    return None;
                };
                trace!(path = %path, change = entry.change, "mount.directory_cache.hit");
                Some(Arc::new(DirectorySnapshot {
                    entries: entries.clone(),
                    change: entry.change,
                }))
            }
            None => {
                trace!(path = %path, "mount.directory_cache.miss");
                None
            }
        }
    }

    /// Return a child's known change without loading or extending its idle
    /// lifetime. READDIRPLUS must never recursively evaluate child listings.
    fn cached_change(&self, path: &VfsPath) -> Option<u64> {
        let now = Instant::now();
        let mut cache = self.inner.lock();
        let expired = cache
            .peek(path)
            .map(|entry| Self::entry_expired(entry, now));
        if expired == Some(true) {
            cache.pop(path);
            return None;
        }
        cache.peek(path).map(|entry| entry.change)
    }

    /// Allocate or reuse the change token which NFS uses as its cookie
    /// verifier. This metadata-only operation deliberately does not call
    /// `Vfs::list`; the first READDIR fills entries under the same token.
    fn metadata(&self, path: &VfsPath) -> (u64, Instant) {
        let now = Instant::now();
        let mut cache = self.inner.lock();
        let expired = cache
            .peek(path)
            .map(|entry| Self::entry_expired(entry, now));
        if expired == Some(true) {
            cache.pop(path);
        }
        if let Some(entry) = cache.get_mut(path) {
            entry.last_used_at = now;
            return (entry.change, entry.created_at);
        }
        let change = file_change_now();
        cache.put(
            path.clone(),
            MountDirectoryEntry {
                entries: None,
                change,
                change_predates_listing: false,
                created_at: now,
                last_used_at: now,
                last_validated_at: now,
            },
        );
        trace!(path = %path, change, "mount.directory_cache.metadata_inserted");
        (change, now)
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn needs_revalidation(&self, path: &VfsPath) -> bool {
        let now = Instant::now();
        let mut cache = self.inner.lock();
        let expired = cache
            .peek(path)
            .map(|entry| Self::entry_expired(entry, now));
        if expired == Some(true) {
            cache.pop(path);
            return true;
        }
        cache.peek(path).is_none_or(|entry| {
            now.duration_since(entry.last_validated_at) >= DIRECTORY_CACHE_REVALIDATE_INTERVAL
        })
    }

    fn put_listing_if_generation(
        &self,
        path: VfsPath,
        entries: Arc<[Entry]>,
        generation: u64,
        fill: DirectoryFill,
    ) -> Arc<DirectorySnapshot> {
        let now = Instant::now();
        let mut cache = self.inner.lock();
        if self.generation() != generation {
            trace!(path = %path, "mount.directory_cache.insert_skipped_after_invalidation");
            return Arc::new(DirectorySnapshot {
                entries,
                change: file_change_now(),
            });
        }

        let existing = cache.peek(&path);
        let unchanged = existing
            .and_then(|entry| entry.entries.as_deref())
            .is_some_and(|current| directory_entries_equal(current, &entries));
        let metadata_only = existing.is_some_and(|entry| entry.entries.is_none());
        // A metadata-only entry has not exposed a listing yet, so the first
        // READDIR must fill it under the same verifier allocated by GETATTR.
        // That token predates the listing, though: a client may have cached
        // a LOOKUP against it (including "not found") that the listing now
        // contradicts. Revalidation therefore never adopts it; it issues a
        // fresh token, once, so such clients drop what they cached.
        let carried_to_readdir = metadata_only && fill == DirectoryFill::Readdir;
        let preserve_change = carried_to_readdir
            || (unchanged
                && !(fill == DirectoryFill::Revalidation
                    && existing.is_some_and(|entry| entry.change_predates_listing)));
        let change_predates_listing = carried_to_readdir
            || (preserve_change && existing.is_some_and(|entry| entry.change_predates_listing));
        let change = existing
            .filter(|_| preserve_change)
            .map(|entry| entry.change)
            .unwrap_or_else(file_change_now);
        let created_at = existing
            .filter(|_| preserve_change)
            .map(|entry| entry.created_at)
            .unwrap_or(now);
        let snapshot = Arc::new(DirectorySnapshot {
            entries: entries.clone(),
            change,
        });
        let entry_count = entries.len();
        cache.put(
            path.clone(),
            MountDirectoryEntry {
                entries: Some(entries),
                change,
                change_predates_listing,
                created_at,
                last_used_at: now,
                last_validated_at: now,
            },
        );
        trace!(path = %path, entries = entry_count, change, "mount.directory_cache.inserted");
        snapshot
    }

    fn invalidate(&self, path: &VfsPath) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if self.inner.lock().pop(path).is_some() {
            trace!(path = %path, "mount.directory_cache.invalidated");
        }
    }
}

fn directory_entries_equal(left: &[Entry], right: &[Entry]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.name == right.name
                && left.kind == right.kind
                && left.size == right.size
                && left.mode == right.mode
                && left.link_target == right.link_target
        })
}

type DirectoryFuture = Shared<BoxFuture<'static, Result<Arc<DirectorySnapshot>, FsError>>>;

struct InFlightDirectory {
    generation: u64,
    future: DirectoryFuture,
}

/// Adapter that holds a clone of the [`Vfs`] facade and serves it as
/// an [`embednfs::FileSystem`].
///
/// ## Write buffering
///
/// The bloom VFS exposes a whole-file `write(path, &[u8])` API, but
/// NFS clients chunk a single user-space `write(2)` into multiple
/// `WRITE` ops at increasing offsets (with `wsize=4096`, a 16 KiB JSON
/// body becomes four ops at offsets 0/4096/8192/12288). Without
/// buffering, every chunk past the first would be either rejected
/// (offset != 0) or would clobber the file with a 4 KiB tail.
///
/// This adapter buffers WRITE chunks per file handle in
/// [`BloomFs::write_buffers`]. A buffer is flushed to the VFS on:
///
/// 1. An NFS COMMIT against the handle (the primary trigger — the
///    Linux client issues COMMIT after the userspace `close(2)` /
///    `fsync(2)` for unstable writes).
/// 2. The WRITE call itself when the request is synchronous and the
///    buffer is contiguous.
/// 3. A `read` against the same handle — we flush first, then read,
///    so the user observes their own writes.
///
/// Reads of an open partially-written file return the previously
/// committed contents, not the buffered bytes. This is the simplest
/// policy that preserves "write semantics from a single client read
/// back what the client just wrote" via the flush-before-read rule.
pub struct BloomFs {
    vfs: Vfs,
    /// Per-handle write buffers. Keyed by `VfsPath` so multiple clients
    /// writing the same file coalesce — NFS state-tracking the way the
    /// RFC describes it (open-stateid-keyed) would be more correct, but
    /// the bloom surface assumes a single agent per mount and the
    /// per-path scheme is dramatically simpler. The tradeoff: two
    /// concurrent writers to the same path see interleaved chunks and
    /// must serialise themselves at the application layer.
    write_buffers: Arc<Mutex<HashMap<VfsPath, WriteBuffer>>>,
    /// Mount-side render cache. Populated by `getattr` for renderable
    /// files (read-only mode, not side-effecting); consumed by `read`
    /// so the size we just reported matches the bytes returned. See
    /// [`MountRenderCache`] for why this is independent of the VFS
    /// `PathCache`.
    render_cache: Arc<MountRenderCache>,
    /// In-flight render futures keyed by VFS path. A second `getattr`
    /// (or read) for the same path while a render is running awaits
    /// the existing future instead of starting a new one. The map
    /// entry is removed once the future resolves — subsequent
    /// requests after the cache TTL re-render normally.
    in_flight: Arc<Mutex<HashMap<VfsPath, RenderFuture>>>,
    /// Stable snapshots shared by directory GETATTR and paginated READDIR.
    directory_cache: Arc<MountDirectoryCache>,
    /// Cold list operations coalesce independently from file renders.
    directory_in_flight: Arc<Mutex<HashMap<VfsPath, InFlightDirectory>>>,
    /// Wall-clock time this adapter was built; the root directory's
    /// mtime. Stable across getattrs — a per-stat `SystemTime::now()`
    /// would make the root look freshly modified to every freshness
    /// check (`rsync`, `find -newer`) — but saner-looking than the
    /// epoch fallback used for entries with no known artifact time.
    mounted_at: SystemTime,
    /// The last failed command write per path. A write that fails leaves the
    /// client's page dirty, and some writers (`cat`) flush it again when the
    /// file is closed; that re-send is a fresh WRITE, not a retransmission, so
    /// the replay cache in the NFS layer does not cover it. Answering it from
    /// here keeps one refused command from running twice.
    failed_writes: Arc<Mutex<LruCache<VfsPath, FailedWrite>>>,
    /// Bounds how many writes may wait for the owner at once.
    owner_waiters: Arc<tokio::sync::Semaphore>,
    /// Paths opened via NFS `CREATE` that have not yet been written to the
    /// VFS. Validating handlers (e.g. addressbook aliases, JSON Petal records)
    /// reject a zero-byte create write, so `create` defers the VFS write until
    /// the first real `WRITE` (or flush). While pending, `getattr`/`setattr`
    /// and `read` on the created handle treat it as a size-0 writable file
    /// instead of hitting `vfs.read` (which returns `NotFound` before bytes
    /// arrive). Cleared on flush or `close`.
    pending_creates: Arc<Mutex<HashSet<VfsPath>>>,
}

/// A command write that the handler refused, kept for
/// [`FAILED_WRITE_REPLAY_WINDOW`].
struct FailedWrite {
    /// Hash of the exact bytes that failed. Only an identical body is a
    /// re-send; different bytes are a different command.
    payload: u64,
    at: Instant,
    error: FsError,
}

impl BloomFs {
    pub fn new(vfs: Vfs) -> Self {
        Self {
            vfs,
            write_buffers: Arc::new(Mutex::new(HashMap::new())),
            render_cache: Arc::new(MountRenderCache::new(RENDER_CACHE_CAPACITY)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            directory_cache: Arc::new(MountDirectoryCache::new(DIRECTORY_CACHE_CAPACITY)),
            directory_in_flight: Arc::new(Mutex::new(HashMap::new())),
            mounted_at: SystemTime::now(),
            failed_writes: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(FAILED_WRITE_CAPACITY).expect("capacity > 0"),
            ))),
            owner_waiters: Arc::new(tokio::sync::Semaphore::new(OWNER_WAITERS)),
            pending_creates: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Hash of a payload, for recognising a re-send of the same body.
    fn payload_digest(payload: &[u8]) -> u64 {
        use std::hash::{Hash as _, Hasher as _};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        payload.hash(&mut hasher);
        hasher.finish()
    }

    /// If `payload` is the same body that just failed for `path`, return that
    /// error without dispatching. Consumes the record, so only the first
    /// repeat is answered this way.
    fn replay_failed_write(&self, path: &VfsPath, payload: &[u8]) -> Option<FsError> {
        let digest = Self::payload_digest(payload);
        let mut failed = self.failed_writes.lock();
        let fresh = failed.peek(path).is_some_and(|recorded| {
            recorded.payload == digest && recorded.at.elapsed() < FAILED_WRITE_REPLAY_WINDOW
        });
        if !fresh {
            // Any other body for this path supersedes the record.
            failed.pop(path);
            return None;
        }
        failed.pop(path).map(|recorded| recorded.error)
    }

    fn record_failed_write(&self, path: &VfsPath, payload: &[u8], error: FsError) {
        self.failed_writes.lock().put(
            path.clone(),
            FailedWrite {
                payload: Self::payload_digest(payload),
                at: Instant::now(),
                error,
            },
        );
    }

    /// Decompose a handle into the [`VfsPath`] it represents.
    fn path_of(handle: &BloomHandle) -> VfsPath {
        match handle {
            BloomHandle::Root => VfsPath::root(),
            BloomHandle::Path { path, .. } => path.clone(),
        }
    }

    async fn load_directory_snapshot(
        &self,
        dir_path: &VfsPath,
        revalidate: bool,
    ) -> FsResult<Arc<DirectorySnapshot>> {
        let fill = if revalidate {
            DirectoryFill::Revalidation
        } else {
            DirectoryFill::Readdir
        };
        if let Some(snapshot) = self.directory_cache.get(dir_path)
            && (!revalidate || !self.directory_cache.needs_revalidation(dir_path))
        {
            return Ok(snapshot);
        }

        let future = {
            let mut in_flight = self.directory_in_flight.lock();
            if let Some(existing) = in_flight.get(dir_path) {
                trace!(path = %dir_path, "mount.directory_list.coalesced");
                existing.future.clone()
            } else if let Some(snapshot) = self.directory_cache.get(dir_path)
                && (!revalidate || !self.directory_cache.needs_revalidation(dir_path))
            {
                // A load may have completed between the first cache probe and
                // acquiring the in-flight lock.
                return Ok(snapshot);
            } else {
                let generation = self.directory_cache.generation();
                self.directory_cache.metadata(dir_path);
                let vfs = self.vfs.clone();
                let path = dir_path.clone();
                let cleanup_path = path.clone();
                let cache = self.directory_cache.clone();
                let in_flight_map = self.directory_in_flight.clone();
                let future = async move {
                    let result =
                        tokio::time::timeout(DIRECTORY_LIST_TIMEOUT, vfs.list(&path)).await;
                    let result = match result {
                        Ok(Ok(entries)) => Ok(cache.put_listing_if_generation(
                            path.clone(),
                            Arc::from(entries),
                            generation,
                            fill,
                        )),
                        Ok(Err(error)) => Err(map_err(error)),
                        Err(_) => {
                            warn!(path = %path, "mount.directory_list.timed_out");
                            Err(FsError::Io)
                        }
                    };
                    let mut in_flight = in_flight_map.lock();
                    if in_flight
                        .get(&cleanup_path)
                        .is_some_and(|entry| entry.generation == generation)
                    {
                        in_flight.remove(&cleanup_path);
                    }
                    result
                }
                .boxed()
                .shared();
                in_flight.insert(
                    dir_path.clone(),
                    InFlightDirectory {
                        generation,
                        future: future.clone(),
                    },
                );
                future
            }
        };
        future.await
    }

    async fn directory_snapshot(&self, dir_path: &VfsPath) -> FsResult<Arc<DirectorySnapshot>> {
        self.load_directory_snapshot(dir_path, false).await
    }

    async fn dir_change(&self, dir_path: &VfsPath) -> FsResult<u64> {
        let metadata = self.directory_cache.metadata(dir_path);
        if !self.directory_cache.needs_revalidation(dir_path) {
            return Ok(metadata.0);
        }

        Ok(self.load_directory_snapshot(dir_path, true).await?.change)
    }

    fn parent_path(path: &VfsPath) -> Option<VfsPath> {
        if path.is_root() {
            return None;
        }
        let mut parent = VfsPath::root();
        for segment in &path.segments()[..path.segments().len() - 1] {
            parent = parent.join(segment);
        }
        Some(parent)
    }

    fn invalidate_after_write(&self, path: &VfsPath) {
        self.pending_creates.lock().remove(path);
        self.render_cache.invalidate(path);
        self.directory_cache.invalidate(path);
        self.directory_in_flight.lock().remove(path);
        if let Some(parent) = Self::parent_path(path) {
            self.directory_cache.invalidate(&parent);
            self.directory_in_flight.lock().remove(&parent);
        }
    }

    /// Take a buffer's contents out, leaving the slot empty. Returns
    /// `Some(bytes)` only if the buffer was contiguous — partial
    /// buffers stay parked so a follow-up WRITE can fill the gap.
    fn take_complete_buffer(&self, path: &VfsPath) -> Option<Vec<u8>> {
        let mut map = self.write_buffers.lock();
        match map.get(path) {
            Some(buf) if buf.is_complete() => {
                let buf = map.remove(path).expect("just observed");
                Some(buf.bytes)
            }
            _ => None,
        }
    }

    /// Write through the layer `bloom vfs` and MCP use, so a repeated confirm
    /// waits for the owner here too. A waiting write holds one of the
    /// connection's request slots (64 by default), so only
    /// [`OWNER_WAITERS`] may wait at once; any further one is answered at
    /// once, as every one was before. Only a write that can wait takes one.
    /// NFS does not say when a caller gave up, so a wait runs to its end: an
    /// approval given within it sends even if the caller has gone.
    async fn write_for_owner(&self, path: &VfsPath, bytes: &[u8]) -> FsResult<()> {
        // A command the mount dispatches off the request path (a policy
        // write) is never waited for here; its status file reports it.
        let permit = (bloom_vfs::owner_wait::may_wait(path)
            && !self.vfs.is_async_write_command(path))
        .then(|| self.owner_waiters.clone().try_acquire_owned().ok())
        .flatten();
        let wait = if permit.is_some() {
            OWNER_WAIT
        } else {
            Duration::ZERO
        };
        match bloom_vfs::owner_wait::write(&self.vfs, path, bytes, wait, &|| false, false).await {
            Ok(_) => Ok(()),
            Err(WriteError::Handler(error)) => Err(map_err(error)),
            // The link is in the entry's `plan.md`; a mount returns a code.
            Err(WriteError::Approval(_)) => Err(FsError::AccessDenied),
        }
    }

    /// Flush any buffered writes for `path` through to the VFS. No-op
    /// if the buffer is empty or non-contiguous; incomplete buffers can
    /// only be completed by a follow-up WRITE or discarded by
    /// `drop_stale_buffer` on a later read of the same path.
    async fn flush_path(&self, path: &VfsPath) -> FsResult<()> {
        if let Some(bytes) = self.take_complete_buffer(path) {
            if mount_write_path_uses_wallet_signer(path) {
                return Err(FsError::PermissionDenied);
            }
            trace!(path = %path.to_string_path(), bytes = bytes.len(), "mount.adapter.flush");
            self.write_for_owner(path, &bytes).await?;
            // The rendered view is now stale; drop it so the next read re-renders.
            self.invalidate_after_write(path);
        } else {
            trace!(path = %path.to_string_path(), "mount.adapter.flush.nothing_to_flush");
        }
        Ok(())
    }

    /// Discard any buffer for `path` whose last write is older than
    /// `WRITE_IDLE_FLUSH`. Used by the read path so an abandoned
    /// partial write doesn't shadow committed state forever.
    fn drop_stale_buffer(&self, path: &VfsPath) -> Option<Vec<u8>> {
        let mut map = self.write_buffers.lock();
        let stale = map
            .get(path)
            .map(|b| b.is_complete() || b.last_write.elapsed() > WRITE_IDLE_FLUSH)
            .unwrap_or(false);
        if stale {
            map.remove(path).map(|b| b.bytes)
        } else {
            None
        }
    }

    /// Whether it is safe to render `path` at GETATTR time so we can
    /// return the real `st_size`.
    ///
    /// Gate: `is_read_side_effecting`. Defaults false; handlers
    /// override and return true for paths whose read triggers signing,
    /// broadcast, or other externally-visible action (canonical case:
    /// `wallets/<w>/sign/*`). Stat'ing those must not fire the side
    /// effect, so we report `size = 0` for them. A write sink whose read
    /// only explains it (`is_write_sink`) also reports `size = 0`: an
    /// append writes at the file size, and an incomplete synchronous
    /// write is refused.
    ///
    /// Mode bits are *not* a useful gate here. Many writable files
    /// (mode 0o644) are also legitimately readable — addressbook
    /// aliases resolve to an address, `policy.json` reads back the
    /// committed config, etc. A pure write-only sink (e.g.
    /// `outbox/pending/<id>/confirm`) returns a NotAFile-style error
    /// from `read`; that flows through `render_with_dedup` and falls
    /// out as `size = 0` at the failure branch in [`Self::getattr`],
    /// which is exactly what we want for sinks. Conversely, if we
    /// gated on `mode & 0o200` here, any rw file with real content
    /// would report `size = 0` and `cat` would short-circuit on the
    /// stat result.
    fn should_render_for_attrs(&self, path: &VfsPath, e: &Entry) -> bool {
        if e.kind != EntryKind::File {
            return false;
        }
        !self.vfs.is_read_side_effecting(path) && !self.vfs.is_write_sink(path)
    }

    /// Render `path` with in-flight dedup and a hard timeout. Reuses
    /// an existing render future for the same path if one is already
    /// running.
    async fn render_with_dedup(&self, path: &VfsPath) -> Result<RenderedFile, RenderError> {
        let fut: RenderFuture = {
            let mut map = self.in_flight.lock();
            if let Some(existing) = map.get(path) {
                existing.clone()
            } else {
                let vfs = self.vfs.clone();
                let path_owned = path.clone();
                let in_flight = self.in_flight.clone();
                let path_for_cleanup = path.clone();
                let render = async move {
                    // Refresh metadata inside the same coalesced operation as
                    // the render. NFS handles outlive lookup-time metadata;
                    // mutable projections must not pair new bytes with the
                    // stale mtime retained by the handle.
                    let rendered = match vfs.lookup(&path_owned).await {
                        Ok(entry) => {
                            let result =
                                tokio::time::timeout(RENDER_TIMEOUT, vfs.read(&path_owned)).await;
                            match result {
                                Ok(Ok(b)) => Ok(RenderedFile {
                                    entry,
                                    bytes: Bytes::from(b),
                                }),
                                Ok(Err(e)) => Err(RenderError::Read {
                                    entry,
                                    error: map_err(e),
                                }),
                                Err(_) => Err(RenderError::Read {
                                    entry,
                                    error: FsError::Io,
                                }),
                            }
                        }
                        Err(error) => Err(RenderError::Lookup(map_err(error))),
                    };
                    // Remove ourselves from the in-flight map so the
                    // next request after this resolves can start a
                    // fresh render. Entry under the same key may have
                    // been replaced if a different generation is
                    // running — only remove if it's still ours.
                    in_flight.lock().remove(&path_for_cleanup);
                    rendered
                }
                .boxed()
                .shared();
                map.insert(path.clone(), render.clone());
                render
            }
        };
        match fut.await {
            Ok(rendered) => Ok(rendered),
            Err(error) => {
                debug!(path = %path.to_string_path(), ?error, "mount.adapter.render_failed");
                Err(error)
            }
        }
    }
}

#[async_trait]
impl FileSystem for BloomFs {
    type Handle = BloomHandle;

    fn root(&self) -> BloomHandle {
        BloomHandle::Root
    }

    async fn statfs(&self, _ctx: &RequestContext) -> FsResult<FsStats> {
        Ok(FsStats::default())
    }

    async fn getattr(&self, _ctx: &RequestContext, handle: &BloomHandle) -> FsResult<Attrs> {
        match handle {
            BloomHandle::Root => {
                let mut a = stable_attrs(ObjectType::Directory, fileid_for(&VfsPath::root()));
                a.mode = 0o755;
                let ts = system_time_to_ts(self.mounted_at);
                a.mtime = ts;
                a.atime = ts;
                a.ctime = ts;
                a.change = self.dir_change(&VfsPath::root()).await?;
                Ok(a)
            }
            BloomHandle::Path { entry: e, path } => {
                if self.pending_creates.lock().contains(path) {
                    return Ok(entry_to_attrs(path, e, 0));
                }
                // For renderable read-only files, materialise the body
                // so we can return an accurate `st_size`. The bytes
                // are stashed in the mount-side cache so the imminent
                // READ serves the same body and `eof` lines up. Files
                // that are write-only or side-effecting fall through
                // with `size = 0` and never trigger a render here —
                // critical to avoid a `stat` triggering a sign or
                // broadcast.
                let mut attrs_entry = e.clone();
                let size = if self.should_render_for_attrs(path, e) {
                    match self.render_cache.get(path) {
                        Some(MountRenderResult::Bytes(rendered)) => {
                            attrs_entry = rendered.entry;
                            rendered.bytes.len() as u64
                        }
                        Some(MountRenderResult::Error(FsError::IsDirectory)) => e.size,
                        Some(MountRenderResult::Error(error)) => return Err(error),
                        None => match self.render_with_dedup(path).await {
                            Ok(rendered) => {
                                let len = rendered.bytes.len() as u64;
                                attrs_entry = rendered.entry.clone();
                                self.render_cache.put(path, rendered, RENDER_CACHE_TTL);
                                len
                            }
                            Err(render_error) => match render_error {
                                RenderError::Read {
                                    error: FsError::IsDirectory,
                                    ..
                                }
                                | RenderError::Lookup(FsError::IsDirectory) => {
                                    // Lookup already proved this is a file. Bloom's
                                    // existing NotAFile -> IsDirectory mapping
                                    // therefore identifies a deliberate unreadable
                                    // command sink rather than a failed data read.
                                    self.render_cache.put_error(
                                        path,
                                        FsError::IsDirectory,
                                        RENDER_CACHE_TTL,
                                    );
                                    debug!(path = %path, "mount.adapter.getattr.unreadable_file_sink");
                                    e.size
                                }
                                RenderError::Read {
                                    entry: fresh_entry,
                                    error: FsError::NotFound,
                                } if fresh_entry.mode & 0o200 != 0 => {
                                    // A writable file whose fresh LOOKUP still
                                    // succeeds but whose record does not exist
                                    // yet, e.g. a Petal record whose
                                    // parameterized route LOOKUP matches before
                                    // the first WRITE. Report the entry's size
                                    // only for read-time NotFound (not when
                                    // LOOKUP itself failed after deletion) and
                                    // leave the error uncached so READ still
                                    // surfaces it.
                                    debug!(path = %path, "mount.adapter.getattr.writable_render_not_found");
                                    attrs_entry = fresh_entry.clone();
                                    fresh_entry.size
                                }
                                other => {
                                    let error = other.fs_error();
                                    if e.size > 0 && matches!(error, FsError::Io) {
                                        // The handler supplied a trustworthy local
                                        // size hint. Keep filesystem metadata
                                        // usable when rendering dynamic content
                                        // fails, and leave the error uncached so
                                        // an explicit READ can retry the backend.
                                        warn!(path = %path, ?error, "mount.adapter.getattr.using_size_hint_after_render_failure");
                                        e.size
                                    } else {
                                        self.render_cache.put_error(path, error, RENDER_CACHE_TTL);
                                        warn!(path = %path, ?error, "mount.adapter.getattr.render_failed");
                                        return Err(error);
                                    }
                                }
                            },
                        },
                    }
                } else {
                    0
                };

                let mut attrs = entry_to_attrs(path, &attrs_entry, size);
                if attrs_entry.kind == EntryKind::Dir {
                    attrs.change = self.dir_change(path).await?;
                }
                Ok(attrs)
            }
        }
    }

    async fn access(
        &self,
        _ctx: &RequestContext,
        handle: &BloomHandle,
        requested: AccessMask,
    ) -> FsResult<AccessMask> {
        // Per the v1 spec, the great majority of the tree is read-only
        // (chains/*, status/*, tools/* outputs, prices/*, docs/*, audit
        // views, wallet metadata, watch outputs). Those entries report
        // mode 0o444 from the VFS; only a small handful of injection
        // points (wallets/new, sign/*, outbox writes, watch/new, defi
        // intents new+confirm, policy.json) report 0o644. Reflect that
        // here so clients see a faithful permission view in `stat` /
        // `access(2)` rather than discovering write rejection only at
        // write-time.
        let mode = match handle {
            BloomHandle::Root => 0o755,
            BloomHandle::Path { entry, .. } => entry.mode,
        };
        let mut granted = requested;
        // Owner-write bit absent => mask off MODIFY/EXTEND/DELETE.
        if mode & 0o200 == 0 {
            let write_bits = AccessMask::MODIFY | AccessMask::EXTEND | AccessMask::DELETE;
            granted = AccessMask(granted.bits() & !write_bits.bits());
        }
        Ok(granted)
    }

    async fn lookup(
        &self,
        _ctx: &RequestContext,
        parent: &BloomHandle,
        name: &str,
    ) -> FsResult<BloomHandle> {
        // Reject names that would corrupt the VFS path.
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(FsError::InvalidInput);
        }
        // The kernel splits paths on `/` only and hands us each
        // component verbatim. Users embed special bytes (space, `?`,
        // `#`, even `/`) using percent-escapes, so decode here — this
        // is the single chokepoint where kernel-supplied bytes become
        // a VFS path segment. See `bloom_vfs::percent_decode_segment`.
        let decoded = percent_decode_segment(name).map_err(|e| {
            debug!(name = %name, error = %e, "mount.adapter.lookup.bad_percent_escape");
            FsError::InvalidInput
        })?;
        let parent_path = Self::path_of(parent);
        let child = parent_path.join(&decoded);
        let e = match self.vfs.lookup(&child).await {
            // A receipt that is due is waited for, which holds a request
            // slot: past [`OWNER_WAITERS`] such waits it is answered at once.
            Err(absent)
                if bloom_vfs::owner_wait::receipt_is_due(&self.vfs, &child, &absent).await =>
            {
                match self.owner_waiters.clone().try_acquire_owned() {
                    Ok(_permit) => {
                        bloom_vfs::owner_wait::await_receipt(&self.vfs, &child, absent).await
                    }
                    Err(_) => Err(absent),
                }
            }
            found => found,
        }
        .map_err(map_err)?;
        Ok(BloomHandle::Path {
            entry: e,
            path: child,
        })
    }

    async fn parent(
        &self,
        _ctx: &RequestContext,
        dir: &BloomHandle,
    ) -> FsResult<Option<BloomHandle>> {
        match dir {
            BloomHandle::Root => Ok(None),
            BloomHandle::Path { path, .. } => {
                let segs = path.segments();
                if segs.len() <= 1 {
                    Ok(Some(BloomHandle::Root))
                } else {
                    let parent = Self::parent_path(path).expect("non-root path has a parent");
                    let name = parent
                        .segments()
                        .last()
                        .expect("non-root parent has a final segment");
                    Ok(Some(BloomHandle::Path {
                        entry: Entry::dir(name),
                        path: parent,
                    }))
                }
            }
        }
    }

    async fn readdir(
        &self,
        _ctx: &RequestContext,
        dir: &BloomHandle,
        cookie: u64,
        max_entries: u32,
        with_attrs: bool,
    ) -> FsResult<DirPage<BloomHandle>> {
        let dir_path = Self::path_of(dir);
        let snapshot = self.directory_snapshot(&dir_path).await?;
        let entries = &snapshot.entries;

        // Pagination: cookie 0 means "from the start". We hand out
        // dense cookies starting at 3 because 0/1/2 are reserved by
        // the NFSv4 spec for `.` / `..` semantics.
        let start = if cookie == 0 {
            0
        } else {
            cookie.saturating_sub(2) as usize
        };
        let limit = if max_entries == 0 {
            usize::MAX
        } else {
            max_entries as usize
        };
        let total = entries.len();
        let mut out = Vec::new();
        for (idx, e) in entries.iter().skip(start).take(limit).enumerate() {
            let child_path = dir_path.join(&e.name);
            let handle = BloomHandle::Path {
                entry: e.clone(),
                path: child_path.clone(),
            };
            let attrs = if with_attrs {
                // READDIRPLUS does not eagerly render every child —
                // that would make `ls -l` of a heavy directory cost
                // a full pipeline run per leaf. Instead we use:
                //   - the entry's own `size` if the handler set one
                //     (cheap-to-compute paths like static docs),
                //   - the render-cache's bytes if a recent `getattr`
                //     populated it for this child (so `ls -l` after
                //     `cat` shows real size),
                //   - 0 otherwise.
                // The kernel mounts use `actimeo=0` (Linux) /
                // equivalent (other) so this size is not trusted
                // past the immediate listing display; the next read
                // re-issues GETATTR and gets a real size.
                let size = if e.kind == EntryKind::File {
                    match self.render_cache.get(&child_path) {
                        Some(MountRenderResult::Bytes(rendered)) => rendered.bytes.len() as u64,
                        Some(MountRenderResult::Error(_)) | None => e.size,
                    }
                } else {
                    e.size
                };
                let mut a = entry_to_attrs(&child_path, e, size);
                if e.kind == EntryKind::Dir {
                    // Never run a child list merely to build parent
                    // READDIRPLUS attrs. Reuse a known change when available;
                    // the child's own GETATTR loads it when traversed.
                    if let Some(change) = self.directory_cache.cached_change(&child_path) {
                        a.change = change;
                    }
                }
                Some(a)
            } else {
                None
            };
            out.push(DirEntry {
                name: listed_name(&e.name),
                handle,
                cookie: (start + idx + 3) as u64,
                attrs,
            });
        }
        let eof = start + out.len() >= total;
        Ok(DirPage { entries: out, eof })
    }

    async fn read(
        &self,
        _ctx: &RequestContext,
        handle: &BloomHandle,
        offset: u64,
        count: u32,
    ) -> FsResult<ReadResult> {
        let path = match handle {
            BloomHandle::Root => return Err(FsError::IsDirectory),
            BloomHandle::Path { path, .. } => path.clone(),
        };
        // If the client has buffered writes that complete a contiguous
        // file, flush them now so the read sees the latest state. We
        // also opportunistically drop stale partial buffers so an
        // orphaned WRITE doesn't pin memory across reads.
        self.flush_path(&path).await?;
        let _ = self.drop_stale_buffer(&path);

        if self.pending_creates.lock().contains(&path) {
            return Ok(ReadResult {
                data: Bytes::new(),
                eof: true,
            });
        }

        // Fast path: GETATTR usually runs immediately before READ
        // (especially with `noac`/`actimeo=0`) and stashes the
        // rendered body. Reading from that cache guarantees the size
        // we returned in GETATTR matches what READ delivers, so `eof`
        // is correct and tooling never sees NUL padding past EOF.
        let data: Bytes = if let Some(cached) = self.render_cache.get(&path) {
            match cached {
                MountRenderResult::Bytes(rendered) => rendered.bytes,
                MountRenderResult::Error(error) => return Err(error),
            }
        } else {
            // Cache miss — go straight to the VFS. This covers reads
            // without a preceding GETATTR (e.g. some kernel paths
            // that trust READDIRPLUS attrs) and reads that arrive
            // after the render TTL elapsed. We do not populate the
            // cache here on purpose: only GETATTR-driven renders
            // know they will be paired with a READ that needs
            // matching size, so they own the cache.
            Bytes::from(self.vfs.read(&path).await.map_err(map_err)?)
        };

        let off = usize::try_from(offset).map_err(|_| FsError::FileTooLarge)?;
        if off >= data.len() {
            return Ok(ReadResult {
                data: Bytes::new(),
                eof: true,
            });
        }
        let end = off.saturating_add(count as usize).min(data.len());
        let chunk = data.slice(off..end);
        Ok(ReadResult {
            data: chunk,
            eof: end == data.len(),
        })
    }

    async fn write(
        &self,
        _ctx: &RequestContext,
        handle: &BloomHandle,
        offset: u64,
        data: Bytes,
        requested: WriteStability,
    ) -> FsResult<WriteResult> {
        let path = match handle {
            BloomHandle::Root => return Err(FsError::IsDirectory),
            BloomHandle::Path { path, .. } => path.clone(),
        };
        let len = data.len();
        if len == 0 {
            // Zero-byte writes don't carry data and never complete a
            // buffer; treat them as no-ops at this layer. They can
            // still be useful for `create` (handled separately) and
            // for kernels that use them as truncate hints (we ignore
            // truncate-via-write and rely on `setattr` for size).
            return Ok(WriteResult {
                written: 0,
                stability: requested,
            });
        }

        // Buffer the chunk. We lock long enough to apply the chunk and
        // observe whether the buffer is now complete; the actual VFS
        // write happens outside the lock so a slow handler can't stall
        // concurrent writers to other paths.
        //
        // We must honour the kernel's requested stability: the embednfs
        // server enforces `actual >= requested` and returns SERVERFAULT
        // (kernel surfaces this as EREMOTEIO) on mismatch. Linux's NFSv4
        // client routinely upgrades small writes to DATA_SYNC/FILE_SYNC
        // (e.g. when `wsize` covers the whole body) so we cannot blindly
        // advertise UNSTABLE for every reply.
        //
        // Strategy:
        // - Flush eagerly when the request is sync-stable, the buffer is
        //   contiguous, and this WRITE did not fill the client's transfer
        //   buffer. A full-length WRITE means the payload probably continues,
        //   and a contiguous prefix is indistinguishable from a whole body —
        //   dispatching it would run a truncated command and then fail the
        //   rest of it, so it waits for the short final chunk (or CLOSE).
        //   For a narrowly-classified asynchronous command sink,
        //   accept a complete offset-zero write and dispatch it away from the
        //   NFS request path. Stability for these virtual files means Bloom
        //   accepted the command; completion is represented by the command's
        //   durable status/challenge/receipt projection. NFS WRITE does not
        //   otherwise carry an EOF/final-chunk marker, so ordinary offset-zero
        //   prefixes wait for COMMIT even when they fit in one RPC.
        // - DATA_SYNC / FILE_SYNC requested but buffer is incomplete
        //   (mid-stream chunk): reject explicitly. Returning a weaker
        //   stability than requested violates embednfs' contract and
        //   surfaces as SERVERFAULT/EREMOTEIO.
        // - UNSTABLE requested: buffer and reply UNSTABLE; a later
        //   COMMIT or read will trigger `flush_path`.
        let async_command = self.vfs.is_async_write_command(&path);
        // A WRITE that fills the transfer buffer is probably one chunk of a
        // longer payload; hold it, whatever stability was asked for.
        let may_continue = len >= MAX_WRITE_CHUNK_BYTES;
        let (complete_payload, held, accepted) = {
            let mut map = self.write_buffers.lock();
            let buf = map.entry(path.clone()).or_insert_with(WriteBuffer::new);
            // FBIG check before mutating: fail fast so the client gets
            // a clean error rather than silently truncated input.
            let proposed_received = buf.received.saturating_add(len);
            if proposed_received > MAX_WRITE_BUFFER_BYTES {
                map.remove(&path);
                return Err(FsError::FileTooLarge);
            }
            buf.apply(offset, &data)?;
            let complete = buf.is_complete();
            let payload = if !may_continue
                && (buf.should_flush_after_write(requested)
                    || (offset == 0 && async_command && complete))
            {
                Some(map.remove(&path).expect("just observed").bytes)
            } else {
                None
            };
            (payload, may_continue && complete, len)
        };

        if complete_payload.is_none()
            && !held
            && matches!(
                requested,
                WriteStability::DataSync | WriteStability::FileSync
            )
        {
            self.write_buffers.lock().remove(&path);
            return Err(FsError::Unsupported);
        }

        let actual_stability = if complete_payload.is_some() || held {
            // A normal write is persisted below before this result returns. An
            // asynchronous command is accepted for dispatch; its virtual file
            // never represents persisted content, and its outcome is projected
            // separately by the command handler. A held chunk is answered at
            // the stability asked for because embednfs rejects a downgrade;
            // the payload it belongs to is dispatched by its final chunk, or
            // by CLOSE if the client sends no shorter one.
            requested
        } else {
            // Still buffering: only safe to advertise UNSTABLE so the
            // kernel sends a follow-up COMMIT.
            WriteStability::Unstable
        };

        if let Some(payload) = complete_payload {
            if mount_write_path_uses_wallet_signer(&path) {
                return Err(FsError::PermissionDenied);
            }
            if let Some(error) = self.replay_failed_write(&path, &payload) {
                debug!(
                    path = %path.to_string_path(),
                    bytes = payload.len(),
                    "mount.adapter.write.replayed_failure"
                );
                return Err(error);
            }
            if async_command {
                let vfs = self.vfs.clone();
                let command_path = path.clone();
                let runtime = tokio::runtime::Handle::current();
                tokio::task::spawn_blocking(move || {
                    if let Err(error) = runtime.block_on(vfs.write(&command_path, &payload)) {
                        warn!(
                            path = %command_path.to_string_path(),
                            error = %error,
                            "mount.adapter.async_command_outcome_deferred"
                        );
                    }
                });
                // The command owns its durable status/challenge/receipt
                // projection. Invalidate speculative mount views immediately;
                // subsequent reads will either observe the old status briefly
                // or the command's published outcome.
                self.invalidate_after_write(&path);
            } else {
                match self.write_for_owner(&path, &payload).await {
                    Ok(()) => {
                        // Persisted new bytes — invalidate stale rendered views.
                        self.invalidate_after_write(&path);
                    }
                    Err(error) => {
                        self.record_failed_write(&path, &payload, error);
                        return Err(error);
                    }
                }
            }
        }

        Ok(WriteResult {
            written: u32::try_from(accepted).unwrap_or(u32::MAX),
            stability: actual_stability,
        })
    }

    async fn create(
        &self,
        _ctx: &RequestContext,
        parent: &BloomHandle,
        name: &str,
        req: CreateRequest,
    ) -> FsResult<CreateResult<BloomHandle>> {
        // Directory creation is not supported in v1 — the VFS structure is
        // fixed. For files, defer the VFS write until the first real WRITE
        // (or flush/close): validating handlers (addressbook aliases, JSON
        // Petal records) reject an empty zero-byte body.
        if matches!(req.kind, CreateKind::Directory) {
            return Err(FsError::Unsupported);
        }
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(FsError::InvalidInput);
        }
        if let BloomHandle::Path { entry, .. } = parent
            && entry.kind != EntryKind::Dir
        {
            return Err(FsError::NotDirectory);
        }
        // Same chokepoint as `lookup`: percent-decode the kernel-
        // supplied component before it becomes a VFS path segment.
        let decoded = percent_decode_segment(name).map_err(|e| {
            debug!(name = %name, error = %e, "mount.adapter.create.bad_percent_escape");
            FsError::InvalidInput
        })?;
        let parent_path = Self::path_of(parent);
        if parent_path.is_root() {
            return Err(FsError::PermissionDenied);
        }
        let child = parent_path.join(&decoded);
        if mount_write_path_uses_wallet_signer(&child) {
            return Err(FsError::PermissionDenied);
        }
        self.vfs.prepare_write_open(&child).await.map_err(map_err)?;
        self.render_cache.invalidate(&child);
        self.pending_creates.lock().insert(child.clone());
        let entry = Entry::writable_file(&decoded);
        let attrs = entry_to_attrs(&child, &entry, 0);
        let handle = BloomHandle::Path { entry, path: child };
        Ok(CreateResult { handle, attrs })
    }

    async fn remove(
        &self,
        _ctx: &RequestContext,
        _parent: &BloomHandle,
        _name: &str,
    ) -> FsResult<()> {
        // VFS is append/overwrite only in v1.
        Err(FsError::Unsupported)
    }

    async fn rename(
        &self,
        _ctx: &RequestContext,
        _from_dir: &BloomHandle,
        _from_name: &str,
        _to_dir: &BloomHandle,
        _to_name: &str,
    ) -> FsResult<()> {
        Err(FsError::Unsupported)
    }

    async fn setattr(
        &self,
        ctx: &RequestContext,
        handle: &BloomHandle,
        _attrs: &SetAttrs,
    ) -> FsResult<Attrs> {
        // No-op: refresh attrs from the VFS and return them.
        self.getattr(ctx, handle).await
    }

    fn commit_support(&self) -> Option<&dyn CommitSupport<BloomHandle>> {
        // Surface ourselves as the commit handler so the kernel's
        // post-write COMMIT op routes back into [`BloomFs::commit`] and
        // flushes the per-handle write buffer.
        Some(self)
    }

    fn open_support(&self) -> Option<&dyn OpenSupport<BloomHandle>> {
        Some(self)
    }

    fn close_support(&self) -> Option<&dyn CloseSupport<BloomHandle>> {
        // A payload whose last chunk filled the client's transfer buffer is
        // still held when the client stops writing — nothing shorter follows,
        // and a `sync` mount sends no COMMIT. CLOSE is the end-of-payload
        // signal NFS WRITE lacks.
        Some(self)
    }

    fn symlinks(&self) -> Option<&dyn Symlinks<BloomHandle>> {
        Some(self)
    }
}

#[async_trait]
impl OpenSupport<BloomHandle> for BloomFs {
    async fn open(
        &self,
        _ctx: &RequestContext,
        handle: &BloomHandle,
        request: OpenRequest,
    ) -> FsResult<()> {
        if !request.write {
            return Ok(());
        }
        let path = match handle {
            BloomHandle::Root => return Err(FsError::IsDirectory),
            BloomHandle::Path { entry, path } => {
                if entry.kind != EntryKind::File {
                    return Err(FsError::IsDirectory);
                }
                path.clone()
            }
        };
        self.vfs.prepare_write_open(&path).await.map_err(map_err)?;
        if mount_write_path_uses_wallet_signer(&path) {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }
}

#[async_trait]
impl Symlinks<BloomHandle> for BloomFs {
    async fn create_symlink(
        &self,
        _ctx: &RequestContext,
        _parent: &BloomHandle,
        _name: &str,
        _target: &str,
        _attrs: &SetAttrs,
    ) -> FsResult<CreateResult<BloomHandle>> {
        Err(FsError::Unsupported)
    }

    async fn readlink(&self, _ctx: &RequestContext, handle: &BloomHandle) -> FsResult<String> {
        let path = match handle {
            BloomHandle::Root => return Err(FsError::InvalidInput),
            BloomHandle::Path { path, .. } => path,
        };
        let entry = self.vfs.lookup(path).await.map_err(map_err)?;
        match entry.kind {
            EntryKind::Symlink => entry.link_target.ok_or(FsError::InvalidInput),
            _ => Err(FsError::InvalidInput),
        }
    }
}

#[async_trait]
impl CloseSupport<BloomHandle> for BloomFs {
    async fn close(&self, _ctx: &RequestContext, handle: &BloomHandle) -> FsResult<()> {
        let path = match handle {
            BloomHandle::Root => return Ok(()),
            BloomHandle::Path { path, .. } => path.clone(),
        };
        // Whole-file semantics, same as COMMIT: dispatch whatever complete
        // payload is still held. An incomplete buffer is left for the idle
        // reaper — a partial command must never run.
        let flushed = self.flush_path(&path).await;
        self.pending_creates.lock().remove(&path);
        // A re-flush of a refused write comes before its file is closed, so
        // the same bytes written after this are the caller's own repeat.
        self.failed_writes.lock().pop(&path);
        flushed
    }
}

#[async_trait]
impl CommitSupport<BloomHandle> for BloomFs {
    async fn commit(
        &self,
        _ctx: &RequestContext,
        handle: &BloomHandle,
        _offset: u64,
        _count: u32,
    ) -> FsResult<()> {
        // NFS COMMIT is byte-range scoped, but the bloom VFS is
        // whole-file. We treat any COMMIT against a handle as "flush
        // everything you have for this path". If the buffer is
        // incomplete (a missing prefix), we leave it in place — the
        // client will either resend the missing chunk or the idle
        // timer will reap it on the next read.
        let path = match handle {
            BloomHandle::Root => return Err(FsError::IsDirectory),
            BloomHandle::Path { path, .. } => path.clone(),
        };
        self.flush_path(&path).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use bloom_vfs::handler::{Entry, Handler, HandlerError};

    /// A refusal that names its rule is still `Operation not permitted` on a
    /// mount, as AGENTS.md says, never an I/O error.
    #[test]
    fn a_named_refusal_is_operation_not_permitted() {
        assert!(matches!(
            map_err(HandlerError::Refused("policy denied: x".into())),
            FsError::PermissionDenied
        ));
    }

    struct StaticHandler;

    #[async_trait]
    impl Handler for StaticHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            match p.first() {
                Some("hello") => Ok(Entry::file("hello")),
                Some("latest") => Ok(Entry::symlink("latest", "pending/req-1")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Ok(b"world\n".to_vec())
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![
                    Entry::file("hello"),
                    Entry::symlink("latest", "pending/req-1"),
                ])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// Test handler that records every `write` it sees and exposes a
    /// single writable file `inbox`. Used to verify the adapter's
    /// per-handle write buffering coalesces multi-block writes into
    /// exactly one `vfs.write` call.
    #[derive(Default)]
    struct RecordingHandler {
        writes: parking_lot::Mutex<Vec<Vec<u8>>>,
    }

    impl RecordingHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn write_count(&self) -> usize {
            self.writes.lock().len()
        }

        fn last_write(&self) -> Option<Vec<u8>> {
            self.writes.lock().last().cloned()
        }
    }

    /// Models a handler that stages a side effect, such as writing an
    /// approval_challenge.json, before denying the attempted write.
    #[derive(Default)]
    struct ChallengeStagingHandler {
        staged: parking_lot::Mutex<Vec<Vec<u8>>>,
    }

    impl ChallengeStagingHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn staged_count(&self) -> usize {
            self.staged.lock().len()
        }
    }

    #[async_trait]
    impl Handler for ChallengeStagingHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            match p.first() {
                Some("challenge") => Ok(Entry::writable_file("challenge")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }

        async fn write(&self, p: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            match p.first() {
                Some("challenge") => {
                    self.staged.lock().push(data.to_vec());
                    Err(HandlerError::PermissionDenied)
                }
                _ => Err(HandlerError::PermissionDenied),
            }
        }

        async fn prepare_write_open(&self, p: &VfsPath) -> Result<(), HandlerError> {
            match p.first() {
                Some("challenge") => {
                    self.staged.lock().push(Vec::new());
                    Err(HandlerError::PermissionDenied)
                }
                _ => Ok(()),
            }
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::writable_file("challenge")])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    struct MutableFileState {
        bytes: Vec<u8>,
        modified: SystemTime,
    }

    struct MutableFileHandler {
        state: parking_lot::Mutex<MutableFileState>,
        file_lookups: std::sync::atomic::AtomicU32,
    }

    impl MutableFileHandler {
        fn new(bytes: &[u8], modified: SystemTime) -> Arc<Self> {
            Arc::new(Self {
                state: parking_lot::Mutex::new(MutableFileState {
                    bytes: bytes.to_vec(),
                    modified,
                }),
                file_lookups: std::sync::atomic::AtomicU32::new(0),
            })
        }

        fn replace(&self, bytes: &[u8], modified: SystemTime) {
            *self.state.lock() = MutableFileState {
                bytes: bytes.to_vec(),
                modified,
            };
        }

        fn file_lookup_count(&self) -> u32 {
            self.file_lookups.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Handler for MutableFileHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            if p.first() != Some("request.json") {
                return Err(HandlerError::NotFound(p.to_string_path()));
            }
            self.file_lookups.fetch_add(1, Ordering::SeqCst);
            let state = self.state.lock();
            Ok(Entry::file("request.json")
                .with_size(state.bytes.len() as u64)
                .with_modified(state.modified))
        }

        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if p.first() == Some("request.json") {
                Ok(self.state.lock().bytes.clone())
            } else {
                Err(HandlerError::NotAFile(p.to_string_path()))
            }
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                let state = self.state.lock();
                Ok(vec![
                    Entry::file("request.json")
                        .with_size(state.bytes.len() as u64)
                        .with_modified(state.modified),
                ])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    #[async_trait]
    impl Handler for RecordingHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            match p.first() {
                Some("inbox" | "command") => Ok(Entry::writable_file(
                    p.first().expect("matched path segment"),
                )),
                Some("readme") => Ok(Entry::file("readme")),
                Some("run") => Ok(Entry::executable_file("run")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match p.first() {
                Some("inbox") => Ok(self.writes.lock().last().cloned().unwrap_or_default()),
                Some("readme") => Ok(b"static read-only body\n".to_vec()),
                Some("run") => Ok(b"#!/bin/sh\n".to_vec()),
                _ => Err(HandlerError::NotAFile(p.to_string_path())),
            }
        }
        async fn write(&self, p: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            match p.first() {
                Some("inbox" | "command" | "mainnet") => {
                    if data == b"slow\n" {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    self.writes.lock().push(data.to_vec());
                    if data == b"deny\n" {
                        Err(HandlerError::PermissionDenied)
                    } else {
                        Ok(())
                    }
                }
                _ => Err(HandlerError::PermissionDenied),
            }
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![
                    Entry::writable_file("inbox"),
                    Entry::writable_file("command"),
                    Entry::file("readme"),
                    Entry::executable_file("run"),
                ])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }

        fn is_async_write_command(&self, p: &VfsPath) -> bool {
            p.first() == Some("command")
        }
    }

    fn fake_ctx() -> RequestContext {
        // RequestContext is constructed by the embednfs server in real
        // use; for adapter unit tests we only ever read it via
        // `_ctx`-prefixed args, so an anonymous one is fine.
        RequestContext::anonymous()
    }

    #[tokio::test]
    async fn unstable_async_command_dispatches_without_commit() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let command = fs.lookup(&ctx, &dir, "command").await.unwrap();

        let result = fs
            .write(
                &ctx,
                &command,
                0,
                Bytes::from_static(b"post\n"),
                WriteStability::Unstable,
            )
            .await
            .unwrap();

        assert_eq!(result.stability, WriteStability::Unstable);
        tokio::time::timeout(Duration::from_secs(1), async {
            while recorder.write_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("asynchronous command dispatch completes");
        assert_eq!(recorder.last_write().as_deref(), Some(&b"post\n"[..]));
    }

    #[tokio::test]
    async fn async_command_does_not_block_a_sync_nfs_write() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let command = fs.lookup(&ctx, &dir, "command").await.unwrap();

        tokio::time::timeout(
            Duration::from_millis(50),
            fs.write(
                &ctx,
                &command,
                0,
                Bytes::from_static(b"slow\n"),
                WriteStability::FileSync,
            ),
        )
        .await
        .expect("NFS write must acknowledge before the command completes")
        .unwrap();
        assert_eq!(recorder.write_count(), 0);

        tokio::time::timeout(Duration::from_secs(1), async {
            while recorder.write_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("asynchronous command dispatch completes");
        assert_eq!(recorder.last_write().as_deref(), Some(&b"slow\n"[..]));
    }

    #[tokio::test]
    async fn unstable_async_command_defers_handler_error_to_status_projection() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let command = fs.lookup(&ctx, &dir, "command").await.unwrap();

        let result = fs
            .write(
                &ctx,
                &command,
                0,
                Bytes::from_static(b"deny\n"),
                WriteStability::Unstable,
            )
            .await
            .expect("the NFS transport must not reject a staged command");

        assert_eq!(result.stability, WriteStability::Unstable);
        tokio::time::timeout(Duration::from_secs(1), async {
            while recorder.write_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("asynchronous command dispatch completes");
        assert_eq!(recorder.last_write().as_deref(), Some(&b"deny\n"[..]));
    }

    #[tokio::test]
    async fn root_lookup_returns_directory() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(StaticHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let attrs = fs.getattr(&ctx, &BloomHandle::Root).await.unwrap();
        assert_eq!(attrs.object_type, ObjectType::Directory);
    }

    #[tokio::test]
    async fn write_open_stages_challenge_and_denies_before_write() {
        let handler = ChallengeStagingHandler::new();
        let vfs = Vfs::builder().mount("stage", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "stage").await.unwrap();
        let challenge = fs.lookup(&ctx, &dir, "challenge").await.unwrap();

        let opener = fs.open_support().expect("open support enabled");
        let err = opener
            .open(
                &ctx,
                &challenge,
                OpenRequest {
                    read: false,
                    write: true,
                },
            )
            .await
            .unwrap_err();

        assert_eq!(err, FsError::AccessDenied);
        assert_eq!(
            handler.staged_count(),
            1,
            "open should stage the approval challenge exactly once"
        );
    }

    /// One pending outbox entry: a confirm is refused until the owner's
    /// approval is active, and the challenge beside it reports that state.
    struct OwnerApproval {
        active: std::sync::atomic::AtomicBool,
        challenged: std::sync::atomic::AtomicBool,
        sent: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl Handler for OwnerApproval {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::writable_file(p.segments().last().unwrap()))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if !self.challenged.load(Ordering::SeqCst) || self.sent.load(Ordering::SeqCst) > 0 {
                return Err(HandlerError::NotFound(p.to_string_path()));
            }
            let state = if self.active.load(Ordering::SeqCst) {
                "active"
            } else {
                "awaiting_ceremony"
            };
            Ok(format!(
                r#"{{"approval_id":"a1","state":"{state}","ceremony_url":"http://localhost/c"}}"#
            )
            .into_bytes())
        }
        async fn write(&self, p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            self.challenged.store(true, Ordering::SeqCst);
            if !self.active.load(Ordering::SeqCst) {
                return Err(HandlerError::ApprovalPending(p.to_string_path()));
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A mount behaves as `bloom vfs` does: the first confirm is refused at
    /// once, and a repeat waits for the owner, then sends.
    #[tokio::test(start_paused = true)]
    async fn a_repeated_confirm_waits_for_the_owner() {
        let entry = Arc::new(OwnerApproval {
            active: false.into(),
            challenged: false.into(),
            sent: 0.into(),
        });
        let fs = BloomFs::new(Vfs::builder().mount("wallets", entry.clone()).build());
        let ctx = fake_ctx();
        let confirm = BloomHandle::Path {
            entry: Entry::writable_file("confirm"),
            path: VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap(),
        };
        let write = || {
            fs.write(
                &ctx,
                &confirm,
                0,
                Bytes::from_static(b"y"),
                WriteStability::FileSync,
            )
        };

        let started = Instant::now();
        assert_eq!(write().await.unwrap_err(), FsError::AccessDenied);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the first is answered at once"
        );

        // Past the window in which an identical re-send is a kernel re-flush.
        tokio::time::sleep(FAILED_WRITE_REPLAY_WINDOW * 2).await;
        let owner = entry.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            owner.active.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        write().await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(5));
        assert_eq!(entry.sent.load(Ordering::SeqCst), 1);
    }

    /// Closing the file ends the window in which the same bytes are taken
    /// for the kernel's re-flush: a repeat made straight after waits.
    #[tokio::test(start_paused = true)]
    async fn a_repeat_after_close_is_not_taken_for_a_reflush() {
        let entry = Arc::new(OwnerApproval {
            active: false.into(),
            challenged: false.into(),
            sent: 0.into(),
        });
        let fs = BloomFs::new(Vfs::builder().mount("wallets", entry.clone()).build());
        let ctx = fake_ctx();
        let confirm = BloomHandle::Path {
            entry: Entry::writable_file("confirm"),
            path: VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap(),
        };
        let write = || {
            fs.write(
                &ctx,
                &confirm,
                0,
                Bytes::from_static(b"y"),
                WriteStability::FileSync,
            )
        };
        assert_eq!(write().await.unwrap_err(), FsError::AccessDenied);
        let closer = fs.close_support().expect("BloomFs must advertise CLOSE");
        closer.close(&ctx, &confirm).await.unwrap();

        let owner = entry.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            owner.active.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        write().await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(5));
        assert_eq!(entry.sent.load(Ordering::SeqCst), 1);
    }

    /// Answers every lookup and write after ten seconds.
    struct Slow;

    #[async_trait]
    impl Handler for Slow {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(Entry::writable_file(p.segments().last().unwrap()))
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        }
    }

    /// Lookups and writes that cannot wait for the owner take no waiting
    /// slot, however many are in flight, so they never cost a confirm its wait.
    #[tokio::test(start_paused = true)]
    async fn ordinary_requests_take_no_waiting_slot() {
        let fs = Arc::new(BloomFs::new(
            Vfs::builder().mount("wallets", Arc::new(Slow)).build(),
        ));
        let outbox = VfsPath::parse("/wallets/w/0/chains/base/outbox").unwrap();
        let mut in_flight = Vec::new();
        for n in 0..OWNER_WAITERS + 1 {
            let (fs, dir) = (fs.clone(), outbox.clone());
            in_flight.push(tokio::spawn(async move {
                let ctx = fake_ctx();
                let parent = BloomHandle::Path {
                    entry: Entry::dir("outbox"),
                    path: dir.clone(),
                };
                let stage = BloomHandle::Path {
                    entry: Entry::writable_file("new.tx"),
                    path: dir.join("new.tx"),
                };
                let body = Bytes::from(format!("send {n} ETH to 0x01"));
                let _ = tokio::join!(
                    fs.lookup(&ctx, &parent, "plan.md"),
                    fs.write(&ctx, &stage, 0, body, WriteStability::FileSync),
                );
            }));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(fs.owner_waiters.available_permits(), OWNER_WAITERS);
        for task in in_flight {
            task.await.unwrap();
        }
    }

    /// The owner never answers: the repeat gives up after [`OWNER_WAIT`], and
    /// with every waiting slot taken a confirm is answered at once.
    #[tokio::test(start_paused = true)]
    async fn the_owner_wait_is_bounded() {
        let entry = Arc::new(OwnerApproval {
            active: false.into(),
            challenged: true.into(),
            sent: 0.into(),
        });
        let fs = BloomFs::new(Vfs::builder().mount("wallets", entry.clone()).build());
        let ctx = fake_ctx();
        let confirm = BloomHandle::Path {
            entry: Entry::writable_file("confirm"),
            path: VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap(),
        };
        let started = Instant::now();
        let refused = fs
            .write(
                &ctx,
                &confirm,
                0,
                Bytes::from_static(b"y"),
                WriteStability::FileSync,
            )
            .await;
        assert_eq!(refused.unwrap_err(), FsError::AccessDenied);
        let waited = started.elapsed();
        assert!(
            waited >= OWNER_WAIT && waited < OWNER_WAIT + Duration::from_secs(2),
            "{waited:?}"
        );

        tokio::time::sleep(FAILED_WRITE_REPLAY_WINDOW * 2).await;
        let _held = fs
            .owner_waiters
            .clone()
            .try_acquire_many_owned(OWNER_WAITERS as u32)
            .unwrap();
        let started = Instant::now();
        let refused = fs
            .write(
                &ctx,
                &confirm,
                0,
                Bytes::from_static(b"y"),
                WriteStability::FileSync,
            )
            .await;
        assert_eq!(refused.unwrap_err(), FsError::AccessDenied);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn mount_classifier_forwards_handler_owned_sealed_approval_writes() {
        // Handler-owned Sealed Approval actions must reach the VFS handler, not
        // be denied at the mount signer lane. Broker remains authoritative.
        for path in [
            "/wallets/minnow/policy.json",
            "/wallets/minnow/sealed-approvals/new.json",
            "/wallets/minnow/sealed-approvals/approval-id/renew",
            "/wallets/minnow/sealed-approvals/approval-id/revoke",
            "/wallets/minnow/sealed-approvals/revoke_all",
            "/requests/pending/req_1/confirm",
        ] {
            let p = VfsPath::parse(path).unwrap();
            assert!(!mount_write_path_uses_wallet_signer(&p), "{path}");
        }
        // Truly raw signer lanes remain denied at the mount lane.
        for path in [
            "/wallets/minnow/sign/message",
            "/wallets/minnow/sign/hash",
            "/wallets/minnow/sign/typed_data",
            "/wallets/minnow/0/chains/polygon/outbox/pending/0001/cancel",
            "/wallets/minnow/0/chains/polygon/outbox/pending/0001/replace",
        ] {
            let p = VfsPath::parse(path).unwrap();
            assert!(mount_write_path_uses_wallet_signer(&p), "{path}");
        }
    }

    /// Models a chain directory whose listing and lookup disagree — the
    /// shape of the `accounts.json` and Solana chain-directory defects.
    /// `advertised` is returned by `list`; only `resolvable` is accepted by
    /// `lookup`. Used to pin the failure mode the NFS layer actually shows a
    /// user, and to prove the adapter neither masks nor invents entries.
    struct DriftingHandler {
        advertised: Vec<&'static str>,
        resolvable: Vec<&'static str>,
    }

    #[async_trait]
    impl Handler for DriftingHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            match p.first() {
                Some(name) if self.resolvable.contains(&name) => Ok(Entry::file(name)),
                Some(name) => Err(HandlerError::NotFound(name.to_string())),
                None => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match p.first() {
                Some(name) if self.resolvable.contains(&name) => {
                    Ok(format!("{name}\n").into_bytes())
                }
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(self.advertised.iter().map(|n| Entry::file(n)).collect())
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// Every name a directory advertises must resolve and read through the
    /// mount. This is the NFS-layer half of the VFS contract: `readdir`
    /// alone is not evidence a file is reachable, because NFS resolves each
    /// name with a separate LOOKUP before any READ.
    #[tokio::test]
    async fn readdir_lookup_and_read_agree_through_the_mount() {
        let names = vec!["address", "balance", "balance.json", "accounts.json"];
        let vfs = Vfs::builder()
            .mount(
                "chain",
                Arc::new(DriftingHandler {
                    advertised: names.clone(),
                    resolvable: names.clone(),
                }),
            )
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "chain").await.unwrap();

        let page = fs.readdir(&ctx, &dir, 0, 100, true).await.unwrap();
        let listed: Vec<String> = page.entries.iter().map(|e| e.name.to_string()).collect();
        assert_eq!(listed, names);

        for name in &listed {
            let h = fs
                .lookup(&ctx, &dir, name)
                .await
                .unwrap_or_else(|e| panic!("listed {name} failed LOOKUP through the mount: {e:?}"));
            let r = fs.read(&ctx, &h, 0, 1024).await.unwrap();
            assert_eq!(
                String::from_utf8(r.data.to_vec()).unwrap(),
                format!("{name}\n")
            );
        }
    }

    /// The regression this pins: a leaf present in `readdir` but missing
    /// from `lookup` reaches the user as a file that `ls` shows and `stat`
    /// rejects. The adapter must surface that faithfully rather than hiding
    /// it, so a handler-level drift stays observable at the mount.
    #[tokio::test]
    async fn a_listed_but_unresolvable_leaf_fails_lookup_through_the_mount() {
        let vfs = Vfs::builder()
            .mount(
                "chain",
                Arc::new(DriftingHandler {
                    advertised: vec!["address", "accounts.json"],
                    // `accounts.json` is advertised but not resolvable.
                    resolvable: vec!["address"],
                }),
            )
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "chain").await.unwrap();

        let page = fs.readdir(&ctx, &dir, 0, 100, true).await.unwrap();
        let listed: Vec<String> = page.entries.iter().map(|e| e.name.to_string()).collect();
        assert!(
            listed.iter().any(|n| n == "accounts.json"),
            "readdir should still advertise it: {listed:?}"
        );

        fs.lookup(&ctx, &dir, "address")
            .await
            .expect("resolvable leaf must stat");
        assert!(
            fs.lookup(&ctx, &dir, "accounts.json").await.is_err(),
            "an advertised-but-unresolvable leaf must fail LOOKUP, which is \
             exactly how the defect reached users: visible to ls, ENOENT on cat"
        );
    }

    #[tokio::test]
    async fn lookup_then_read_yields_file_contents() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(StaticHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let echo = fs.lookup(&ctx, &BloomHandle::Root, "echo").await.unwrap();
        let hello = fs.lookup(&ctx, &echo, "hello").await.unwrap();
        let r = fs.read(&ctx, &hello, 0, 1024).await.unwrap();
        assert_eq!(&r.data[..], b"world\n");
        assert!(r.eof);
    }

    #[tokio::test]
    async fn readlink_returns_vfs_symlink_target() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(StaticHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let echo = fs.lookup(&ctx, &BloomHandle::Root, "echo").await.unwrap();
        let latest = fs.lookup(&ctx, &echo, "latest").await.unwrap();
        let attrs = fs.getattr(&ctx, &latest).await.unwrap();
        assert_eq!(attrs.object_type, ObjectType::Symlink);
        assert_eq!(attrs.size, "pending/req-1".len() as u64);

        let symlinks = fs.symlinks().expect("BloomFs must advertise READLINK");
        let target = symlinks.readlink(&ctx, &latest).await.unwrap();
        assert_eq!(target, "pending/req-1");
    }

    #[tokio::test]
    async fn readdir_root_lists_handlers() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(StaticHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let page = fs
            .readdir(&ctx, &BloomHandle::Root, 0, 100, true)
            .await
            .unwrap();
        let names: Vec<&str> = page.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["AGENTS.md", "CLAUDE.md", "echo"]);
        assert!(page.eof);
    }

    #[tokio::test]
    async fn file_sync_write_surfaces_permission_denied_immediately() {
        let handler = ChallengeStagingHandler::new();
        let vfs = Vfs::builder().mount("stage", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "stage").await.unwrap();
        let challenge = fs.lookup(&ctx, &dir, "challenge").await.unwrap();

        let err = fs
            .write(
                &ctx,
                &challenge,
                0,
                Bytes::from_static(b"{\"action\":\"usdSend\"}"),
                WriteStability::FileSync,
            )
            .await
            .unwrap_err();

        assert_eq!(err, FsError::AccessDenied);
        assert_eq!(
            handler.staged_count(),
            1,
            "challenge staging side effect should still happen exactly once"
        );
    }

    #[tokio::test]
    async fn multi_chunk_unstable_write_denies_on_commit() {
        let handler = ChallengeStagingHandler::new();
        let vfs = Vfs::builder().mount("stage", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "stage").await.unwrap();
        let challenge = fs.lookup(&ctx, &dir, "challenge").await.unwrap();

        let result = fs
            .write(
                &ctx,
                &challenge,
                5,
                Bytes::from_static(b"1}"),
                WriteStability::Unstable,
            )
            .await
            .unwrap();
        assert_eq!(result.stability, WriteStability::Unstable);
        assert_eq!(handler.staged_count(), 0);

        let result = fs
            .write(
                &ctx,
                &challenge,
                0,
                Bytes::from_static(b"{\"a\":"),
                WriteStability::Unstable,
            )
            .await
            .unwrap();
        assert_eq!(result.stability, WriteStability::Unstable);
        assert_eq!(handler.staged_count(), 0);

        let cs = fs.commit_support().expect("commit support enabled");
        let err = cs.commit(&ctx, &challenge, 0, 7).await.unwrap_err();
        assert_eq!(err, FsError::AccessDenied);
        assert_eq!(handler.staged_count(), 1);
    }

    /// Bug #4 acceptance: a 16 KiB write delivered as four 4 KiB
    /// chunks at offsets 0/4096/8192/12288 followed by a COMMIT must
    /// land as a single `vfs.write` carrying the joined payload.
    #[tokio::test]
    async fn buffered_chunks_flush_on_commit() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        // Build a deterministic 16 KiB payload (each block tagged with
        // its offset so we can detect mis-ordering on flush).
        let mut payload = Vec::with_capacity(16 * 1024);
        for off in [0u32, 4096, 8192, 12288] {
            for b in 0..4096 {
                payload.push(((off / 4096) as u8).wrapping_add((b & 0xff) as u8));
            }
        }
        let chunks: Vec<&[u8]> = payload.chunks(4096).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let off = (i as u64) * 4096;
            let result = fs
                .write(
                    &ctx,
                    &inbox,
                    off,
                    Bytes::copy_from_slice(chunk),
                    WriteStability::Unstable,
                )
                .await
                .unwrap();
            assert_eq!(result.written, 4096);
            assert_eq!(result.stability, WriteStability::Unstable);
        }
        // No flush yet: without an EOF marker, each sequential complete
        // prefix could still be the first part of a larger file.
        assert_eq!(recorder.write_count(), 0);

        // COMMIT: the kernel issues this on close/fsync and it must
        // collapse the four chunks into exactly one VFS write.
        let cs = fs.commit_support().expect("commit support enabled");
        cs.commit(&ctx, &inbox, 0, payload.len() as u32)
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), payload);
    }

    /// Regression: a complete offset-zero prefix is not necessarily a
    /// complete file. Sequential clients can split at sizes other than
    /// 4 KiB, so the adapter must not eagerly flush the first 8 KiB
    /// prefix and lose the tail.
    #[tokio::test]
    async fn sequential_non_4k_chunks_wait_for_commit() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        let payload = vec![7u8; 16 * 1024];
        let chunks: Vec<&[u8]> = payload.chunks(8192).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            fs.write(
                &ctx,
                &inbox,
                (i as u64) * 8192,
                Bytes::copy_from_slice(chunk),
                WriteStability::Unstable,
            )
            .await
            .unwrap();
        }
        assert_eq!(recorder.write_count(), 0);

        let cs = fs.commit_support().expect("commit support enabled");
        cs.commit(&ctx, &inbox, 0, payload.len() as u32)
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), payload);
    }

    /// Bug #4 acceptance: out-of-order chunks plus a final prefix
    /// chunk still produce a single coalesced write on COMMIT.
    #[tokio::test]
    async fn buffered_chunks_tolerate_out_of_order() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        let mut payload = vec![0u8; 12288];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xff) as u8;
        }
        // Send middle, then tail, then head — common pattern for
        // multi-threaded or io_uring clients.
        let send = |off: u64, lo: usize, hi: usize| {
            let bytes = Bytes::copy_from_slice(&payload[lo..hi]);
            (off, bytes)
        };
        let middle = send(4096, 4096, 8192);
        let tail = send(8192, 8192, 12288);
        let head = send(0, 0, 4096);
        for (off, bytes) in [middle, tail, head] {
            fs.write(&ctx, &inbox, off, bytes, WriteStability::Unstable)
                .await
                .unwrap();
        }
        assert_eq!(recorder.write_count(), 0);

        let cs = fs.commit_support().unwrap();
        cs.commit(&ctx, &inbox, 0, payload.len() as u32)
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), payload);
    }

    /// Regression: out-of-order chunks can become temporarily contiguous
    /// before the tail arrives. That prefix is not a final-file signal,
    /// so UNSTABLE writes must still wait for COMMIT.
    #[tokio::test]
    async fn out_of_order_prefix_completion_waits_for_commit_until_tail_arrives() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        let mut payload = vec![0u8; 12288];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xff) as u8;
        }

        fs.write(
            &ctx,
            &inbox,
            4096,
            Bytes::copy_from_slice(&payload[4096..8192]),
            WriteStability::Unstable,
        )
        .await
        .unwrap();
        fs.write(
            &ctx,
            &inbox,
            0,
            Bytes::copy_from_slice(&payload[0..4096]),
            WriteStability::Unstable,
        )
        .await
        .unwrap();
        assert_eq!(
            recorder.write_count(),
            0,
            "contiguous prefix must not flush before the tail arrives"
        );

        fs.write(
            &ctx,
            &inbox,
            8192,
            Bytes::copy_from_slice(&payload[8192..12288]),
            WriteStability::Unstable,
        )
        .await
        .unwrap();
        assert_eq!(recorder.write_count(), 0);

        let cs = fs.commit_support().unwrap();
        cs.commit(&ctx, &inbox, 0, payload.len() as u32)
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), payload);
    }

    /// Bug #4 acceptance: a single write tagged FILE_SYNC (no
    /// follow-up COMMIT) flushes immediately on the eager path.
    ///
    /// Regression: the embednfs server enforces
    /// `actual_stability >= requested_stability` and returns
    /// SERVERFAULT (kernel surface: EREMOTEIO) on mismatch. The
    /// adapter used to advertise UNSTABLE for every reply, so a
    /// kernel-issued FILE_SYNC write through the mount silently
    /// flushed the body but failed userspace `write(2)` with EIO.
    #[tokio::test]
    async fn file_sync_write_flushes_eagerly() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let body = b"hello bloom\n";
        let result = fs
            .write(
                &ctx,
                &inbox,
                0,
                Bytes::copy_from_slice(body),
                WriteStability::FileSync,
            )
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), body);
        assert_eq!(
            result.stability,
            WriteStability::FileSync,
            "must echo the requested sync level back so embednfs accepts the WRITE"
        );
    }

    /// DATA_SYNC mirrors FILE_SYNC: kernel asks the server to
    /// persist data before replying. We flush eagerly and report
    /// DATA_SYNC back so the embednfs stability check passes.
    #[tokio::test]
    async fn data_sync_write_flushes_eagerly() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let body = b"datasync body\n";
        let result = fs
            .write(
                &ctx,
                &inbox,
                0,
                Bytes::copy_from_slice(body),
                WriteStability::DataSync,
            )
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), body);
        assert_eq!(result.stability, WriteStability::DataSync);
    }

    #[tokio::test]
    async fn incomplete_sync_write_is_rejected_instead_of_downgraded() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        let err = fs
            .write(
                &ctx,
                &inbox,
                8,
                Bytes::copy_from_slice(b"tail"),
                WriteStability::FileSync,
            )
            .await
            .unwrap_err();

        assert_eq!(err, FsError::Unsupported);
        assert_eq!(recorder.write_count(), 0);
    }

    /// A `sync` mount sends one FILE_SYNC WRITE per `wsize` chunk, and NFS
    /// WRITE carries no EOF marker. The first chunk is a contiguous prefix
    /// from offset 0 — it must not be dispatched as a whole command, or the
    /// handler runs on a body nobody wrote and the rest of it fails.
    #[tokio::test]
    async fn split_sync_payload_dispatches_once_with_the_whole_body() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let body = vec![b'j'; 100_000];

        for offset in [0, MAX_WRITE_CHUNK_BYTES] {
            let end = (offset + MAX_WRITE_CHUNK_BYTES).min(body.len());
            let result = fs
                .write(
                    &ctx,
                    &inbox,
                    offset as u64,
                    Bytes::copy_from_slice(&body[offset..end]),
                    WriteStability::FileSync,
                )
                .await
                .expect("every chunk of one payload is accepted");
            assert_eq!(result.stability, WriteStability::FileSync);
        }

        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), body);
    }

    /// The final chunk of a payload whose length is an exact multiple of the
    /// transfer size is full-length too, so nothing shorter ever arrives to
    /// release it. CLOSE is the end-of-payload signal that releases it.
    #[tokio::test]
    async fn chunk_aligned_sync_payload_dispatches_at_close() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let body = vec![b'j'; MAX_WRITE_CHUNK_BYTES];

        fs.write(
            &ctx,
            &inbox,
            0,
            Bytes::copy_from_slice(&body),
            WriteStability::FileSync,
        )
        .await
        .unwrap();
        assert_eq!(recorder.write_count(), 0, "held, not dispatched truncated");

        fs.close_support()
            .expect("BloomFs must advertise CLOSE")
            .close(&ctx, &inbox)
            .await
            .unwrap();
        assert_eq!(recorder.write_count(), 1);
        assert_eq!(recorder.last_write().unwrap(), body);
    }

    /// A refused write leaves the client's page dirty and some writers flush
    /// it again when the file is closed. That re-send must not run the
    /// command a second time; the record is consumed by the first repeat, so
    /// a deliberate retry still reaches the handler.
    #[tokio::test]
    async fn the_close_time_resend_of_a_refused_write_runs_once() {
        let handler = ChallengeStagingHandler::new();
        let vfs = Vfs::builder().mount("stage", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "stage").await.unwrap();
        let challenge = fs.lookup(&ctx, &dir, "challenge").await.unwrap();
        let body = b"{\"confirm\":true}";
        let write = || {
            fs.write(
                &ctx,
                &challenge,
                0,
                Bytes::copy_from_slice(body),
                WriteStability::FileSync,
            )
        };

        assert_eq!(write().await.unwrap_err(), FsError::AccessDenied);
        assert_eq!(handler.staged_count(), 1);
        // The re-send: same path, same bytes, answered from the record.
        assert_eq!(write().await.unwrap_err(), FsError::AccessDenied);
        assert_eq!(handler.staged_count(), 1, "one command, one invocation");
        // The record is spent, so the next attempt is dispatched again.
        assert_eq!(write().await.unwrap_err(), FsError::AccessDenied);
        assert_eq!(handler.staged_count(), 2);
    }

    /// Bug #4 acceptance: a write that would push the per-handle
    /// buffer past `MAX_WRITE_BUFFER_BYTES` must be rejected with
    /// `FileTooLarge` (NFS4ERR_FBIG) before any state mutation.
    #[tokio::test]
    async fn oversize_write_rejects_fbig() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        // One byte past the cap — even at offset 0 this should fail
        // because the buffer would have to grow to MAX+1.
        let oversized = Bytes::from(vec![0u8; MAX_WRITE_BUFFER_BYTES + 1]);
        let err = fs
            .write(&ctx, &inbox, 0, oversized, WriteStability::Unstable)
            .await
            .unwrap_err();
        assert_eq!(err, FsError::FileTooLarge);
        // No partial state should have leaked through.
        assert_eq!(recorder.write_count(), 0);
    }

    /// Bug #5 acceptance: a read-only file reports mode 0444 in
    /// GETATTR. `Entry::file` is the read-only-by-default constructor
    /// in the VFS, and the adapter must propagate the mode bits so
    /// clients see "r--r--r--" in `stat(2)`.
    #[tokio::test]
    async fn getattr_read_only_file_is_0444() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let readme = fs.lookup(&ctx, &dir, "readme").await.unwrap();
        let attrs = fs.getattr(&ctx, &readme).await.unwrap();
        assert_eq!(
            attrs.mode & 0o777,
            0o444,
            "expected 0o444 mode bits, got 0o{:o}",
            attrs.mode
        );
    }

    /// Bug #5: writable files keep their 0644 mode through GETATTR so
    /// clients still see them as writable.
    #[tokio::test]
    async fn getattr_writable_file_is_0644() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let attrs = fs.getattr(&ctx, &inbox).await.unwrap();
        assert_eq!(attrs.mode & 0o777, 0o644);
        assert_eq!(attrs.uid, rustix::process::geteuid().as_raw());
        assert_eq!(attrs.gid, rustix::process::getegid().as_raw());
    }

    #[tokio::test]
    async fn getattr_root_reports_serving_process_owner() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder).build();
        let fs = BloomFs::new(vfs);
        let attrs = fs.getattr(&fake_ctx(), &BloomHandle::Root).await.unwrap();

        assert_eq!(attrs.uid, rustix::process::geteuid().as_raw());
        assert_eq!(attrs.gid, rustix::process::getegid().as_raw());
    }

    #[tokio::test]
    async fn getattr_executable_file_is_0555() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let run = fs.lookup(&ctx, &dir, "run").await.unwrap();
        let attrs = fs.getattr(&ctx, &run).await.unwrap();
        assert_eq!(attrs.mode & 0o777, 0o555);
    }

    #[test]
    fn entry_to_attrs_uses_entry_modified_time() {
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let entry = Entry::file("artifact.json").with_modified(modified);
        let path = VfsPath::parse("/requests/pending/req_1/artifact.json").unwrap();

        let attrs = entry_to_attrs(&path, &entry, 0);

        assert_eq!(attrs.mtime.seconds, 1_700_000_000);
        assert_eq!(attrs.ctime.seconds, 1_700_000_000);
        assert_eq!(attrs.atime.seconds, 1_700_000_000);
    }

    #[tokio::test]
    async fn getattr_refreshes_mutable_file_metadata_once_per_render_snapshot() {
        let first_modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let second_modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_002);
        let handler = MutableFileHandler::new(br#"{"status":"first"}"#, first_modified);
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let request = fs.lookup(&ctx, &dir, "request.json").await.unwrap();
        assert_eq!(handler.file_lookup_count(), 1);

        let replacement = br#"{"status":"awaiting_user","ceremony_url":"second"}"#;
        handler.replace(replacement, second_modified);

        let first_attrs = fs.getattr(&ctx, &request).await.unwrap();
        assert_eq!(first_attrs.mtime.seconds, 1_700_000_002);
        assert_eq!(first_attrs.size, replacement.len() as u64);
        assert_eq!(handler.file_lookup_count(), 2);

        let read = fs.read(&ctx, &request, 0, u32::MAX).await.unwrap();
        assert_eq!(read.data.as_ref(), replacement);
        assert!(read.eof);

        let cached_attrs = fs.getattr(&ctx, &request).await.unwrap();
        assert_eq!(cached_attrs.mtime, first_attrs.mtime);
        assert_eq!(cached_attrs.size, first_attrs.size);
        assert_ne!(cached_attrs.change, first_attrs.change);
        assert_eq!(
            handler.file_lookup_count(),
            2,
            "cache hits must reuse the coherent metadata/content snapshot"
        );
    }

    /// Bug #5: ACCESS strips MODIFY/EXTEND/DELETE for a read-only path
    /// so the kernel doesn't cache a false-positive write capability.
    #[tokio::test]
    async fn access_strips_write_bits_on_read_only() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let readme = fs.lookup(&ctx, &dir, "readme").await.unwrap();
        let requested =
            AccessMask::READ | AccessMask::MODIFY | AccessMask::EXTEND | AccessMask::DELETE;
        let granted = fs.access(&ctx, &readme, requested).await.unwrap();
        assert!(granted.contains(AccessMask::READ));
        assert!(!granted.intersects(AccessMask::MODIFY | AccessMask::EXTEND | AccessMask::DELETE));
    }

    /// Bug #5: ACCESS preserves the write bits on a writable path so
    /// `echo foo > inbox` doesn't trip an EACCES preflight.
    #[tokio::test]
    async fn access_keeps_write_bits_on_writable() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let requested = AccessMask::READ | AccessMask::MODIFY | AccessMask::EXTEND;
        let granted = fs.access(&ctx, &inbox, requested).await.unwrap();
        assert!(granted.contains(AccessMask::MODIFY));
        assert!(granted.contains(AccessMask::EXTEND));
    }

    /// Handler whose `pending/` subdirectory has a mutable listing,
    /// driven by the `entries` mutex. Mirrors how the real wallets
    /// outbox works: the daemon writes new pending tx ids into a
    /// directory out-of-band, and listings via the mount must reflect
    /// those additions.
    #[derive(Default)]
    struct MutableDirHandler {
        entries: parking_lot::Mutex<Vec<String>>,
    }
    impl MutableDirHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn push(&self, name: &str) {
            self.entries.lock().push(name.into());
        }
    }
    #[async_trait]
    impl Handler for MutableDirHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "pending" => Ok(Entry::dir("pending")),
                [s, name] if s == "pending" => {
                    if self.entries.lock().iter().any(|e| e == name) {
                        Ok(Entry::dir(name))
                    } else {
                        Err(HandlerError::NotFound(p.to_string_path()))
                    }
                }
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Err(HandlerError::NotAFile(p.to_string_path()))
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            match p.segments() {
                [] => Ok(vec![Entry::dir("pending")]),
                [s] if s == "pending" => {
                    Ok(self.entries.lock().iter().map(|n| Entry::dir(n)).collect())
                }
                _ => Err(HandlerError::NotADir(p.to_string_path())),
            }
        }
    }

    struct CountingDirectoryHandler {
        root_lists: parking_lot::Mutex<u32>,
        child_lists: parking_lot::Mutex<u32>,
        child_lookups: parking_lot::Mutex<u32>,
        child_directories: bool,
    }

    impl CountingDirectoryHandler {
        fn new(child_directories: bool) -> Arc<Self> {
            Arc::new(Self {
                root_lists: parking_lot::Mutex::new(0),
                child_lists: parking_lot::Mutex::new(0),
                child_lookups: parking_lot::Mutex::new(0),
                child_directories,
            })
        }

        fn root_list_count(&self) -> u32 {
            *self.root_lists.lock()
        }

        fn child_list_count(&self) -> u32 {
            *self.child_lists.lock()
        }

        fn child_lookup_count(&self) -> u32 {
            *self.child_lookups.lock()
        }

        fn entries(&self) -> Vec<Entry> {
            (0..7)
                .map(|index| {
                    let name = format!("entry-{index}");
                    if self.child_directories {
                        Entry::dir(&name)
                    } else {
                        Entry::file(&name)
                    }
                })
                .collect()
        }
    }

    #[derive(Default)]
    struct BlockingRevalidationHandler {
        lists: std::sync::atomic::AtomicU32,
        revalidation_started: tokio::sync::Notify,
        release_revalidation: tokio::sync::Notify,
    }

    impl BlockingRevalidationHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn list_count(&self) -> u32 {
            self.lists.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Handler for BlockingRevalidationHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                Ok(Entry::dir(""))
            } else {
                Err(HandlerError::NotFound(p.to_string_path()))
            }
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if !p.is_root() {
                return Err(HandlerError::NotADir(p.to_string_path()));
            }
            let prior = self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if prior > 0 {
                self.revalidation_started.notify_one();
                self.release_revalidation.notified().await;
            }
            Ok(vec![Entry::file("entry")])
        }
    }

    #[async_trait]
    impl Handler for CountingDirectoryHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [name] if name.starts_with("entry-") => {
                    *self.child_lookups.lock() += 1;
                    if self.child_directories {
                        Ok(Entry::dir(name))
                    } else {
                        Ok(Entry::file(name))
                    }
                }
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }

        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Ok(Vec::new())
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                *self.root_lists.lock() += 1;
                Ok(self.entries())
            } else if self.child_directories {
                *self.child_lists.lock() += 1;
                Ok(Vec::new())
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    #[tokio::test]
    async fn paginated_readdir_reuses_getattr_directory_snapshot() {
        let handler = CountingDirectoryHandler::new(false);
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let directory = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let expected_change = fs.getattr(&ctx, &directory).await.unwrap().change;

        let mut cookie = 0;
        let mut names = Vec::new();
        loop {
            assert_eq!(
                fs.getattr(&ctx, &directory).await.unwrap().change,
                expected_change
            );
            let page = fs
                .readdir(&ctx, &directory, cookie, 2, false)
                .await
                .unwrap();
            if let Some(last) = page.entries.last() {
                cookie = last.cookie;
            }
            names.extend(page.entries.into_iter().map(|entry| entry.name));
            if page.eof {
                break;
            }
        }

        assert_eq!(
            names,
            (0..7)
                .map(|index| format!("entry-{index}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(handler.root_list_count(), 1);
    }

    #[tokio::test]
    async fn handle_metadata_calls_do_not_repeat_vfs_lookup() {
        let handler = CountingDirectoryHandler::new(true);
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let directory = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let child = fs.lookup(&ctx, &directory, "entry-0").await.unwrap();

        for _ in 0..4 {
            fs.getattr(&ctx, &child).await.unwrap();
            fs.access(&ctx, &child, AccessMask::READ).await.unwrap();
        }

        assert_eq!(handler.child_lookup_count(), 1);
        assert_eq!(handler.child_list_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_directory_readdirs_coalesce_to_one_list() {
        let handler = CountingDirectoryHandler::new(false);
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = Arc::new(BloomFs::new(vfs));
        let directory = fs
            .lookup(&fake_ctx(), &BloomHandle::Root, "box")
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let fs = fs.clone();
            let directory = directory.clone();
            tasks.push(tokio::spawn(async move {
                fs.readdir(&fake_ctx(), &directory, 0, u32::MAX, false)
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(handler.root_list_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_directory_revalidations_coalesce_to_one_list() {
        let handler = BlockingRevalidationHandler::new();
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = Arc::new(BloomFs::new(vfs));
        let directory = fs
            .lookup(&fake_ctx(), &BloomHandle::Root, "box")
            .await
            .unwrap();
        fs.readdir(&fake_ctx(), &directory, 0, u32::MAX, false)
            .await
            .unwrap();
        assert_eq!(handler.list_count(), 1);

        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        let revalidation_started = handler.revalidation_started.notified();
        let tasks = (0..16)
            .map(|_| {
                let fs = fs.clone();
                let directory = directory.clone();
                tokio::spawn(async move { fs.getattr(&fake_ctx(), &directory).await })
            })
            .collect::<Vec<_>>();

        revalidation_started.await;
        tokio::task::yield_now().await;
        handler.release_revalidation.notify_one();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(handler.list_count(), 2);
    }

    #[tokio::test]
    async fn readdirplus_does_not_list_child_directories() {
        let handler = CountingDirectoryHandler::new(true);
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let directory = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();

        fs.getattr(&ctx, &directory).await.unwrap();
        let page = fs
            .readdir(&ctx, &directory, 0, u32::MAX, true)
            .await
            .unwrap();

        // Model macOS issuing an explicit GETATTR for every returned child.
        for entry in &page.entries {
            fs.getattr(&ctx, &entry.handle).await.unwrap();
            fs.access(&ctx, &entry.handle, AccessMask::READ)
                .await
                .unwrap();
        }

        assert_eq!(page.entries.len(), 7);
        assert_eq!(handler.root_list_count(), 1);
        assert_eq!(handler.child_list_count(), 0);
        assert_eq!(handler.child_lookup_count(), 0);
    }

    struct FailingDirectoryHandler;

    #[async_trait]
    impl Handler for FailingDirectoryHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                Ok(Entry::dir(""))
            } else {
                Err(HandlerError::NotFound(p.to_string_path()))
            }
        }

        async fn list(&self, _p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            Err(HandlerError::Backend("directory backend offline".into()))
        }
    }

    #[tokio::test]
    async fn directory_readdir_propagates_list_error_instead_of_returning_empty() {
        let vfs = Vfs::builder()
            .mount("box", Arc::new(FailingDirectoryHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let directory = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        // Metadata is cheap and does not evaluate the directory. The actual
        // enumeration is the operation which must surface the backend error.
        fs.getattr(&ctx, &directory).await.unwrap();
        let error = fs
            .readdir(&ctx, &directory, 0, u32::MAX, false)
            .await
            .unwrap_err();
        assert_eq!(error, FsError::Io);
    }

    #[derive(Default)]
    struct ListingWriteHandler {
        entries: parking_lot::Mutex<Vec<String>>,
        lists: parking_lot::Mutex<u32>,
    }

    impl ListingWriteHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn list_count(&self) -> u32 {
            *self.lists.lock()
        }
    }

    #[async_trait]
    impl Handler for ListingWriteHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [name] if name == "add" => Ok(Entry::writable_file("add")),
                [name] if self.entries.lock().iter().any(|entry| entry == name) => {
                    Ok(Entry::file(name))
                }
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }

        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if matches!(p.segments(), [name] if name == "add") {
                Ok(Vec::new())
            } else {
                Ok(b"created\n".to_vec())
            }
        }

        async fn write(&self, p: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            if !matches!(p.segments(), [name] if name == "add") {
                return Err(HandlerError::PermissionDenied);
            }
            let name = std::str::from_utf8(data)
                .map_err(|error| HandlerError::Invalid(error.to_string()))?
                .trim()
                .to_string();
            self.entries.lock().push(name);
            Ok(())
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if !p.is_root() {
                return Err(HandlerError::NotADir(p.to_string_path()));
            }
            *self.lists.lock() += 1;
            let mut entries = vec![Entry::writable_file("add")];
            entries.extend(self.entries.lock().iter().map(|name| Entry::file(name)));
            Ok(entries)
        }
    }

    #[tokio::test]
    async fn successful_write_invalidates_parent_directory_snapshot() {
        let handler = ListingWriteHandler::new();
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let directory = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let add = fs.lookup(&ctx, &directory, "add").await.unwrap();

        let before = fs
            .readdir(&ctx, &directory, 0, u32::MAX, false)
            .await
            .unwrap();
        assert_eq!(handler.list_count(), 1);
        assert_eq!(before.entries.len(), 1);

        fs.write(
            &ctx,
            &add,
            0,
            Bytes::from_static(b"created"),
            WriteStability::FileSync,
        )
        .await
        .unwrap();

        let after = fs
            .readdir(&ctx, &directory, 0, u32::MAX, false)
            .await
            .unwrap();
        assert_eq!(handler.list_count(), 2);
        assert!(after.entries.iter().any(|entry| entry.name == "created"));
    }

    /// Regression for the Enso/Aave integration test bug: when the
    /// daemon writes a new pending stage out-of-band (i.e. not via the
    /// NFS write path), `getattr` on the parent directory must report a
    /// different `change` so the kernel's NFS dir cache invalidates and
    /// the next READDIR sees the new entry. Before this fix `change`
    /// was a function of fileid (path), so it never moved and clients
    /// who saw the directory empty kept seeing it empty forever.
    #[tokio::test(start_paused = true)]
    async fn dir_change_moves_when_listing_grows() {
        let h = MutableDirHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let box_dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let pending = fs.lookup(&ctx, &box_dir, "pending").await.unwrap();
        fs.readdir(&ctx, &pending, 0, u32::MAX, false)
            .await
            .unwrap();
        let before = fs.getattr(&ctx, &pending).await.unwrap().change;
        h.push("0001-21699");
        // Stay well inside the idle/max-age window: metadata revalidation,
        // rather than cache expiry, must discover the out-of-band mutation.
        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        let after = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert_ne!(
            before, after,
            "directory change must move after a new entry is added; \
             otherwise the kernel will keep serving the cached empty listing"
        );
    }

    /// A client caches a failed LOOKUP against the directory's `change`.
    /// When that token was issued before the adapter had listed the
    /// directory, the first listing must not adopt it: the entry may have
    /// appeared in between, and a client polling faster than the idle TTL
    /// would otherwise keep its negative entry until the snapshot's max
    /// age (observed: `policy-updates/latest` missing for 30 s).
    #[tokio::test(start_paused = true)]
    async fn dir_change_moves_after_entry_appears_behind_metadata_only_token() {
        let h = MutableDirHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let box_dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let pending = fs.lookup(&ctx, &box_dir, "pending").await.unwrap();
        let before = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert!(fs.lookup(&ctx, &pending, "0001").await.is_err());
        h.push("0001");
        // Poll inside the idle TTL so the snapshot never expires.
        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        let after = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert_ne!(
            before, after,
            "a change token issued before any listing must not survive the first listing"
        );
        fs.lookup(&ctx, &pending, "0001").await.unwrap();
        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        assert_eq!(fs.getattr(&ctx, &pending).await.unwrap().change, after);
    }

    /// READDIR keeps the token GETATTR issued so one enumeration sees one
    /// verifier, but the token predates the listing, so the next
    /// revalidation replaces it once and then holds it stable.
    #[tokio::test(start_paused = true)]
    async fn readdir_filled_token_is_replaced_once_after_enumeration() {
        let h = MutableDirHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let box_dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let pending = fs.lookup(&ctx, &box_dir, "pending").await.unwrap();
        let issued = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert!(fs.lookup(&ctx, &pending, "0001").await.is_err());
        h.push("0001");
        fs.readdir(&ctx, &pending, 0, u32::MAX, false)
            .await
            .unwrap();
        assert_eq!(fs.getattr(&ctx, &pending).await.unwrap().change, issued);
        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        let replaced = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert_ne!(replaced, issued);
        tokio::time::advance(DIRECTORY_CACHE_REVALIDATE_INTERVAL + Duration::from_millis(1)).await;
        assert_eq!(fs.getattr(&ctx, &pending).await.unwrap().change, replaced);
    }

    /// Two empty directories at different paths must not share a
    /// `change` value. Otherwise an empty-listing cache for one
    /// directory would falsely validate against another's attribute.
    #[tokio::test]
    async fn dir_change_distinguishes_empty_directories() {
        let h = MutableDirHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let root = fs.getattr(&ctx, &BloomHandle::Root).await.unwrap().change;
        let box_dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let pending = fs.lookup(&ctx, &box_dir, "pending").await.unwrap();
        let pending_change = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert_ne!(root, pending_change);
    }

    /// File `change` must move between calls so the kernel's NFS
    /// page cache invalidates whenever the daemon recomputes content
    /// (balance.raw, gas/suggest, head). Before this fix `change` was
    /// fileid-derived and stable, so a polling loop reading the same
    /// path saw the first cached value forever even with `noac`.
    #[tokio::test]
    async fn file_change_moves_between_calls() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let readme = fs.lookup(&ctx, &dir, "readme").await.unwrap();
        let a = fs.getattr(&ctx, &readme).await.unwrap().change;
        let b = fs.getattr(&ctx, &readme).await.unwrap().change;
        assert_ne!(
            a, b,
            "file change must move between calls so NFS clients re-read on every access; got {a} == {b}"
        );
    }

    /// `change` must be stable across calls when the listing hasn't
    /// changed — otherwise multi-page READDIR (cookieverf check)
    /// returns NFS4ERR_NOT_SAME mid-walk.
    #[tokio::test]
    async fn dir_change_stable_when_listing_unchanged() {
        let h = MutableDirHandler::new();
        h.push("0001-21699");
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let box_dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let pending = fs.lookup(&ctx, &box_dir, "pending").await.unwrap();
        let a = fs.getattr(&ctx, &pending).await.unwrap().change;
        let b = fs.getattr(&ctx, &pending).await.unwrap().change;
        assert_eq!(a, b);
    }

    /// Bug #1 acceptance: a read-only, non-side-effecting file reports
    /// the *real* size (not 0, not the 8 MiB sentinel) at GETATTR. The
    /// adapter must render the body so `stat` shows what `cat` will see.
    #[tokio::test]
    async fn getattr_renders_pure_read_only_file_returns_real_size() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let readme = fs.lookup(&ctx, &dir, "readme").await.unwrap();
        let attrs = fs.getattr(&ctx, &readme).await.unwrap();
        // RecordingHandler returns "static read-only body\n" (22 bytes).
        assert_eq!(
            attrs.size,
            b"static read-only body\n".len() as u64,
            "expected real rendered size; got {}",
            attrs.size
        );
        assert_eq!(attrs.size, attrs.space_used);
    }

    /// Bug #1 acceptance: a writable file (mode 0o644) whose `read`
    /// returns content — addressbook aliases, `policy.json`, etc — is
    /// rendered at GETATTR so `cat` sees a non-zero size. The old
    /// "skip if writable" gate broke these read-write files; the only
    /// real reason to skip is `is_read_side_effecting`, not the mode
    /// bit. RecordingHandler's `inbox` returns whatever was last
    /// written, so this test verifies the rendered bytes are visible.
    #[tokio::test]
    async fn getattr_renders_writable_readable_file() {
        let recorder = RecordingHandler::new();
        recorder.writes.lock().push(b"hello\n".to_vec());
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();
        let attrs = fs.getattr(&ctx, &inbox).await.unwrap();
        assert_eq!(attrs.size, b"hello\n".len() as u64);
        assert_eq!(attrs.mode & 0o777, 0o644);
    }

    /// Regression: a write through the mount must invalidate the render cache,
    /// so a follow-up GETATTR/READ reflects the new bytes instead of the
    /// pre-write render still cached within `RENDER_CACHE_TTL`.
    #[tokio::test]
    async fn write_invalidates_render_cache() {
        let recorder = RecordingHandler::new();
        recorder.writes.lock().push(b"hello\n".to_vec());
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let inbox = fs.lookup(&ctx, &dir, "inbox").await.unwrap();

        // Populate the render cache: GETATTR renders + caches "hello\n".
        assert_eq!(
            fs.getattr(&ctx, &inbox).await.unwrap().size,
            b"hello\n".len() as u64
        );

        // Overwrite through the mount (complete FILE_SYNC write flushes to VFS).
        let new = b"GOODBYE WORLD\n";
        fs.write(
            &ctx,
            &inbox,
            0,
            Bytes::copy_from_slice(new),
            WriteStability::FileSync,
        )
        .await
        .unwrap();

        // Pre-fix these would still see the cached "hello\n".
        assert_eq!(
            fs.getattr(&ctx, &inbox).await.unwrap().size,
            new.len() as u64,
            "GETATTR served a stale cached size after write"
        );
        assert_eq!(
            &fs.read(&ctx, &inbox, 0, 4096).await.unwrap().data[..],
            new,
            "READ served stale cached bytes after write"
        );
    }

    #[derive(Clone, Copy)]
    enum TestReadResult {
        Backend,
        NotFound,
        Empty,
    }

    struct ClassifiedReadHandler {
        result: TestReadResult,
        size_hint: u64,
        reads: parking_lot::Mutex<u32>,
    }

    impl ClassifiedReadHandler {
        fn new(result: TestReadResult) -> Arc<Self> {
            Arc::new(Self {
                result,
                size_hint: 0,
                reads: parking_lot::Mutex::new(0),
            })
        }

        fn with_size_hint(result: TestReadResult, size_hint: u64) -> Arc<Self> {
            Arc::new(Self {
                result,
                size_hint,
                reads: parking_lot::Mutex::new(0),
            })
        }

        fn read_count(&self) -> u32 {
            *self.reads.lock()
        }
    }

    #[async_trait]
    impl Handler for ClassifiedReadHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [name] if name == "value" => Ok(Entry::file("value").with_size(self.size_hint)),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }

        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            *self.reads.lock() += 1;
            match self.result {
                TestReadResult::Backend => Err(HandlerError::Backend("offline".into())),
                TestReadResult::NotFound => Err(HandlerError::NotFound("missing".into())),
                TestReadResult::Empty => Ok(Vec::new()),
            }
        }

        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::file("value").with_size(self.size_hint)])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    async fn classified_read_handle(handler: Arc<ClassifiedReadHandler>) -> (BloomFs, BloomHandle) {
        let vfs = Vfs::builder().mount("box", handler).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let value = fs.lookup(&ctx, &dir, "value").await.unwrap();
        (fs, value)
    }

    #[tokio::test]
    async fn getattr_backend_render_error_returns_io_without_followup_read() {
        let handler = ClassifiedReadHandler::new(TestReadResult::Backend);
        let (fs, value) = classified_read_handle(handler.clone()).await;
        let error = fs.getattr(&fake_ctx(), &value).await.unwrap_err();
        assert_eq!(error, FsError::Io);
        assert_eq!(handler.read_count(), 1);
    }

    #[tokio::test]
    async fn getattr_backend_error_uses_local_size_hint_without_caching_the_error() {
        let handler = ClassifiedReadHandler::with_size_hint(TestReadResult::Backend, 410);
        let (fs, value) = classified_read_handle(handler.clone()).await;
        let attrs = fs.getattr(&fake_ctx(), &value).await.unwrap();
        assert_eq!(attrs.size, 410);
        assert_eq!(handler.read_count(), 1);

        let error = fs.read(&fake_ctx(), &value, 0, 1024).await.unwrap_err();
        assert_eq!(error, FsError::Io);
        assert_eq!(handler.read_count(), 2);
    }

    #[tokio::test]
    async fn getattr_not_found_render_error_preserves_not_found() {
        let handler = ClassifiedReadHandler::new(TestReadResult::NotFound);
        let (fs, value) = classified_read_handle(handler.clone()).await;
        let error = fs.getattr(&fake_ctx(), &value).await.unwrap_err();
        assert_eq!(error, FsError::NotFound);
        assert_eq!(handler.read_count(), 1);
    }

    #[tokio::test]
    async fn getattr_successful_empty_render_is_a_real_empty_file() {
        let handler = ClassifiedReadHandler::new(TestReadResult::Empty);
        let (fs, value) = classified_read_handle(handler.clone()).await;
        let attrs = fs.getattr(&fake_ctx(), &value).await.unwrap();
        assert_eq!(attrs.size, 0);
        assert_eq!(handler.read_count(), 1);
    }

    /// Handler exposing a writable file whose `read` errors out — the
    /// "write-only sink" pattern (outbox controls, watch/new). GETATTR
    /// must succeed with `size = 0`, *not* surface the read error.
    #[derive(Default)]
    struct WriteOnlySinkHandler;
    #[async_trait]
    impl Handler for WriteOnlySinkHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "confirm" => Ok(Entry::writable_file("confirm")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Err(HandlerError::NotAFile(p.to_string_path()))
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::writable_file("confirm")])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// Bug #1 follow-up: a writable file whose backend rejects reads
    /// must not fail GETATTR — falls through with `size = 0`.
    #[tokio::test]
    async fn getattr_handles_write_only_sink_without_eio() {
        let vfs = Vfs::builder()
            .mount("box", Arc::new(WriteOnlySinkHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let confirm = fs.lookup(&ctx, &dir, "confirm").await.unwrap();
        let attrs = fs.getattr(&ctx, &confirm).await.unwrap();
        assert_eq!(attrs.size, 0);
        assert_eq!(attrs.mode & 0o777, 0o644);
    }

    /// A command sink whose read explains what to write.
    #[derive(Default)]
    struct HelpSinkHandler(parking_lot::Mutex<Vec<Vec<u8>>>);
    #[async_trait]
    impl Handler for HelpSinkHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "send.tx" => Ok(Entry::writable_file("send.tx")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, _: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Ok(b"Write a body to `send.tx`.\n".to_vec())
        }
        async fn write(&self, _: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            self.0.lock().push(data.to_vec());
            Ok(())
        }
        async fn list(&self, _: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            Ok(vec![Entry::writable_file("send.tx")])
        }
        fn is_write_sink(&self, p: &VfsPath) -> bool {
            matches!(p.segments(), [s] if s == "send.tx")
        }
    }

    /// An append writes at the size GETATTR reports. A sink that reads as
    /// help must report 0, or the append lands after the help and the
    /// synchronous write is refused as incomplete.
    #[tokio::test]
    async fn help_sink_reports_size_zero_so_an_append_dispatches() {
        let sink = Arc::new(HelpSinkHandler::default());
        let vfs = Vfs::builder().mount("box", sink.clone()).build();
        let fs = BloomFs::new(vfs.clone());
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let send = fs.lookup(&ctx, &dir, "send.tx").await.unwrap();
        let path = VfsPath::parse("/box/send.tx").unwrap();
        assert!(!vfs.read(&path).await.unwrap().is_empty());

        let size = fs.getattr(&ctx, &send).await.unwrap().size;
        assert_eq!(size, 0);
        let body = b"send 1 ETH to 0x0000000000000000000000000000000000000001\n";
        fs.write(
            &ctx,
            &send,
            size,
            Bytes::copy_from_slice(body),
            WriteStability::FileSync,
        )
        .await
        .unwrap();
        assert_eq!(*sink.0.lock(), vec![body.to_vec()]);
    }

    #[tokio::test]
    async fn write_only_sink_followup_read_preserves_not_a_file_mapping() {
        let vfs = Vfs::builder()
            .mount("box", Arc::new(WriteOnlySinkHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let confirm = fs.lookup(&ctx, &dir, "confirm").await.unwrap();

        let attrs = fs.getattr(&ctx, &confirm).await.unwrap();
        assert_eq!(attrs.size, 0);
        let err = fs.read(&ctx, &confirm, 0, 1024).await.unwrap_err();
        assert_eq!(err, FsError::IsDirectory);
    }

    /// Models a Petal parameterized writable route such as
    /// `deployments/<wallet>/<index>/<id>.json`: LOOKUP reports every name
    /// as an existing writable file (the route matches it), but READ fails
    /// with NotFound until a WRITE has created the record.
    #[derive(Default)]
    struct UnwrittenRecordHandler {
        records: parking_lot::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }
    #[async_trait]
    impl Handler for UnwrittenRecordHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [name] => Ok(Entry::writable_file(name)),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            self.records
                .lock()
                .get(&p.to_string_path())
                .cloned()
                .ok_or_else(|| HandlerError::NotFound(p.to_string_path()))
        }
        async fn write(&self, p: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            self.records
                .lock()
                .insert(p.to_string_path(), data.to_vec());
            Ok(())
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(Vec::new())
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// Regression: `printf '{...}' > <petal>/deployments/<w>/<i>/<id>.json`
    /// failed with EIO. NFS OPEN(create) finds the name via LOOKUP, so it
    /// never calls CREATE; it then fetches the opened file's attributes, and
    /// GETATTR rendered the not-yet-written record, got a backend error and
    /// failed the OPEN with NFS4ERR_IO. A writable file whose render fails
    /// must still report attributes so the client can write it.
    #[tokio::test]
    async fn open_for_write_of_unwritten_writable_record_does_not_eio() {
        let handler = Arc::new(UnwrittenRecordHandler::default());
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let record = fs.lookup(&ctx, &dir, "new.json").await.unwrap();

        // OPEN's post-lookup attribute fetch.
        let attrs = fs.getattr(&ctx, &record).await.unwrap();
        assert_eq!(attrs.size, 0);
        assert_eq!(attrs.mode & 0o777, 0o644);
        // O_TRUNC arrives as SETATTR(size = 0), which also reports attrs.
        let attrs = fs
            .setattr(&ctx, &record, &SetAttrs::default())
            .await
            .unwrap();
        assert_eq!(attrs.size, 0);

        let body = br#"{"chain":"anvil"}"#;
        fs.write(
            &ctx,
            &record,
            0,
            Bytes::copy_from_slice(body),
            WriteStability::FileSync,
        )
        .await
        .unwrap();
        assert_eq!(
            handler.records.lock().get("/new.json").map(Vec::as_slice),
            Some(&body[..])
        );
        // The render error was not cached: the written record is visible.
        assert_eq!(
            fs.getattr(&ctx, &record).await.unwrap().size,
            body.len() as u64
        );
        assert_eq!(
            &fs.read(&ctx, &record, 0, 4096).await.unwrap().data[..],
            body
        );
    }

    /// A READ of an unwritten writable record still surfaces NotFound; only
    /// GETATTR falls back to the entry's size.
    #[tokio::test]
    async fn unwritten_writable_record_read_still_reports_render_error() {
        let vfs = Vfs::builder()
            .mount("box", Arc::new(UnwrittenRecordHandler::default()))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let record = fs.lookup(&ctx, &dir, "new.json").await.unwrap();
        assert_eq!(fs.getattr(&ctx, &record).await.unwrap().size, 0);
        let error = fs.read(&ctx, &record, 0, 4096).await.unwrap_err();
        assert_eq!(error, FsError::NotFound);
    }

    /// A transient backend/RPC error on a writable file must still fail
    /// GETATTR instead of being swallowed as size = 0.
    #[tokio::test]
    async fn writable_file_backend_render_error_still_fails_getattr() {
        struct FailingWritableHandler;
        #[async_trait]
        impl Handler for FailingWritableHandler {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                match p.segments() {
                    [] => Ok(Entry::dir("")),
                    [name] => Ok(Entry::writable_file(name)),
                    _ => Err(HandlerError::NotFound(p.to_string_path())),
                }
            }
            async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                Err(HandlerError::Backend("rpc timeout".into()))
            }
            async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                if p.is_root() {
                    Ok(Vec::new())
                } else {
                    Err(HandlerError::NotADir(p.to_string_path()))
                }
            }
        }

        let vfs = Vfs::builder()
            .mount("box", Arc::new(FailingWritableHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let record = fs.lookup(&ctx, &dir, "state.json").await.unwrap();
        let error = fs.getattr(&ctx, &record).await.unwrap_err();
        assert_eq!(error, FsError::Io);
    }

    /// A writable file that existed at LOOKUP time but was deleted before
    /// GETATTR (so fresh `vfs.lookup` returns NotFound) must fail GETATTR
    /// with NotFound instead of reporting stale size 0.
    #[tokio::test]
    async fn deleted_writable_file_returns_not_found_on_getattr() {
        struct EphemeralWritableHandler {
            present: std::sync::atomic::AtomicBool,
        }
        #[async_trait]
        impl Handler for EphemeralWritableHandler {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                match p.segments() {
                    [] => Ok(Entry::dir("")),
                    [s] if s == "override.json"
                        && self.present.load(std::sync::atomic::Ordering::SeqCst) =>
                    {
                        Ok(Entry::writable_file("override.json"))
                    }
                    _ => Err(HandlerError::NotFound(p.to_string_path())),
                }
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if self.present.load(std::sync::atomic::Ordering::SeqCst) {
                    Ok(b"{}".to_vec())
                } else {
                    Err(HandlerError::NotFound(p.to_string_path()))
                }
            }
            async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                if p.is_root() {
                    Ok(Vec::new())
                } else {
                    Err(HandlerError::NotADir(p.to_string_path()))
                }
            }
        }

        let handler = Arc::new(EphemeralWritableHandler {
            present: std::sync::atomic::AtomicBool::new(true),
        });
        let vfs = Vfs::builder().mount("box", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let record = fs.lookup(&ctx, &dir, "override.json").await.unwrap();

        handler
            .present
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let error = fs.getattr(&ctx, &record).await.unwrap_err();
        assert_eq!(error, FsError::NotFound);
    }

    /// Handler that exposes a read-only file whose `read` actually
    /// performs a side effect (signing, broadcast, etc.) and overrides
    /// `is_read_side_effecting` to flag the path. The adapter must
    /// honour that flag and skip the GETATTR-time render.
    #[derive(Default)]
    struct SideEffectingReadHandler {
        reads: parking_lot::Mutex<u32>,
    }
    impl SideEffectingReadHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn read_count(&self) -> u32 {
            *self.reads.lock()
        }
    }
    #[async_trait]
    impl Handler for SideEffectingReadHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "trigger" => Ok(Entry::file("trigger")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            *self.reads.lock() += 1;
            Ok(b"signed!\n".to_vec())
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::file("trigger")])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
        fn is_read_side_effecting(&self, p: &VfsPath) -> bool {
            matches!(p.segments(), [s] if s == "trigger")
        }
    }

    /// Bug #1 acceptance + safety gate: even a read-only-mode file must
    /// NOT be rendered at GETATTR if `is_read_side_effecting` is true.
    /// Without this gate, a kernel-issued `stat` would silently sign /
    /// broadcast, which is the canonical failure mode for the wallets
    /// `sign/<msg>` family.
    #[tokio::test]
    async fn getattr_skips_render_for_side_effecting_file() {
        let h = SideEffectingReadHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let trigger = fs.lookup(&ctx, &dir, "trigger").await.unwrap();
        let attrs = fs.getattr(&ctx, &trigger).await.unwrap();
        assert_eq!(
            h.read_count(),
            0,
            "side-effecting read must not be triggered by GETATTR"
        );
        assert_eq!(
            attrs.size, 0,
            "side-effecting file must report size=0 at GETATTR"
        );
    }

    /// Bug #1 acceptance: a GETATTR followed immediately by a READ on
    /// the same path returns exactly the rendered bytes — no NUL padding
    /// up to a sentinel size, no second render — because the mount-side
    /// cache populated by GETATTR serves the READ.
    #[tokio::test]
    async fn getattr_then_read_returns_same_bytes_no_padding() {
        let recorder = RecordingHandler::new();
        let vfs = Vfs::builder().mount("box", recorder.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let readme = fs.lookup(&ctx, &dir, "readme").await.unwrap();
        let attrs = fs.getattr(&ctx, &readme).await.unwrap();
        let body = b"static read-only body\n";
        assert_eq!(attrs.size, body.len() as u64);
        // Read enough to cover the whole body and verify no padding.
        let r = fs.read(&ctx, &readme, 0, 1024).await.unwrap();
        assert_eq!(
            &r.data[..],
            body,
            "READ must return exactly the rendered bytes"
        );
        assert!(r.eof, "READ must report EOF at the rendered size");
        assert_eq!(r.data.len() as u64, attrs.size);
    }

    /// Handler that counts reads and emits a deterministic body. Used to
    /// verify in-flight render dedup: concurrent GETATTR calls on the
    /// same path must coalesce onto a single `vfs.read`.
    #[derive(Default)]
    struct CountingReadHandler {
        reads: parking_lot::Mutex<u32>,
    }
    impl CountingReadHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn read_count(&self) -> u32 {
            *self.reads.lock()
        }
    }
    #[async_trait]
    impl Handler for CountingReadHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "slow" => Ok(Entry::file("slow")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            *self.reads.lock() += 1;
            // Yield once so concurrent callers all reach the in-flight
            // map before the future resolves. Real backends (RPC etc.)
            // await on network I/O; this single yield is enough to
            // simulate the same race window in unit tests.
            tokio::task::yield_now().await;
            Ok(b"deduped\n".to_vec())
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::file("slow")])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// Bug #1 acceptance: N concurrent GETATTRs against the same path
    /// must coalesce onto exactly one `vfs.read`. Without dedup, a
    /// thundering-herd of clients (or kernel retry storms) could trigger
    /// N parallel renders for an expensive leaf like `error.json`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_getattrs_dedup_to_one_render() {
        let h = CountingReadHandler::new();
        let vfs = Vfs::builder().mount("box", h.clone()).build();
        let fs = Arc::new(BloomFs::new(vfs));
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let slow = fs.lookup(&ctx, &dir, "slow").await.unwrap();
        let mut handles = Vec::new();
        for _ in 0..16 {
            let fs = fs.clone();
            let slow = slow.clone();
            handles.push(tokio::spawn(async move {
                let ctx = fake_ctx();
                fs.getattr(&ctx, &slow).await
            }));
        }
        for h in handles {
            let attrs = h.await.unwrap().unwrap();
            assert_eq!(attrs.size, b"deduped\n".len() as u64);
        }
        let count = h.read_count();
        assert!(
            count <= 4,
            "expected near-zero dedup overhead; got {} reads for 16 concurrent GETATTRs",
            count
        );
    }

    /// Handler whose `read` never resolves. Used to verify the render
    /// timeout path returns EIO rather than hanging the kernel.
    struct NeverResolvesHandler;
    #[async_trait]
    impl Handler for NeverResolvesHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments() {
                [] => Ok(Entry::dir("")),
                [s] if s == "wedged" => Ok(Entry::file("wedged")),
                _ => Err(HandlerError::NotFound(p.to_string_path())),
            }
        }
        async fn read(&self, _p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            std::future::pending::<()>().await;
            unreachable!()
        }
        async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if p.is_root() {
                Ok(vec![Entry::file("wedged")])
            } else {
                Err(HandlerError::NotADir(p.to_string_path()))
            }
        }
    }

    /// A render that never resolves fails GETATTR with EIO. Reporting a
    /// successful zero-byte file would let clients skip READ and hide the
    /// timeout entirely.
    #[tokio::test(start_paused = true)]
    async fn render_timeout_fails_getattr_with_eio() {
        let vfs = Vfs::builder()
            .mount("box", Arc::new(NeverResolvesHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "box").await.unwrap();
        let wedged = fs.lookup(&ctx, &dir, "wedged").await.unwrap();

        // Drive the GETATTR concurrently with a clock advance past the
        // render timeout so the timer fires deterministically.
        let getattr = tokio::spawn({
            let fs = std::sync::Arc::new(fs);
            let wedged = wedged.clone();
            async move {
                let ctx = fake_ctx();
                fs.getattr(&ctx, &wedged).await
            }
        });
        // Yield once so the spawned getattr enters the render future.
        tokio::task::yield_now().await;
        tokio::time::advance(RENDER_TIMEOUT + Duration::from_secs(1)).await;
        let error = getattr.await.unwrap().unwrap_err();
        assert_eq!(error, FsError::Io);
    }

    /// Bug #2 acceptance: kernel-supplied path components arrive as
    /// percent-encoded bytes (the kernel only splits on `/`), so the
    /// adapter must decode them before constructing `VfsPath`. A
    /// handler that echoes its received segment proves the decoded
    /// bytes — not the literal `%20` form — reach the VFS.
    struct EchoSegmentHandler;

    #[async_trait]
    impl Handler for EchoSegmentHandler {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            if p.is_root() {
                return Ok(Entry::dir(""));
            }
            // Any non-root path is a file whose name matches the last
            // segment. Reading it returns that segment's bytes.
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            let last = p
                .segments()
                .last()
                .cloned()
                .ok_or_else(|| HandlerError::NotAFile(p.to_string_path()))?;
            Ok(last.into_bytes())
        }
        async fn list(&self, _p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn lookup_percent_decodes_space() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(EchoSegmentHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "echo").await.unwrap();
        // Kernel hands us the literal bytes "hello%20world".
        let leaf = fs.lookup(&ctx, &dir, "hello%20world").await.unwrap();
        let r = fs.read(&ctx, &leaf, 0, 1024).await.unwrap();
        assert_eq!(&r.data[..], b"hello world");
    }

    #[tokio::test]
    async fn lookup_decodes_literal_percent_round_trip() {
        // `%25` -> `%`, so the segment "100%25done" decodes to "100%done".
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(EchoSegmentHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "echo").await.unwrap();
        let leaf = fs.lookup(&ctx, &dir, "100%25done").await.unwrap();
        let r = fs.read(&ctx, &leaf, 0, 1024).await.unwrap();
        assert_eq!(&r.data[..], b"100%done");
    }

    #[test]
    fn listed_names_decode_to_their_segment() {
        for segment in ["plain", "100%done", "%25", "a/b", "nul\0byte", "é%/"] {
            let listed = listed_name(segment);
            assert!(!listed.contains(['/', '\0']), "{listed}");
            assert_eq!(percent_decode_segment(&listed).unwrap(), segment);
        }
    }

    #[tokio::test]
    async fn listed_directory_parent_preserves_encoded_segments() {
        struct NestedHandler;
        #[async_trait]
        impl Handler for NestedHandler {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                match path.segments() {
                    [] => Ok(Entry::dir("")),
                    [name] if name == "a/b%" => Ok(Entry::dir(name)),
                    [name, child] if name == "a/b%" && child == "child" => Ok(Entry::dir(child)),
                    _ => Err(HandlerError::not_found(path.to_string_path())),
                }
            }
            async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                match path.segments() {
                    [] => Ok(vec![Entry::dir("a/b%")]),
                    [name] if name == "a/b%" => Ok(vec![Entry::dir("child")]),
                    _ => Err(HandlerError::not_found(path.to_string_path())),
                }
            }
        }
        let vfs = Vfs::builder()
            .mount("nested", Arc::new(NestedHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let root = fs.lookup(&ctx, &BloomHandle::Root, "nested").await.unwrap();
        let entries = fs.readdir(&ctx, &root, 0, 100, true).await.unwrap();
        assert_eq!(entries.entries[0].name, "a%2Fb%25");
        let directory = fs
            .lookup(&ctx, &root, &entries.entries[0].name)
            .await
            .unwrap();
        assert_eq!(directory, entries.entries[0].handle);
        let children = fs.readdir(&ctx, &directory, 0, 100, true).await.unwrap();
        let child = fs
            .lookup(&ctx, &directory, &children.entries[0].name)
            .await
            .unwrap();
        let parent = fs.parent(&ctx, &child).await.unwrap().unwrap();
        assert_eq!(parent, directory);
        // The returned parent must still address the same handler directory.
        let again = fs.lookup(&ctx, &parent, "child").await.unwrap();
        assert_eq!(again, child);
        assert_eq!(fs.parent(&ctx, &parent).await.unwrap(), Some(root));
    }

    #[tokio::test]
    async fn lookup_rejects_malformed_percent_escape() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(EchoSegmentHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs.lookup(&ctx, &BloomHandle::Root, "echo").await.unwrap();
        // `%2` is truncated; `%ZZ` has bad hex; both should map to
        // InvalidInput rather than passing through to the VFS.
        let err = fs.lookup(&ctx, &dir, "ab%2").await.unwrap_err();
        assert!(matches!(err, FsError::InvalidInput));
        let err = fs.lookup(&ctx, &dir, "ab%ZZ").await.unwrap_err();
        assert!(matches!(err, FsError::InvalidInput));
    }

    fn temp_addressbook_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "bloom-mount-ab-{label}-{}-{nanos}.toml",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn addressbook_missing_alias_lookup_returns_enoent() {
        let path = temp_addressbook_path("missing");
        let ab = Arc::new(bloom_vfs::handlers::AddressBookHandler::open(&path).unwrap());
        let vfs = Vfs::builder().mount("addressbook", ab).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs
            .lookup(&ctx, &BloomHandle::Root, "addressbook")
            .await
            .unwrap();

        // `test -e` / `cat` on an unwritten alias sends LOOKUP and must see
        // ENOENT rather than a phantom empty file.
        assert_eq!(
            fs.lookup(&ctx, &dir, "mistyped").await.unwrap_err(),
            FsError::NotFound
        );
        assert_eq!(
            fs.lookup(&ctx, &dir, "bad alias").await.unwrap_err(),
            FsError::NotFound
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn addressbook_create_write_round_trip_through_nfs_ops() {
        let path = temp_addressbook_path("create");
        let ab = Arc::new(bloom_vfs::handlers::AddressBookHandler::open(&path).unwrap());
        let vfs = Vfs::builder().mount("addressbook", ab).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs
            .lookup(&ctx, &BloomHandle::Root, "addressbook")
            .await
            .unwrap();

        // 1. LOOKUP on new alias returns ENOENT, prompting OPEN(CREATE).
        assert_eq!(
            fs.lookup(&ctx, &dir, "alice").await.unwrap_err(),
            FsError::NotFound
        );

        // 2. OPEN(CREATE): embednfs calls create -> getattr -> open(write=true).
        let created = fs
            .create(
                &ctx,
                &dir,
                "alice",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(created.attrs.size, 0);
        assert_eq!(created.attrs.mode, 0o644);

        let attrs_after_create = fs.getattr(&ctx, &created.handle).await.unwrap();
        assert_eq!(attrs_after_create.size, 0);

        fs.open_support()
            .unwrap()
            .open(
                &ctx,
                &created.handle,
                OpenRequest {
                    read: false,
                    write: true,
                },
            )
            .await
            .unwrap();

        // Shell redirect `>` may issue SETATTR(size=0) before WRITE.
        let attrs_after_trunc = fs
            .setattr(
                &ctx,
                &created.handle,
                &SetAttrs {
                    size: Some(0),
                    ..SetAttrs::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(attrs_after_trunc.size, 0);

        // Before any WRITE, LOOKUP still reports ENOENT (no phantom file).
        assert_eq!(
            fs.lookup(&ctx, &dir, "alice").await.unwrap_err(),
            FsError::NotFound
        );

        // 3. WRITE + CLOSE persists the alias.
        let body = b"0x000000000000000000000000000000000000beef\n";
        let res = fs
            .write(
                &ctx,
                &created.handle,
                0,
                Bytes::from_static(body),
                WriteStability::FileSync,
            )
            .await
            .unwrap();
        assert_eq!(res.written as usize, body.len());
        fs.close_support()
            .unwrap()
            .close(&ctx, &created.handle)
            .await
            .unwrap();

        // 4. Subsequent LOOKUP + GETATTR + READ returns the checksummed address.
        let looked_up = fs.lookup(&ctx, &dir, "alice").await.unwrap();
        let attrs = fs.getattr(&ctx, &looked_up).await.unwrap();
        let expected = b"0x000000000000000000000000000000000000bEEF\n";
        assert_eq!(attrs.size, expected.len() as u64);
        let read = fs.read(&ctx, &looked_up, 0, 4096).await.unwrap();
        assert_eq!(&read.data[..], expected);
        assert!(read.eof);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn addressbook_create_without_write_leaves_no_phantom_file() {
        let path = temp_addressbook_path("ghost");
        let ab = Arc::new(bloom_vfs::handlers::AddressBookHandler::open(&path).unwrap());
        let vfs = Vfs::builder().mount("addressbook", ab).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let dir = fs
            .lookup(&ctx, &BloomHandle::Root, "addressbook")
            .await
            .unwrap();

        let created = fs
            .create(
                &ctx,
                &dir,
                "ghost",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(fs.getattr(&ctx, &created.handle).await.unwrap().size, 0);
        fs.close_support()
            .unwrap()
            .close(&ctx, &created.handle)
            .await
            .unwrap();

        assert_eq!(
            fs.lookup(&ctx, &dir, "ghost").await.unwrap_err(),
            FsError::NotFound
        );
        assert_eq!(
            fs.getattr(&ctx, &created.handle).await.unwrap_err(),
            FsError::NotFound
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Mock of a writable parameterized Petal route (`/records/<id>`) that:
    /// - returns `NotFound` from `lookup` and `read` until written, and
    /// - validates its body on `write` (rejecting empty or non-JSON payloads).
    #[derive(Default)]
    struct ValidatingPetalRouteHandler {
        records: parking_lot::RwLock<HashMap<String, Vec<u8>>>,
        write_calls: AtomicU64,
    }

    #[async_trait]
    impl Handler for ValidatingPetalRouteHandler {
        async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
            match path.segments() {
                [] => Ok(Entry::dir("")),
                [dir] if dir == "records" => Ok(Entry::dir("records")),
                [dir, id] if dir == "records" => {
                    if self.records.read().contains_key(id) {
                        Ok(Entry::writable_file(id))
                    } else {
                        Err(HandlerError::NotFound(path.to_string_path()))
                    }
                }
                _ => Err(HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match path.segments() {
                [dir, id] if dir == "records" => self
                    .records
                    .read()
                    .get(id)
                    .cloned()
                    .ok_or_else(|| HandlerError::NotFound(path.to_string_path())),
                _ => Err(HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn write(&self, path: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            match path.segments() {
                [dir, id] if dir == "records" => {
                    let trimmed = std::str::from_utf8(data)
                        .map_err(|e| HandlerError::invalid(e.to_string()))?
                        .trim();
                    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
                        return Err(HandlerError::invalid("expected JSON object body"));
                    }
                    self.records.write().insert(id.clone(), data.to_vec());
                    Ok(())
                }
                _ => Err(HandlerError::PermissionDenied),
            }
        }

        async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            match path.segments() {
                [] => Ok(vec![Entry::dir("records")]),
                [dir] if dir == "records" => Ok(self
                    .records
                    .read()
                    .keys()
                    .map(|k| Entry::writable_file(k))
                    .collect()),
                _ => Err(HandlerError::NotADir(path.to_string_path())),
            }
        }
    }

    #[tokio::test]
    async fn validating_petal_route_create_does_not_send_zero_byte_write() {
        let handler = Arc::new(ValidatingPetalRouteHandler::default());
        let vfs = Vfs::builder().mount("petal", handler.clone()).build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let root = fs.lookup(&ctx, &BloomHandle::Root, "petal").await.unwrap();
        let records = fs.lookup(&ctx, &root, "records").await.unwrap();

        // Missing record returns ENOENT on LOOKUP.
        assert_eq!(
            fs.lookup(&ctx, &records, "rec1").await.unwrap_err(),
            FsError::NotFound
        );

        // CREATE succeeds without calling Handler::write with an empty body.
        let created = fs
            .create(
                &ctx,
                &records,
                "rec1",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(handler.write_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs.getattr(&ctx, &created.handle).await.unwrap().size, 0);
        fs.open_support()
            .unwrap()
            .open(
                &ctx,
                &created.handle,
                OpenRequest {
                    read: false,
                    write: true,
                },
            )
            .await
            .unwrap();

        // Unstable WRITE + COMMIT + CLOSE delivers the JSON body once.
        let json = br#"{"amount":"100"}"#;
        fs.write(
            &ctx,
            &created.handle,
            0,
            Bytes::from_static(json),
            WriteStability::Unstable,
        )
        .await
        .unwrap();
        fs.commit_support()
            .unwrap()
            .commit(&ctx, &created.handle, 0, 0)
            .await
            .unwrap();
        fs.close_support()
            .unwrap()
            .close(&ctx, &created.handle)
            .await
            .unwrap();
        assert_eq!(handler.write_calls.load(Ordering::SeqCst), 1);

        // Record now exists on LOOKUP, GETATTR reports real size, READ returns it.
        let found = fs.lookup(&ctx, &records, "rec1").await.unwrap();
        assert_eq!(
            fs.getattr(&ctx, &found).await.unwrap().size,
            json.len() as u64
        );
        let read = fs.read(&ctx, &found, 0, 4096).await.unwrap();
        assert_eq!(&read.data[..], json);
        assert!(read.eof);

        // Invalid payload after CREATE is rejected and leaves no record behind.
        let bad = fs
            .create(
                &ctx,
                &records,
                "rec2",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            fs.write(
                &ctx,
                &bad.handle,
                0,
                Bytes::from_static(b"not-json"),
                WriteStability::FileSync,
            )
            .await
            .unwrap_err(),
            FsError::InvalidInput
        );
        fs.close_support()
            .unwrap()
            .close(&ctx, &bad.handle)
            .await
            .unwrap();
        assert_eq!(
            fs.lookup(&ctx, &records, "rec2").await.unwrap_err(),
            FsError::NotFound
        );
    }

    #[tokio::test]
    async fn create_directly_under_root_is_denied() {
        let vfs = Vfs::builder()
            .mount("echo", Arc::new(EchoSegmentHandler))
            .build();
        let fs = BloomFs::new(vfs);
        let ctx = fake_ctx();
        let err = fs
            .create(
                &ctx,
                &BloomHandle::Root,
                "bogus",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, FsError::PermissionDenied);
    }
}
