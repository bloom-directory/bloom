//! The MCP tool catalog: one tool per canonical VFS command.
//!
//! Each tool is a thin adapter — it copies the caller's arguments into the
//! daemon's JSON-RPC params and shapes the reply into MCP content. Argument
//! validation enforces the advertised payload shape and size limits. VFS
//! authorization and domain errors remain the daemon's responsibility.

pub const MAX_WRITE_BYTES: usize = 1024 * 1024;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use serde_json::{Map, Value, json};

use crate::backend::{DAEMON_UNREACHABLE_CODE, VfsCommandError, VfsCommands, VfsMethod};

/// URI scheme for VFS paths exposed as MCP resources: `bloom:///status/health`.
pub const RESOURCE_SCHEME: &str = "bloom://";

/// Characters a VFS path segment may legitimately contain that would change
/// how an RFC 3986 parser reads the URI: the generic delimiters that end a
/// path (`?`, `#`), the segment separator itself, the escape character, and
/// everything a URL parser is entitled to normalise or reject. Encoding this
/// set — and nothing else — keeps `bloom:///docs/README.md` readable while
/// making `a/b`, `a#b`, `a?b`, `100%`, and `two words` round-trip exactly.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b'%')
    .add(b'/')
    .add(b'?')
    .add(b'#')
    .add(b'[')
    .add(b']')
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// A tool the MCP server advertises, bound to the VFS command it proxies.
#[derive(Clone, Copy, Debug)]
pub struct ToolSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub method: VfsMethod,
    /// `readOnlyHint`: true only when *every* path the tool can reach is inert.
    /// `list` and `lookup` qualify; `read` does not, because a handler may
    /// declare a path's read side-effecting (a Petal route can). The daemon
    /// audits those regardless of which client asks, but a client that trusts
    /// `readOnlyHint` would skip its confirmation prompt. (The wallet outbox
    /// controls are not the reason: they are write-only sinks.)
    pub read_only: bool,
    /// `destructiveHint`, only meaningful when [`Self::read_only`] is false.
    /// Writes are staged and confirmable, but they are the surface that moves
    /// value, so they claim the conservative hint; a side-effecting read
    /// produces artifacts rather than overwriting them.
    pub destructive: bool,
}

/// Every VFS capability reachable from the public CLI/IPC surface.
pub const TOOLS: [ToolSpec; 5] = [
    ToolSpec {
        name: "vfs_list",
        title: "List a Bloom VFS directory",
        description: "List the children of a Bloom VFS directory. Equivalent to `bloom vfs ls <path>`; returns one entry per child with its name, kind (dir/file/symlink), size, POSIX mode, symlink target, and modification time. Start at `/` to discover the available subtrees.",
        method: VfsMethod::List,
        read_only: true,
        destructive: false,
    },
    ToolSpec {
        name: "vfs_read",
        title: "Read a Bloom VFS file",
        description: "Read the bytes of a Bloom VFS file. Equivalent to `bloom vfs cat <path>`. UTF-8 content is returned as text; anything else is returned as a base64 blob. Most paths are inert data, but a handler may declare a path's read side-effecting. Call `vfs_stat` first — it reports `read_side_effecting` — and treat a true there as an action needing confirmation, not a fetch. Wallet outbox controls (`confirm`, `confirm.override`, `replace`, `cancel`) carry that flag too but are write-only sinks: reading one does not act, and only `vfs_write` confirms, replaces, or cancels.",
        method: VfsMethod::Read,
        read_only: false,
        destructive: true,
    },
    ToolSpec {
        name: "vfs_stat",
        title: "Stat a Bloom VFS path",
        description: "Return Bloom VFS metadata for a path without reading it. Equivalent to `bloom vfs stat <path>`: name, kind, size, POSIX mode, symlink target, modification time, and `read_side_effecting` — the handler's declaration that the path must not be read speculatively (a read that acts, or a write-only control such as a wallet outbox `confirm`). Always inert; safe to call before any read.",
        method: VfsMethod::Lookup,
        read_only: true,
        destructive: false,
    },
    ToolSpec {
        name: "vfs_write",
        title: "Write a Bloom VFS file",
        description: "Write bytes to a writable Bloom VFS path. Equivalent to `bloom vfs write <path>`. Supply either `text` (UTF-8) or `bytes_b64` (arbitrary bytes). Writes are audited and only a small set of injection points accept them; everything else fails with `permission denied`.",
        method: VfsMethod::Write,
        read_only: false,
        destructive: true,
    },
    ToolSpec {
        name: "vfs_write_then_stat",
        title: "Write a Bloom VFS file and stat its projection",
        description: "Write bytes to a writable Bloom VFS path and, under the daemon's mutation gate, stat the identity projection the write produced (for example writing `/requests/new` and reading back `/requests/latest`). Use this instead of a write followed by a separate stat when the projection identity matters.",
        method: VfsMethod::WriteWithLookup,
        read_only: false,
        destructive: true,
    },
];

pub fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|tool| tool.name == name)
}

/// A tool call that never reached the daemon: the client asked for something
/// this server does not expose, or sent arguments of the wrong JSON shape.
#[derive(Debug, PartialEq, Eq)]
pub enum ToolError {
    UnknownTool(String),
    InvalidArguments(String),
}

impl ToolError {
    pub fn message(&self) -> String {
        match self {
            ToolError::UnknownTool(name) => format!("unknown tool: {name}"),
            ToolError::InvalidArguments(detail) => format!("invalid tool arguments: {detail}"),
        }
    }
}

impl ToolSpec {
    /// The JSON Schema advertised in `tools/list`.
    pub fn input_schema(&self) -> Value {
        let path = json!({
            "type": "string",
            "description": "Absolute Bloom VFS path, for example `/status/health`.",
        });
        let text = json!({
            "type": "string",
            "maxLength": MAX_WRITE_BYTES,
            "description": "UTF-8 payload to write (at most 1 MiB encoded bytes). Mutually exclusive with `bytes_b64`.",
        });
        let bytes_b64 = json!({
            "type": "string",
            "maxLength": MAX_WRITE_BYTES.div_ceil(3) * 4,
            "description": "Standard base64 payload (at most 1 MiB decoded bytes). Mutually exclusive with `text`.",
        });
        match self.method {
            VfsMethod::List => json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute Bloom VFS directory path. Defaults to the VFS root.",
                        "default": "/",
                    },
                },
                "additionalProperties": false,
            }),
            VfsMethod::Read | VfsMethod::ReadInert | VfsMethod::Lookup => json!({
                "type": "object",
                "properties": { "path": path },
                "required": ["path"],
                "additionalProperties": false,
            }),
            VfsMethod::Write => json!({
                "type": "object",
                "properties": { "path": path, "text": text, "bytes_b64": bytes_b64 },
                "required": ["path"],
                "oneOf": [{"required": ["text"]}, {"required": ["bytes_b64"]}],
                "additionalProperties": false,
            }),
            VfsMethod::WriteWithLookup => json!({
                "type": "object",
                "properties": {
                    "path": path,
                    "text": text,
                    "bytes_b64": bytes_b64,
                    "projection_path": {
                        "type": "string",
                        "description": "Absolute Bloom VFS path of the projection to stat after the write, for example `/requests/latest`.",
                    },
                },
                "required": ["path", "projection_path"],
                "oneOf": [{"required": ["text"]}, {"required": ["bytes_b64"]}],
                "additionalProperties": false,
            }),
        }
    }

    /// The `tools/list` entry for this tool.
    pub fn descriptor(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema(),
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": false,
                "openWorldHint": true,
            },
        })
    }
}

/// Translate a `tools/call` into its canonical VFS command, run it, and shape
/// the reply. `Ok` carries a `tools/call` result — including the `isError: true`
/// form when the daemon rejected the command, which is how MCP reports tool
/// failures without collapsing them into transport errors.
pub async fn call(
    commands: &dyn VfsCommands,
    name: &str,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let tool = find(name).ok_or_else(|| ToolError::UnknownTool(name.to_owned()))?;
    let arguments = match arguments {
        Value::Null => Map::new(),
        Value::Object(map) => map.clone(),
        _ => {
            return Err(ToolError::InvalidArguments(
                "`arguments` must be an object".into(),
            ));
        }
    };
    let params = tool.params(&arguments)?;
    match commands.call(tool.method, params.clone()).await {
        Ok(result) => Ok(tool.success(&arguments, &params, result)),
        Err(error) => Ok(error_result(&error)),
    }
}

impl ToolSpec {
    /// The arguments this tool accepts, matching its advertised schema.
    fn accepted_arguments(&self) -> &'static [&'static str] {
        match self.method {
            VfsMethod::List | VfsMethod::Read | VfsMethod::ReadInert | VfsMethod::Lookup => {
                &["path"]
            }
            VfsMethod::Write => &["path", "text", "bytes_b64"],
            VfsMethod::WriteWithLookup => &["path", "text", "bytes_b64", "projection_path"],
        }
    }

    /// Validate MCP payload constraints, then forward accepted keys verbatim.
    /// Path semantics and authorization remain the daemon's responsibility.
    fn params(&self, arguments: &Map<String, Value>) -> Result<Value, ToolError> {
        let accepted = self.accepted_arguments();
        let mut params = Map::new();
        for (key, value) in arguments {
            if !accepted.contains(&key.as_str()) {
                return Err(ToolError::InvalidArguments(format!(
                    "unexpected argument `{key}`"
                )));
            }
            let Value::String(value) = value else {
                return Err(ToolError::InvalidArguments(format!(
                    "`{key}` must be a string"
                )));
            };
            params.insert(key.clone(), Value::String(value.clone()));
        }
        // `vfs_list` mirrors the CLI's `ls` default of the VFS root; the other
        // tools let the daemon report a missing path in its own words.
        if self.method == VfsMethod::List && !params.contains_key("path") {
            params.insert("path".into(), Value::String("/".into()));
        }
        if matches!(self.method, VfsMethod::Write | VfsMethod::WriteWithLookup) {
            let text = params.get("text").and_then(Value::as_str);
            let encoded = params.get("bytes_b64").and_then(Value::as_str);
            let len = match (text, encoded) {
                (Some(text), None) => text.len(),
                (None, Some(encoded)) => B64
                    .decode(encoded)
                    .map_err(|_| ToolError::InvalidArguments("invalid base64 payload".into()))?
                    .len(),
                _ => {
                    return Err(ToolError::InvalidArguments(
                        "supply exactly one of text or bytes_b64".into(),
                    ));
                }
            };
            if len > MAX_WRITE_BYTES {
                return Err(ToolError::InvalidArguments(
                    "write payload exceeds 1 MiB".into(),
                ));
            }
        }
        Ok(Value::Object(params))
    }

    fn success(&self, arguments: &Map<String, Value>, params: &Value, result: Value) -> Value {
        let path = params
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        match self.method {
            VfsMethod::List => {
                let entries = result;
                ok_result(
                    vec![json!({
                        "type": "text",
                        "text": pretty(&entries),
                    })],
                    json!({ "path": path, "entries": entries }),
                )
            }
            VfsMethod::Lookup => ok_result(
                vec![json!({"type": "text", "text": pretty(&result)})],
                json!({ "path": path, "entry": result }),
            ),
            VfsMethod::Read | VfsMethod::ReadInert => match read_bytes(&result) {
                Ok(bytes) => {
                    let (content, structured) = bytes_payload(&path, &bytes);
                    ok_result(content, structured)
                }
                Err(error) => error_result(&error),
            },
            VfsMethod::Write => {
                let written = payload_len(arguments);
                // A confirm that sent answers with its receipts; a send.tx
                // that staged answers with its approval, and a new.tx with
                // what it staged. Only the first sent anything.
                let sent = result.get("sent").and_then(Value::as_str);
                let staged = result.get("staged").and_then(Value::as_str);
                let pending = result.get("approval_pending");
                let report = sent.or(staged).or_else(|| pending?.get("text")?.as_str());
                // Lead with NOT SENT, so a caller that reads only the first
                // line or sees `isError: false` does not take it as sent.
                let text = match (report, pending) {
                    (Some(report), Some(_)) if path.ends_with("/send.tx") => format!(
                        "NOT SENT: owner approval required. Staged {written} byte(s) at {path}\n{report}"
                    ),
                    (Some(report), Some(_)) => {
                        format!("NOT SENT: owner approval required for {path}\n{report}")
                    }
                    (Some(report), None) => format!("wrote {written} byte(s) to {path}\n{report}"),
                    (None, _) => format!("wrote {written} byte(s) to {path}"),
                };
                let mut structured = json!({ "path": path, "bytes_written": written, "sent": sent, "staged": staged });
                if let Some(pending) = pending {
                    structured["approval_pending"] = pending.clone();
                }
                ok_result(vec![json!({"type": "text", "text": text})], structured)
            }
            VfsMethod::WriteWithLookup => {
                let written = payload_len(arguments);
                let projection_path = params
                    .get("projection_path")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                ok_result(
                    vec![json!({"type": "text", "text": pretty(&result)})],
                    json!({
                        "path": path,
                        "bytes_written": written,
                        "projection_path": projection_path,
                        "entry": result,
                    }),
                )
            }
        }
    }
}

/// Decode the daemon's `read` reply. `IpcClient` already reassembles chunked
/// reads into `bytes_b64`, so both the inline and streamed shapes land here.
pub fn read_bytes(result: &Value) -> Result<Vec<u8>, VfsCommandError> {
    let encoded = result
        .get("bytes_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            VfsCommandError::new(
                DAEMON_UNREACHABLE_CODE,
                "Bloom daemon read reply is missing bytes_b64",
            )
        })?;
    B64.decode(encoded).map_err(|error| {
        VfsCommandError::new(
            DAEMON_UNREACHABLE_CODE,
            format!("Bloom daemon read reply is not valid base64: {error}"),
        )
    })
}

/// Render VFS bytes as MCP content. UTF-8 becomes text; everything else stays
/// a base64 blob so binary artifacts survive the round trip intact.
pub fn bytes_payload(path: &str, bytes: &[u8]) -> (Vec<Value>, Value) {
    let uri = resource_uri(path);
    match std::str::from_utf8(bytes) {
        Ok(text) => (
            vec![json!({"type": "text", "text": text})],
            json!({
                "path": path,
                "uri": uri,
                "len": bytes.len(),
                "encoding": "utf-8",
                "mime_type": mime_type_for(path, true),
                "text": text,
            }),
        ),
        Err(_) => (
            vec![json!({
                "type": "resource",
                "resource": {
                    "uri": uri,
                    "mimeType": mime_type_for(path, false),
                    "blob": B64.encode(bytes),
                },
            })],
            json!({
                "path": path,
                "uri": uri,
                "len": bytes.len(),
                "encoding": "base64",
                "mime_type": mime_type_for(path, false),
                "bytes_b64": B64.encode(bytes),
            }),
        ),
    }
}

pub fn mime_type_for(path: &str, utf8: bool) -> &'static str {
    if !utf8 {
        return "application/octet-stream";
    }
    match path.rsplit('.').next() {
        Some("json") => "application/json",
        Some("md") => "text/markdown",
        _ => "text/plain",
    }
}

/// `/status/health` → `bloom:///status/health`, percent-encoding each segment
/// so a path containing `%`, a space, `#`, or `?` survives an RFC 3986 parser.
/// The authority is always empty, which is what the leading `///` means.
pub fn resource_uri(path: &str) -> String {
    let mut uri = format!("{RESOURCE_SCHEME}/");
    for (index, segment) in path.trim_start_matches('/').split('/').enumerate() {
        if index > 0 {
            uri.push('/');
        }
        uri.extend(utf8_percent_encode(segment, PATH_SEGMENT));
    }
    uri
}

/// Inverse of [`resource_uri`]. Rejects anything that is not a `bloom://` URI
/// with an empty authority, and refuses percent-escapes that would decode into
/// a different path than the one the URI names.
pub fn path_from_uri(uri: &str) -> Result<String, String> {
    let rest = uri
        .strip_prefix(RESOURCE_SCHEME)
        .ok_or_else(|| format!("unsupported resource URI {uri:?}; expected a bloom:// URI"))?;
    // `bloom://host/path` names a different authority, not a VFS path.
    let encoded = rest
        .strip_prefix('/')
        .ok_or_else(|| format!("unsupported resource URI {uri:?}; expected bloom:///<path>"))?;
    if let Some(index) = encoded.find(['?', '#']) {
        return Err(format!(
            "unsupported resource URI {uri:?}: a Bloom VFS path has no {:?} component (percent-encode the character to use it in a path)",
            &encoded[index..index + 1]
        ));
    }
    let mut path = String::new();
    for segment in encoded.split('/') {
        let decoded = percent_decode_str(segment)
            .decode_utf8()
            .map_err(|error| format!("resource URI {uri:?} is not valid UTF-8: {error}"))?;
        // A `%2F` must not smuggle an extra separator past the split above,
        // and a NUL cannot appear in a VFS path at all.
        if decoded.contains('/') || decoded.contains('\0') {
            return Err(format!(
                "unsupported resource URI {uri:?}: a percent-escape decodes to a path separator"
            ));
        }
        path.push('/');
        path.push_str(&decoded);
    }
    Ok(path)
}

fn payload_len(arguments: &Map<String, Value>) -> usize {
    if let Some(encoded) = arguments.get("bytes_b64").and_then(Value::as_str) {
        return B64.decode(encoded).map(|bytes| bytes.len()).unwrap_or(0);
    }
    arguments
        .get("text")
        .and_then(Value::as_str)
        .map(|text| text.len())
        .unwrap_or(0)
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn ok_result(content: Vec<Value>, structured: Value) -> Value {
    json!({
        "content": content,
        "structuredContent": structured,
        "isError": false,
    })
}

/// A daemon-rejected command. MCP wants tool failures inside the result, and
/// the daemon's code/message are preserved so clients can branch on them.
pub fn error_result(error: &VfsCommandError) -> Value {
    json!({
        "content": [{"type": "text", "text": error.message.clone()}],
        "structuredContent": {
            "error": { "code": error.code, "message": error.message.clone() },
        },
        "isError": true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_canonical_vfs_command_has_exactly_one_tool() {
        let mut methods: Vec<&str> = TOOLS.iter().map(|tool| tool.method.as_str()).collect();
        methods.sort_unstable();
        assert_eq!(
            methods,
            ["list", "lookup", "read", "write", "write_with_lookup"]
        );
    }

    /// The allowlist is what makes a new daemon parameter invisible to MCP
    /// clients, so it must at least never disagree with the schema clients are
    /// told to fill in.
    #[test]
    fn advertised_schema_matches_the_forwarded_argument_allowlist() {
        for tool in &TOOLS {
            let schema = tool.input_schema();
            let mut advertised: Vec<&str> = schema["properties"]
                .as_object()
                .expect("object schema")
                .keys()
                .map(String::as_str)
                .collect();
            advertised.sort_unstable();
            let mut accepted = tool.accepted_arguments().to_vec();
            accepted.sort_unstable();
            assert_eq!(advertised, accepted, "{}", tool.name);
            assert_eq!(
                schema["additionalProperties"], false,
                "{} must not invite arguments it will reject",
                tool.name
            );
        }
    }

    #[test]
    fn list_defaults_to_the_vfs_root_like_the_cli() {
        let spec = find("vfs_list").unwrap();
        let params = spec.params(&Map::new()).unwrap();
        assert_eq!(params, json!({"path": "/"}));
    }

    #[test]
    fn writes_require_one_bounded_payload_in_schema_and_validation() {
        for name in ["vfs_write", "vfs_write_then_stat"] {
            let tool = find(name).unwrap();
            assert_eq!(
                tool.input_schema()["oneOf"],
                json!([{"required":["text"]},{"required":["bytes_b64"]}])
            );
            for payload in [
                json!({}),
                json!({"text":"", "bytes_b64":""}),
                json!({"bytes_b64":B64.encode(vec![0; MAX_WRITE_BYTES + 1])}),
            ] {
                assert!(tool.params(payload.as_object().unwrap()).is_err());
            }
            for payload in [
                json!({"text":""}),
                json!({"bytes_b64":""}),
                json!({"text":"x".repeat(MAX_WRITE_BYTES)}),
                json!({"bytes_b64":B64.encode(vec![0; MAX_WRITE_BYTES])}),
            ] {
                assert!(tool.params(payload.as_object().unwrap()).is_ok());
            }
        }
    }

    /// A staged `send.tx` is not an error, but its text must not read as sent.
    #[test]
    fn a_staged_send_says_it_was_not_sent() {
        let spec = find("vfs_write").unwrap();
        let arguments = json!({"path": "/send.tx", "text": "send 1 ETH"});
        let params = spec.params(arguments.as_object().unwrap()).unwrap();
        let staged = json!({"approval_pending": {"text": "Staged; owner approval: http://c ."}});
        let result = spec.success(arguments.as_object().unwrap(), &params, staged);
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(
            text.starts_with("NOT SENT: owner approval required."),
            "{text}"
        );
        assert!(text.contains("http://c"), "{text}");
    }

    #[test]
    fn write_arguments_are_forwarded_verbatim() {
        let spec = find("vfs_write").unwrap();
        let arguments = json!({"path": "/x", "bytes_b64": "AAE="});
        let params = spec
            .params(arguments.as_object().unwrap())
            .expect("params build");
        assert_eq!(params, json!({"path": "/x", "bytes_b64": "AAE="}));
    }

    #[test]
    fn unexpected_arguments_are_rejected_before_the_daemon_is_called() {
        let spec = find("vfs_read").unwrap();
        let arguments = json!({"path": "/x", "block": 42});
        let error = spec.params(arguments.as_object().unwrap()).unwrap_err();
        assert_eq!(
            error,
            ToolError::InvalidArguments("unexpected argument `block`".into())
        );

        // A write-only argument is not silently forwarded on a read tool.
        let arguments = json!({"path": "/x", "text": "hi"});
        assert_eq!(
            spec.params(arguments.as_object().unwrap()).unwrap_err(),
            ToolError::InvalidArguments("unexpected argument `text`".into())
        );
    }

    #[test]
    fn non_string_path_is_rejected() {
        let spec = find("vfs_read").unwrap();
        let arguments = json!({"path": 7});
        let error = spec.params(arguments.as_object().unwrap()).unwrap_err();
        assert_eq!(
            error,
            ToolError::InvalidArguments("`path` must be a string".into())
        );
    }

    #[test]
    fn resource_uris_round_trip() {
        assert_eq!(resource_uri("/status/health"), "bloom:///status/health");
        assert_eq!(resource_uri("status/health"), "bloom:///status/health");
        assert_eq!(
            path_from_uri("bloom:///status/health").unwrap(),
            "/status/health"
        );
        assert!(path_from_uri("file:///etc/passwd").is_err());
        // An authority is not a path prefix.
        assert!(path_from_uri("bloom://host/status/health").is_err());
    }

    /// A VFS segment may hold any byte but `/` and NUL. Every such segment has
    /// to survive the trip to an RFC 3986 URI and back, or a compliant client
    /// silently reads a different path.
    #[test]
    fn reserved_characters_survive_the_uri_round_trip() {
        for path in [
            "/requests/two words/plan.md",
            "/requests/100%/plan.md",
            "/requests/a#b",
            "/requests/a?b=c",
            "/requests/a%2Fb",
            "/docs/caf\u{e9}.md",
            "/requests/a+b",
            "/",
        ] {
            let uri = resource_uri(path);
            assert!(!uri[RESOURCE_SCHEME.len()..].contains(['?', '#']), "{uri}");
            assert_eq!(path_from_uri(&uri).unwrap(), path, "via {uri}");
        }

        // Readable paths stay readable: nothing is over-encoded.
        assert_eq!(resource_uri("/docs/README.md"), "bloom:///docs/README.md");
        assert_eq!(resource_uri("/requests/100%"), "bloom:///requests/100%25");
        assert_eq!(resource_uri("/a b"), "bloom:///a%20b");
    }

    #[test]
    fn uris_that_would_name_a_different_path_are_refused() {
        // A raw `#`/`?` is a fragment/query to an RFC 3986 parser, so it can
        // never have come from a VFS segment.
        assert!(path_from_uri("bloom:///requests/a#b").is_err());
        assert!(path_from_uri("bloom:///requests/a?b").is_err());
        // `%252F` decodes to `%2F`, a literal segment, not a separator.
        assert_eq!(
            path_from_uri("bloom:///requests/a%252Fb").unwrap(),
            "/requests/a%2Fb"
        );
    }

    /// `readOnlyHint` is what a client gates its confirmation prompt on, so it
    /// has to match the VFS mutation boundary exactly.
    #[test]
    fn advertised_annotations_match_the_vfs_mutation_boundary() {
        let hints = |name: &str| {
            let annotations = find(name).unwrap().descriptor()["annotations"].clone();
            (
                annotations["readOnlyHint"].as_bool().unwrap(),
                annotations["destructiveHint"].as_bool().unwrap(),
            )
        };
        // `lookup` and `list` touch nothing.
        assert_eq!(hints("vfs_stat"), (true, false));
        assert_eq!(hints("vfs_list"), (true, false));
        // A handler may declare a read side-effecting, so a read cannot claim
        // to leave the environment alone.
        assert_eq!(hints("vfs_read"), (false, true));
        assert_eq!(hints("vfs_write"), (false, true));
        assert_eq!(hints("vfs_write_then_stat"), (false, true));
    }

    /// Wallet outbox controls are write-only sinks: only a write confirms,
    /// replaces, or cancels. No tool may tell a client that reading one acts.
    #[test]
    fn no_tool_claims_an_outbox_control_read_acts() {
        for tool in &TOOLS {
            for false_claim in ["performs that action", "sign or broadcast"] {
                assert!(
                    !tool.description.contains(false_claim),
                    "{}: {}",
                    tool.name,
                    tool.description
                );
            }
        }
    }

    #[test]
    fn non_utf8_bytes_are_returned_as_a_base64_blob() {
        let (content, structured) = bytes_payload("/blob.bin", &[0xff, 0x00, 0xfe]);
        assert_eq!(content[0]["type"], "resource");
        assert_eq!(
            content[0]["resource"]["blob"],
            B64.encode([0xff, 0x00, 0xfe])
        );
        assert_eq!(structured["encoding"], "base64");
        assert_eq!(structured["len"], 3);
    }

    #[test]
    fn utf8_bytes_are_returned_as_text() {
        let (content, structured) = bytes_payload("/notes.md", "hello".as_bytes());
        assert_eq!(content[0], json!({"type": "text", "text": "hello"}));
        assert_eq!(structured["encoding"], "utf-8");
        assert_eq!(structured["mime_type"], "text/markdown");
    }
}
