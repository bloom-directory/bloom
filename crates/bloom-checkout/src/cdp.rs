use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;

type Replies = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

#[derive(Debug)]
pub(crate) struct OversizedReply;

impl std::fmt::Display for OversizedReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Checkout browser reply exceeds the size limit")
    }
}

impl std::error::Error for OversizedReply {}

/// Polls all futures concurrently on the current task, preserving order.
pub(crate) async fn join_all<F: std::future::Future>(
    futs: impl IntoIterator<Item = F>,
) -> Vec<F::Output> {
    let mut pending: Vec<_> = futs
        .into_iter()
        .map(|f| (Some(Box::pin(f)), None))
        .collect();
    std::future::poll_fn(|cx| {
        let mut all_done = true;
        for (fut, out) in &mut pending {
            if let Some(f) = fut {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(val) => {
                        *out = Some(val);
                        *fut = None;
                    }
                    std::task::Poll::Pending => all_done = false,
                }
            }
        }
        if all_done {
            std::task::Poll::Ready(
                std::mem::take(&mut pending)
                    .into_iter()
                    .map(|(_, o)| o.unwrap())
                    .collect(),
            )
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

pub(crate) struct FrameContext {
    pub session: String,
    pub world: i64,
    pub frame_id: String,
    pub url: String,
    pub parent_id: Option<String>,
}

fn tree_frames(
    tree: &Value,
    session: &str,
    parent: Option<&str>,
    frames: &mut Vec<(String, String, String, Option<String>)>,
) {
    if let (Some(id), Some(url)) = (tree["frame"]["id"].as_str(), tree["frame"]["url"].as_str()) {
        if let Some(frame) = frames.iter_mut().find(|(known, _, _, _)| known == id) {
            frame.2 = session.into();
        } else {
            frames.push((
                id.into(),
                url.into(),
                session.into(),
                parent.map(str::to_owned),
            ));
        }
    }
    if let Some(children) = tree["childFrames"].as_array() {
        for child in children {
            tree_frames(child, session, tree["frame"]["id"].as_str(), frames);
        }
    }
}

/// Chrome's debugging channel is inherited pipe descriptors, never a TCP port.
pub(crate) struct Cdp {
    child: Mutex<Child>,
    writer: Mutex<File>,
    replies: Replies,
    iframe_sessions: Mutex<HashMap<String, String>>,
    sequence: AtomicU64,
}

pub(crate) fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // Both descriptors remain private through exec except the deliberate child mapping.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for fd in [&pair.0, &pair.1] {
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(pair)
}

pub(crate) fn child_fd(fd: &OwnedFd) -> Result<OwnedFd> {
    // Keep sources above the destination pair so dup2 cannot clobber a source.
    let copy = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

impl Cdp {
    /// Include only frames belonging to this tab, including Chromium's OOPIFs.
    pub async fn contexts(
        &self,
        root_session: &str,
        world_name: &str,
    ) -> Result<Vec<FrameContext>> {
        let (tree, targets) = tokio::join!(
            self.call(Some(root_session), "Page.getFrameTree", json!({})),
            self.call(None, "Target.getTargets", json!({})),
        );
        let tree = tree?;
        let targets = targets?;
        let infos = targets["targetInfos"]
            .as_array()
            .context("Missing browser targets")?;
        self.iframe_sessions
            .lock()
            .retain(|id, _| infos.iter().any(|t| t["targetId"] == id.as_str()));
        let mut frames = Vec::new();
        tree_frames(&tree["frameTree"], root_session, None, &mut frames);
        let mut attached = std::collections::HashSet::new();
        loop {
            let batch: Vec<(&str, &str)> = infos
                .iter()
                .filter_map(|target| {
                    let id = target["targetId"].as_str()?;
                    let parent = target["parentId"].as_str()?;
                    if target["type"] != "iframe"
                        || attached.contains(id)
                        || !frames.iter().any(|(known, _, _, _)| known == parent)
                        || infos.iter().any(|t| {
                            t["type"] == "iframe"
                                && t["targetId"] == parent
                                && !attached.contains(parent)
                        })
                    {
                        return None;
                    }
                    Some((id, parent))
                })
                .collect();
            if batch.is_empty() {
                break;
            }
            let oopif_futs = batch.into_iter().map(|(id, parent)| async move {
                let cached = self.iframe_sessions.lock().get(id).cloned();
                let session = if let Some(session) = cached {
                    session
                } else {
                    let Ok(Ok(attachment)) = tokio::time::timeout(
                        Duration::from_millis(300),
                        self.call(
                            None,
                            "Target.attachToTarget",
                            json!({"targetId":id,"flatten":true}),
                        ),
                    )
                    .await
                    else {
                        return (id, parent, None, None);
                    };
                    let Some(session) = attachment["sessionId"].as_str().map(str::to_owned) else {
                        return (id, parent, None, None);
                    };
                    self.iframe_sessions
                        .lock()
                        .insert(id.to_owned(), session.clone());
                    session
                };
                let tree = tokio::time::timeout(
                    Duration::from_millis(300),
                    self.call(Some(&session), "Page.getFrameTree", json!({})),
                )
                .await;
                match tree {
                    Ok(Ok(tree)) => (id, parent, Some(session), Some(tree)),
                    Ok(Err(_)) => {
                        self.iframe_sessions.lock().remove(id);
                        let _ = self
                            .call(
                                None,
                                "Target.detachFromTarget",
                                json!({"sessionId":session}),
                            )
                            .await;
                        (id, parent, None, None)
                    }
                    Err(_) => (id, parent, Some(session), None),
                }
            });
            for (id, parent, session, tree) in join_all(oopif_futs).await {
                if let Some(session) = session {
                    if let Some(frame) = frames.iter_mut().find(|(known, _, _, _)| known == id) {
                        frame.2 = session.clone();
                    }
                    if let Some(tree) = tree {
                        tree_frames(&tree["frameTree"], &session, Some(parent), &mut frames);
                    }
                }
                attached.insert(id.to_owned());
            }
        }
        let futs = frames.into_iter().filter_map(|(frame_id, url, session, parent_id)| {
            let is_root = parent_id.is_none();
            if !is_root
                && (url == "about:blank"
                    || url.starts_with("javascript:")
                    || url.starts_with("data:"))
            {
                return None;
            }
            Some(async move {
                let isolated_call = self.call(
                    Some(&session),
                    "Page.createIsolatedWorld",
                    json!({
                        "frameId": frame_id,
                        "worldName": world_name,
                        "grantUniveralAccess": false
                    }),
                );
                let isolated = if is_root {
                    isolated_call.await?
                } else {
                    match tokio::time::timeout(Duration::from_millis(300), isolated_call).await {
                        Ok(Ok(v)) => v,
                        _ => return Ok(None),
                    }
                };
                let world = isolated["executionContextId"]
                    .as_i64()
                    .context("Missing frame context")?;
                let identity_call = self.call(
                    Some(&session),
                    "Runtime.evaluate",
                    json!({"contextId": world, "expression": "location.href", "returnByValue": true}),
                );
                let identity = if is_root {
                    identity_call.await?
                } else {
                    match tokio::time::timeout(Duration::from_millis(300), identity_call).await {
                        Ok(Ok(v)) => v,
                        _ => return Ok(None),
                    }
                };
                let url = identity["result"]["value"]
                    .as_str()
                    .unwrap_or(&url)
                    .to_owned();
                Ok::<Option<FrameContext>, anyhow::Error>(Some(FrameContext {
                    session,
                    world,
                    frame_id,
                    url,
                    parent_id,
                }))
            })
        });
        let mut contexts = Vec::new();
        for res in join_all(futs).await {
            if let Some(ctx) = res? {
                contexts.push(ctx);
            }
        }
        Ok(contexts)
    }
    /// `display` holds the X display variables for a headed browser; without
    /// it Chromium runs headless.
    pub fn launch(
        executable: &Path,
        profile: &Path,
        test_flags: &[String],
        display: &[(&str, std::ffi::OsString)],
    ) -> Result<Arc<Self>> {
        let (command_read, command_write) = pipe()?;
        let (event_read, event_write) = pipe()?;
        let child_read = child_fd(&command_read)?;
        let child_write = child_fd(&event_write)?;
        let mut command = Command::new(executable);
        if display.is_empty() {
            command.arg("--headless=new");
        } else {
            command
                .arg("--ozone-platform=x11")
                .envs(display.iter().cloned());
        }
        command.args(["--remote-debugging-pipe","--no-first-run",
            "--no-default-browser-check","--disable-sync","--disable-breakpad",
            "--disable-crash-reporter","--disable-extensions","--disable-component-extensions-with-background-pages",
            "--force-device-scale-factor=1","--window-size=1280,900",
            "--disable-features=BackForwardCache,AutofillServerCommunication,AutofillEnableAccountWalletStorage",
            "--password-store=basic","--disable-save-password-bubble"])
            .arg(format!("--user-data-dir={}",profile.display()))
            .env("XDG_CONFIG_HOME",profile.join("config"))
            .env("XDG_CACHE_HOME",profile.join("cache"))
            .args(test_flags).arg("about:blank")
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let input = child_read.as_raw_fd();
        let output = child_write.as_raw_fd();
        // The child executes only dup2 before exec; no allocation or logging here.
        unsafe {
            command.pre_exec(move || {
                crate::crash_protection::install()?;
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(input, 3) < 0 || libc::dup2(output, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().context("Cannot launch checkout browser")?;
        drop(child_read);
        drop(child_write);
        drop(command_read);
        drop(event_write);
        let replies: Replies = Arc::new(Mutex::new(HashMap::new()));
        let browser = Arc::new(Self {
            child: Mutex::new(child),
            writer: Mutex::new(File::from(command_write)),
            replies: replies.clone(),
            iframe_sessions: Mutex::new(HashMap::new()),
            sequence: AtomicU64::new(1),
        });
        let mut reader = File::from(event_read);
        std::thread::Builder::new()
            .name("checkout-cdp".into())
            .spawn(move || {
                let mut frame = Vec::new();
                let mut discarding = false;
                let mut bytes = [0; 8192];
                while let Ok(size) = reader.read(&mut bytes) {
                    if size == 0 {
                        break;
                    }
                    for &byte in &bytes[..size] {
                        if byte == 0 {
                            if discarding {
                                discarding = false;
                                continue;
                            }
                            if let Ok(value) = serde_json::from_slice::<Value>(&frame)
                                && let Some(id) = value["id"].as_u64()
                                && let Some(reply) = replies.lock().remove(&id)
                            {
                                let _ = reply.send(Ok(value));
                            }
                            frame.clear();
                        } else if discarding {
                            continue;
                        } else if frame.len() < 8 * 1024 * 1024 {
                            frame.push(byte);
                        } else {
                            // Keep the bound, drain this frame, and leave the pipe
                            // usable. Its reply cannot be matched safely until
                            // parsed, so fail pending calls without retrying them.
                            frame.clear();
                            discarding = true;
                            for (_, reply) in replies.lock().drain() {
                                let _ = reply.send(Err(OversizedReply.into()));
                            }
                        }
                    }
                }
                replies.lock().clear();
            })?;
        Ok(browser)
    }

    pub async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        self.call_with_params(session, method, &params).await
    }

    pub async fn evaluate_in_world(
        &self,
        session: &str,
        world: i64,
        expression: &str,
    ) -> Result<Value> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Params<'a> {
            context_id: i64,
            expression: &'a str,
            return_by_value: bool,
            await_promise: bool,
        }
        self.call_with_params(
            Some(session),
            "Runtime.evaluate",
            &Params {
                context_id: world,
                expression,
                return_by_value: true,
                await_promise: true,
            },
        )
        .await
    }

    async fn call_with_params<P: Serialize + Sync>(
        &self,
        session: Option<&str>,
        method: &str,
        params: &P,
    ) -> Result<Value> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Message<'a, P> {
            id: u64,
            method: &'a str,
            params: &'a P,
            #[serde(skip_serializing_if = "Option::is_none")]
            session_id: Option<&'a str>,
        }
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        self.replies.lock().insert(id, sender);
        let message = Message {
            id,
            method,
            params,
            session_id: session,
        };
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        if let Err(error) = serde_json::to_writer(&mut *bytes, &message) {
            self.replies.lock().remove(&id);
            return Err(error.into());
        }
        bytes.push(0);
        if self.writer.lock().write_all(&bytes).is_err() {
            self.replies.lock().remove(&id);
            bail!("Checkout browser disconnected");
        }
        drop(bytes);
        let response = tokio::time::timeout(Duration::from_secs(30), receiver).await;
        self.replies.lock().remove(&id);
        let value = response
            .with_context(|| format!("Checkout browser timed out during {method}"))?
            .context("Checkout browser disconnected")??;
        if value.get("error").is_some() {
            bail!("Checkout browser command failed during {method}");
        }
        Ok(value["result"].clone())
    }

    pub fn exited(&self) -> bool {
        self.child
            .lock()
            .try_wait()
            .is_ok_and(|status| status.is_some())
    }

    #[cfg(test)]
    pub async fn evaluate(&self, session: &str, expression: String) -> Result<Value> {
        let result = self
            .call(
                Some(session),
                "Runtime.evaluate",
                json!({"expression":expression,
            "returnByValue":true,"awaitPromise":true}),
            )
            .await?;
        if result.get("exceptionDetails").is_some() {
            bail!("Checkout document changed");
        }
        Ok(result["result"]["value"].clone())
    }
}

impl Drop for Cdp {
    fn drop(&mut self) {
        let child = self.child.get_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_reply_does_not_disable_later_browser_commands() {
        let root = tempfile::tempdir().unwrap().keep();
        let cdp = Cdp::launch(
            &crate::test_chromium(),
            &root,
            &["--no-sandbox".into()],
            &[],
        )
        .unwrap();
        let target = cdp
            .call(None, "Target.createTarget", json!({"url":"about:blank"}))
            .await
            .unwrap();
        let attached = cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId":target["targetId"],"flatten":true}),
            )
            .await
            .unwrap();
        let session = attached["sessionId"].as_str().unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            cdp.call(
                Some(session),
                "Runtime.evaluate",
                json!({"expression":"'x'.repeat(9 * 1024 * 1024)","returnByValue":true}),
            ),
        )
        .await
        .expect("oversized replies must fail without waiting for the command timeout")
        .unwrap_err();
        assert!(error.to_string().contains("reply exceeds"), "{error:#}");
        let next = tokio::time::timeout(
            Duration::from_secs(5),
            cdp.call(
                Some(session),
                "Runtime.evaluate",
                json!({"expression":"42","returnByValue":true}),
            ),
        )
        .await
        .expect("the next browser command must remain usable")
        .unwrap();
        assert_eq!(next["result"]["value"], 42);
    }
}
