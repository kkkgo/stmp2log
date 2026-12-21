// Copyright (c) 2026, https://blog.03k.org. All rights reserved.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::router::{self, Route};
use crate::{Api, ApiReq, ServerConfig, respond, respond::Reply};

const MAX_HEAD: usize = 16 * 1024;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEADERS: usize = 64;

const READ_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn serve(cfg: Arc<ServerConfig>) -> std::io::Result<()> {
    let listener = TcpListener::bind(cfg.bind).await?;
    eprintln!("[web] listening on http://{}{}/", cfg.bind, cfg.base);

    tokio::spawn(async move {
        loop {
            let (sock, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[web] WARN accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle(sock, peer, cfg).await;
            });
        }
    });
    Ok(())
}

async fn handle(
    mut sock: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
) -> std::io::Result<()> {
    let _ = sock.set_nodelay(true);

    let head = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut sock)).await {
        Ok(Ok(Some(h))) => h,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(reply)) => return write_reply(&mut sock, &reply).await,
        Err(_) => {
            return write_reply(&mut sock, &respond::error(408, "request timed out")).await;
        }
    };

    let route = router::classify(&cfg.base, &head.path);

    if matches!(route, Route::Events) {
        let ok = authorized(&cfg, &head)
            || query_param(&head.query, "token").is_some_and(|t| cfg.auth.load().verify(&t));
        if !ok {
            return write_reply(&mut sock, &respond::error(401, "unauthorized")).await;
        }
        return stream_events(sock, cfg).await;
    }

    let reply = dispatch(route, &head, peer, &cfg).await;
    write_reply(&mut sock, &reply).await
}

async fn dispatch(route: Route, head: &Head, peer: SocketAddr, cfg: &ServerConfig) -> Reply {
    match route {
        Route::Redirect => respond::redirect(&format!("{}/", cfg.base)),
        Route::Index => {
            if head.if_none_match.as_deref() == Some(cfg.asset.etag.as_str()) {
                return respond::not_modified(&cfg.asset.etag);
            }
            if head.accepts_gzip && !cfg.asset.gzip.is_empty() {
                respond::html((*cfg.asset.gzip).clone(), true, &cfg.asset.etag)
            } else {
                respond::html((*cfg.asset.plain).clone(), false, &cfg.asset.etag)
            }
        }
        Route::Api(path) => {
            let public = path == "auth/challenge" || path == "auth/login" || path == "push";
            if !public && !authorized(cfg, head) {
                return respond::error(401, "unauthorized");
            }
            cfg.api
                .call(ApiReq {
                    method: head.method.clone(),
                    path,
                    query: head.query.clone(),
                    body: head.body.clone(),
                    token: head.bearer.clone().unwrap_or_default(),
                    peer,
                })
                .await
        }
        Route::Events => respond::error(500, "unreachable"),
        Route::NotFound => respond::error(404, "no such path"),
    }
}

fn authorized(cfg: &ServerConfig, head: &Head) -> bool {
    cfg.auth.load().verify(head.bearer.as_deref().unwrap_or(""))
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (crate::urldecode(k) == name).then(|| crate::urldecode(v))
    })
}

async fn stream_events(mut sock: TcpStream, cfg: Arc<ServerConfig>) -> std::io::Result<()> {
    let Some(events) = &cfg.events else {
        return write_reply(&mut sock, &respond::error(503, "events are not enabled")).await;
    };
    let mut rx = events.subscribe();

    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-store\r\n\
                Connection: close\r\n\
                X-Accel-Buffering: no\r\n\r\n";
    sock.write_all(head.as_bytes()).await?;
    sock.flush().await?;

    loop {
        let next = tokio::time::timeout(Duration::from_secs(20), rx.recv()).await;
        let frame = match next {
            Ok(Ok(msg)) => format!("data: {msg}\n\n"),

            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                format!("event: lagged\ndata: {n}\n\n")
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return Ok(()),
            Err(_) => ": keepalive\n\n".to_string(),
        };
        if sock.write_all(frame.as_bytes()).await.is_err() {
            return Ok(());
        }
        if sock.flush().await.is_err() {
            return Ok(());
        }
    }
}

pub struct Head {
    pub method: String,
    pub path: String,
    pub query: String,
    pub bearer: Option<String>,
    pub if_none_match: Option<String>,
    pub accepts_gzip: bool,
    pub body: Vec<u8>,
}

async fn read_request(sock: &mut (impl AsyncRead + Unpin)) -> Result<Option<Head>, Reply> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 8192];

    let head_len = loop {
        let n = sock
            .read(&mut chunk)
            .await
            .map_err(|_| respond::error(400, "read failed"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(respond::error(400, "incomplete request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(n)) => {
                if n > MAX_HEAD {
                    return Err(respond::error(413, "request headers too large"));
                }
                break n;
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() > MAX_HEAD {
                    return Err(respond::error(413, "request headers too large"));
                }
            }
            Err(_) => return Err(respond::error(400, "malformed request")),
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(&buf), Ok(httparse::Status::Complete(_))) {
        return Err(respond::error(400, "malformed request"));
    }

    let method = req.method.unwrap_or("GET").to_string();
    let target = req.path.unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let get = |name: &str| -> Option<String> {
        req.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| String::from_utf8_lossy(h.value).trim().to_string())
    };

    let bearer = get("authorization").and_then(|v| {
        v.strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
            .map(|t| t.trim().to_string())
    });
    let content_length = get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY {
        return Err(respond::error(413, "request body too large"));
    }
    let accepts_gzip = get("accept-encoding").is_some_and(|v| v.contains("gzip"));
    let if_none_match = get("if-none-match");

    let mut body = buf[head_len..]
        .iter()
        .copied()
        .take(content_length)
        .collect::<Vec<_>>();
    while body.len() < content_length {
        let remaining = (content_length - body.len()).min(chunk.len());
        let n = sock
            .read(&mut chunk[..remaining])
            .await
            .map_err(|_| respond::error(400, "read failed"))?;
        if n == 0 {
            return Err(respond::error(400, "incomplete request body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(Some(Head {
        method,
        path,
        query,
        bearer,
        if_none_match,
        accepts_gzip,
        body,
    }))
}

async fn write_reply(sock: &mut TcpStream, reply: &Reply) -> std::io::Result<()> {
    sock.write_all(&reply.to_bytes()).await?;
    sock.flush().await
}

impl<F> Api for F
where
    F: Fn(ApiReq) -> crate::ApiFuture + Send + Sync + 'static,
{
    fn call(&self, req: ApiReq) -> crate::ApiFuture {
        self(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    struct Fragments(VecDeque<Vec<u8>>);

    impl AsyncRead for Fragments {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            while self.0.front().is_some_and(Vec::is_empty) {
                self.0.pop_front();
            }
            if let Some(front) = self.0.front_mut() {
                let n = front.len().min(buf.remaining());
                buf.put_slice(&front[..n]);
                front.drain(..n);
            }
            Poll::Ready(Ok(()))
        }
    }

    fn request(head_len: usize, body_len: usize) -> Vec<u8> {
        let start = format!(
            "POST /stmp2log/api/groups?q=test HTTP/1.1\r\nContent-Length: {body_len}\r\nX-Padding: "
        );
        let mut raw = start.into_bytes();
        raw.resize(head_len - 4, b'x');
        raw.extend_from_slice(b"\r\n\r\n");
        raw.extend(std::iter::repeat_n(b'z', body_len));
        raw
    }

    #[tokio::test]
    async fn header_and_body_limits_are_independent_of_read_fragmentation() {
        for head_len in [14981, MAX_HEAD - 1, MAX_HEAD, MAX_HEAD + 1] {
            let raw = request(head_len, 8192);
            for split in [0, 1, 8191, head_len - 4, head_len - 1, head_len, raw.len()] {
                let mut reader = Fragments([raw[..split].to_vec(), raw[split..].to_vec()].into());
                let result = read_request(&mut reader).await;
                if head_len > MAX_HEAD {
                    assert_eq!(result.err().unwrap().status, 413);
                } else {
                    let h = result.unwrap().unwrap();
                    assert_eq!(
                        h.body,
                        vec![b'z'; 8192],
                        "split={split}, head_len={head_len}"
                    );
                    assert_eq!(h.path, "/stmp2log/api/groups");
                    assert_eq!(h.query, "q=test");
                }
            }
        }
    }

    #[tokio::test]
    async fn exact_body_limit_ignores_trailing_bytes_but_rejects_oversize_and_truncation() {
        let mut raw = request(100, MAX_BODY);
        raw.extend_from_slice(b"extra bytes after the declared body");
        let mut reader = Fragments([raw].into());
        assert_eq!(
            read_request(&mut reader).await.unwrap().unwrap().body.len(),
            MAX_BODY
        );
        let mut reader = Fragments([request(100, MAX_BODY + 1)[..100].to_vec()].into());
        assert_eq!(read_request(&mut reader).await.err().unwrap().status, 413);
        let mut truncated = request(100, 3);
        truncated.pop();
        let mut reader = Fragments([truncated].into());
        assert_eq!(read_request(&mut reader).await.err().unwrap().status, 400);
        let mut reader = Fragments(
            [b"POST / HTTP/1.1\r\nX: "
                .iter()
                .copied()
                .chain(std::iter::repeat_n(b'x', MAX_HEAD))
                .collect()]
            .into(),
        );
        assert_eq!(read_request(&mut reader).await.err().unwrap().status, 413);
    }
}
