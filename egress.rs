//! To use the proxy for network requests, for example, made using curl,
//! set the following environment variables
//! on the environment that the network requests is made from.
//! For testing on mac, that will be mac,
//! for intercepting request from docker containers, that will be the container.
//! ```
//! export http_proxy="http://127.0.0.1:3124"
//! export https_proxy="http://127.0.0.1:3124"
//!
//! export HTTP_PROXY="http://127.0.0.1:3124"
//! export HTTPS_PROXY="http://127.0.0.1:3124"
//! ```
//!
//! To intercept the network requests for, for example,
//! adding API Key headers, access tokens, and etc,
//! the caller needs to trust the CA.
//! For curl, you can use the `--cacert` flag,
//! for programs like `npm`, `claude`, you can set the `NODE_EXTRA_CA_CERTS` env.

use anyhow::{Context, Result};
use bytes::Bytes;
use futures::future::BoxFuture;
use http::uri::{Authority, Scheme};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::thread;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::main]
async fn main() -> Result<()> {
    let auth = AuthMiddleware {
        intercepting_hosts: vec!["www.example.com".to_owned()],
        // modify the request to, for example, inject api key headers
        on_request: Box::new(|req| Box::pin(async move { Ok(req) })),
        // Use callback to, for example
        // 1. obtain access_token, refresh tokens, store those in keychain, and etc.
        // 2. replace the tokens in the response with placeholders to prevent real ones cannot reach the caller
        //     This can be useful for sandboxing ai-agent in VM so that real credentials will never go into the sandbox
        on_response: Box::new(|_, res| Box::pin(async move { Ok(res) })),
    };

    let egress = EgressProxy::start(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3124)),
        vec!["example.com".to_owned()],
        auth,
    )?;

    // Write the pem to a temp file for testing.
    // If the proxy is for handling network requests from, for example, docker containers,
    // write it into the container instead.
    let pem = egress.ca_pem();
    let target_file = "/Users/itsuki/desktop/ca.pem";
    let _ = std::fs::remove_file(target_file);
    std::fs::write(target_file, pem)?;
    println!("CA write to {}", target_file);

    loop {}
}

struct EgressProxy {
    state: Arc<ProxyState>,
    shutdown: Option<oneshot::Sender<()>>,
    serving_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.serving_thread.take() {
            let _ = thread.join();
        }
    }
}

struct ProxyState {
    ca: Ca,
    upstream_tls: TlsConnector,
    deny_hosts: Vec<String>,
    auth_middleware: AuthMiddleware,
}

type Body = BoxBody<Bytes, hyper::Error>;

/// Auth AuthMiddleware.
/// Only intercepting hosts for the ones provider specify
struct AuthMiddleware {
    intercepting_hosts: Vec<String>,
    /// triggered on network request intercepted for one of the `intercepting_hosts`
    /// modify the request to, for example, inject api key headers
    on_request:
        Box<dyn Fn(Request<Body>) -> BoxFuture<'static, Result<Request<Body>>> + Send + Sync>,
    /// triggered on network response for one of the `intercepting_hosts`
    /// Use this method to, for example
    /// 1. obtain access_token, refresh tokens, store those in keychain, and etc.
    /// 2. replace the tokens in the response with placeholders to prevent real ones cannot reach the caller
    ///     This can be useful for sandboxing ai-agent in VM so that real credentials will never go into the sandbox
    on_response: Box<
        dyn Fn(Uri, Response<Body>) -> BoxFuture<'static, Result<Response<Body>>> + Send + Sync,
    >,
}

impl EgressProxy {
    /// Start proxying on `bind` in a background thread.
    fn start(
        bind: SocketAddr,
        deny_hosts: Vec<String>,
        auth_middleware: AuthMiddleware,
    ) -> Result<Self> {
        let ca = Ca::new()?;
        let listener = std::net::TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;

        let state = Arc::new(ProxyState {
            ca,
            upstream_tls: upstream_tls_connector()?,
            deny_hosts,
            auth_middleware,
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (shutdown, shutdown_signal) = oneshot::channel();
        let serving_thread = {
            let state = state.clone();
            thread::spawn(move || runtime.block_on(serve(listener, state, shutdown_signal)))
        };
        Ok(Self {
            state,
            shutdown: Some(shutdown),
            serving_thread: Some(serving_thread),
        })
    }

    fn ca_pem(&self) -> String {
        self.state.ca.pem()
    }
}

async fn serve(
    listener: std::net::TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_signal: oneshot::Receiver<()>,
) {
    println!("serving started");
    let Ok(listener) = TcpListener::from_std(listener) else {
        println!("failed to get listener");
        return;
    };
    loop {
        tokio::select! {
            _ = &mut shutdown_signal => return,

            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else { continue };
                // Optionally check peer to see if the request is coming from places
                // that the proxy indeed wants to intercept.
                // For example, only handling request from a specific docker container, but dropping anything else (LAN, other networks)
                let state = state.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req| handle_proxy_request(req, state.clone()));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        }
    }
}

/// Answer one proxy request:
/// - one of the `deny_hosts` -> reject
/// - plain HTTP -> `forward_plain`
/// - auth interception (adding api key, tokens, and etc.) -> `intercept`
/// - else (Other HTTPS) -> `tunnel`
async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Result<Response<Body>, Infallible> {
    println!("handle_proxy_request: {:?}", req);
    let Some(authority) = req.uri().authority().cloned() else {
        return Ok(empty_response(StatusCode::BAD_REQUEST));
    };
    let host = authority.host().to_owned();
    if state.deny_hosts.contains(&host) {
        println!("Request denied,");
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    if req.method() != Method::CONNECT {
        if req.uri().scheme() != Some(&Scheme::HTTP) {
            // we cannot tunnel it even if the schema is probably HTTPS because
            // a tunnel needs the client to do the TLS
            return Ok(empty_response(StatusCode::BAD_REQUEST));
        }
        // Credentials should only travel over TLS, so no auth middleware / interception here.
        //
        // If you do need to support an `http://` credential host,
        // instead of swapping in the real credential on `forward_plain`
        // (as it would put the real credential on the network in plaintext)
        // there are two reasonable options:
        // - Upgrade to TLS: accept the http:// request, swap the credential, then send it upstream over HTTPS. The credential stays
        //     encrypted on the network, and forward_intercepted already does most of this, since it always connects with TLS on port 443. This only
        //     works if the server supports HTTPS.
        // - Explicit opt-in per host: swap over plain HTTP only for hosts explicitly marked as allowed, such as a service on your own machine or a trusted
        //     private network.
        let res = forward_plain(req).await;
        return Ok(res.unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY)));
    }
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let client = TokioIo::new(upgraded);
        // Only intercepting hosts for the ones provider specify
        // Otherwise, send to tunnel,
        // as interception requires CA to be trusted.
        if state.auth_middleware.intercepting_hosts.contains(&host) {
            println!("Request intercepted,");
            let _ = intercept(state, client, host).await;
        } else {
            println!("Request tunneled.");
            let _ = tunnel(client, &authority).await;
        }
    });
    Ok(empty_response(StatusCode::OK))
}

fn empty_response(code: StatusCode) -> Response<Body> {
    let mut res = Response::new(full_body(Bytes::new()));
    *res.status_mut() = code;
    res
}

/// A body holding `bytes`.
fn full_body(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

/* --------------  */
/* FORWARD PLAIN   */
/* --------------  */

/// Forward a plain `http://` request untouched.
/// Credentials should only travel over TLS, so no auth middleware / interception here.
///
/// Why not tunneling?
/// For http:// URLs, most clients using HTTP_PROXY never send `CONNECT`. They send the request itself to the proxy.
/// There's no tunnel to open at this point:
/// the proxy already holds a complete HTTP request, and the client is waiting for an HTTP response.
///
/// Support Credentials on `http://`:
/// If you do need to support an `http://` credential host,
/// instead of swapping in the real credential on `forward_plain`
/// (as it would put the real credential on the network in plaintext)
/// there are two reasonable options:
/// - Upgrade to TLS: accept the http:// request, swap the credential, then send it upstream over HTTPS. The credential stays
///     encrypted on the network, and forward_intercepted already does most of this, since it always connects with TLS on port 443. This only
///     works if the server supports HTTPS.
/// - Explicit opt-in per host: swap over plain HTTP only for hosts explicitly marked as allowed, such as a service on your own machine or a trusted
///     private network.
async fn forward_plain(req: Request<Incoming>) -> Result<Response<Body>> {
    let (mut parts, body) = req.into_parts();
    let authority = parts
        .uri
        .authority()
        .context("proxy request has no host")?
        .clone();
    let tcp = TcpStream::connect((authority.host(), authority.port_u16().unwrap_or(80))).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(connection);
    parts.uri = parts
        .uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()?;
    let res = sender
        .send_request(Request::from_parts(parts, body))
        .await?;
    Ok(res.map(BodyExt::boxed))
}

/* ----------  */
/*   TUNNEL    */
/* ----------  */

/// Pass the encrypted bytes (a `https://`) through untouched.
async fn tunnel(mut client: TokioIo<Upgraded>, authority: &Authority) -> Result<()> {
    let mut server = TcpStream::connect(authority.as_str()).await?;
    copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/* ---------------  */
/* INTERCEPT / TLS  */
/* ---------------  */

/// Upstream: is the real server the request is trying to reach, such as api.example.com.
/// upstream_tls_connector builds the proxy's TLS client configuration for connecting to those servers.
/// It doesn't connect to anything itself.
/// It's needed because intercept uses two separate TLS connections:
///
/// ```
///  network request  ──TLS #1──>  proxy  ──TLS #2──>  real server
///                   proxy acts as        proxy acts as
///                   the server           the client
///                   (our CA's cert)      (upstream_tls_connector)
/// ```
///
/// What the function sets up:
/// - webpki_roots: the public CAs (Mozilla's list) the proxy trusts, used to verify that it's talking to the real server.
///     This matters because the sandbox can't check it: it only sees your proxy's certificate.
///     It also means servers with a private or corporate CA will fail here.
/// - aws_lc_rs: the crypto library that rustls uses.
/// - with_no_client_auth: the proxy doesn't present a client certificate, so no mTLS.
/// - ALPN http/1.1: tells the server to speak HTTP/1.1, because connect_upstream uses hyper's http1 client.
///     Without it, HTTP/2 wouldn't be negotiated either, but this makes the choice explicit.
fn upstream_tls_connector() -> Result<TlsConnector> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Connect to upstream (real server) the request is trying to reach
async fn connect_upstream(state: &ProxyState, host: &str) -> Result<SendRequest<Body>> {
    let tcp = TcpStream::connect((host, 443)).await?;
    let tls = state
        .upstream_tls
        .connect(ServerName::try_from(host.to_owned())?, tcp)
        .await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(connection);
    Ok(sender)
}

/// Terminate TLS for `host` and send each request through `AuthMiddleware` / proxy's TLS
async fn intercept(state: Arc<ProxyState>, client: TokioIo<Upgraded>, host: String) -> Result<()> {
    let tls = TlsAcceptor::from(state.ca.server_config(&host)?)
        .accept(client)
        .await?;
    // One upstream connection per client connection, reused across its requests.
    let upstream = Arc::new(tokio::sync::Mutex::new(None));
    let service = service_fn(move |req| {
        let state = state.clone();
        let (host, upstream) = (host.clone(), upstream.clone());
        async move {
            let res = forward_intercepted(&state, &host, &upstream, req).await;
            Ok::<_, Infallible>(res.unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY)))
        }
    });
    http1::Builder::new()
        .serve_connection(TokioIo::new(tls), service)
        .await?;
    Ok(())
}

async fn forward_intercepted(
    state: &ProxyState,
    host: &str,
    upstream: &tokio::sync::Mutex<Option<SendRequest<Body>>>,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    parts.uri = Uri::builder()
        .scheme("https")
        .authority(host)
        .path_and_query(path)
        .build()?;
    let auth = &state.auth_middleware;
    let mut req = (auth.on_request)(Request::from_parts(parts, body.boxed())).await?;
    let uri = req.uri().clone();
    // The upstream connection already targets `host`: send origin form.
    *req.uri_mut() = uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()?;

    let mut upstream = upstream.lock().await;
    let sender = match upstream.take() {
        Some(sender) if !sender.is_closed() => upstream.insert(sender),
        _ => upstream.insert(connect_upstream(state, host).await?),
    };
    sender.ready().await?;
    let res = sender.send_request(req).await?.map(BodyExt::boxed);
    drop(upstream);

    let res = (auth.on_response)(uri, res).await?;
    Ok(res)
}

/* --------------  */
/*   CA for TLS    */
/* --------------  */

use std::collections::HashMap;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::ServerConfig;

/// A CA made fresh each run. Its private key never leaves memory.
/// Needed for intercept network request as it needs a TLS.
///
/// Why custom CA is needed for TLS in general?
/// TLS encryption alone doesn't tell the client (the app making the request) who it's talking to.
/// Without CA, anyone in the middle could answer as api.example.com, set up a perfectly encrypted connection, and read everything.
/// CA allows the client to check identity:
/// 1. The server presents a certificate that says "this public key belongs to api.example.com", signed by a CA.
/// 2. The client already has a list of CAs it trusts, and checks that the signature comes from one of them and that the hostname matches.
/// 3. The server proves during the handshake that it holds the matching private key.
///
/// Why do we need a custom CA:
/// To intercept requests, we are basically that "anyone in the middle".
/// We need to make the client think that it is connecting to the original upstream server,
/// for example: api.example.com, so our proxy must present a certificate for that name.
/// Since no public CA will issue us one, because we don't own the upstream domain,
/// our proxy needs to have its own CA and uses it to sign a certificate for the host (state.ca.server_config(&host)).
///
/// For our custom CA to work,
/// The client making the request has to trust that CA (ca_cert_pem()), so the check passes.
/// That can be setting `NODE_EXTRA_CA_CERTS` env, passing in `--cacert` for curl, and etc.
/// Without this, clients would fail with a certificate error, which is TLS doing its job.
struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    /// One server config per intercepted host, minted on first use.
    configs: std::sync::Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Ca {
    fn new() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "container-sandbox egress CA");
        Ok(Self {
            issuer: CertifiedIssuer::self_signed(params, KeyPair::generate()?)?,
            configs: std::sync::Mutex::default(),
        })
    }

    /// The CA certificate the container must trust.
    fn pem(&self) -> String {
        self.issuer.pem()
    }

    /// A TLS server config presenting a certificate for `host` (upstream server, ex: example.com).
    fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let mut configs = self.configs.lock().unwrap();
        if let Some(config) = configs.get(host) {
            return Ok(config.clone());
        }
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec![host.to_owned()])?.signed_by(&key, &*self.issuer)?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone(), self.issuer.der().clone()],
                    PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        configs.insert(host.to_owned(), config.clone());
        Ok(config)
    }
}
