//! A live run of the custom sign-in against a real WorkOS **staging** environment
//! (`docs/research/live-signin.md`). Every test is ignored, and each one returns at once unless
//! `WORKOS_LIVE_API_KEY` and `WORKOS_LIVE_CLIENT_ID` are set:
//!
//! ```text
//! WORKOS_LIVE_API_KEY=… WORKOS_LIVE_CLIENT_ID=… WORKOS_LIVE_RUN=r1 \
//!   cargo test --features signin,testing --test live_signin -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! The environment is expected to have Magic Auth on and MFA **required** (every sign-in ends in a
//! TOTP step), and an SSO connection claiming `example.com`. Test users are
//! `live-<run>-<name>@example.net`; `sweep` deletes every user, organization and invitation the run
//! created. What WorkOS answered is written, with codes, tokens and secrets scrubbed, to
//! `WORKOS_LIVE_OUT` (default `target/live-signin`): `exchanges.jsonl` (every call the crate made),
//! `findings.jsonl` (what each test measured) and `manifest.txt` (what each test created).
//!
//! The tests drive the crate's own routes and library calls through a recording transport over
//! `LaravelTransport`. WorkOS facts the routes can't show (the crate stops at its own third wrong
//! code) are measured with direct API calls.
#![cfg(all(feature = "testing", feature = "signin"))]

use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use http::Method;
use laravel::Application;
use laravel::config::Env;
use laravel::container::Container;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Request, client};
use laravel::testing::{MakesHttpRequests, TestResponse};
use laravel_workos::client::LaravelTransport;
use laravel_workos::signin::{self, InvitationAccepted};
use laravel_workos::store::{MemoryStore, Synced};
use laravel_workos::{
    Member, Profile, Refused, UserStore, WithWorkos, Workos, WorkosConfig, WorkosUser,
};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use workos::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};

const BASE: &str = "https://api.workos.com";
const UA: &str = "LiveSignin/1.0 (laravel-rust-workos live run)";

// --- Credentials, names and output ---------------------------------------------------------------

fn credentials() -> Option<(String, String)> {
    let key = std::env::var("WORKOS_LIVE_API_KEY").ok()?;
    let client = std::env::var("WORKOS_LIVE_CLIENT_ID").ok()?;
    (!key.is_empty() && !client.is_empty()).then_some((key, client))
}

fn live() -> bool {
    let on = credentials().is_some();
    if !on {
        eprintln!("skipped: set WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID");
    }
    on
}

fn run() -> String {
    std::env::var("WORKOS_LIVE_RUN").unwrap_or_else(|_| "dev".to_owned())
}

fn email(name: &str) -> String {
    format!("live-{}-{name}@example.net", run())
}

fn out_dir() -> std::path::PathBuf {
    let dir = std::env::var("WORKOS_LIVE_OUT").unwrap_or_else(|_| "target/live-signin".to_owned());
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).expect("the output directory");
    dir
}

fn append(file: &str, line: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out_dir().join(file))
        .expect("the output file");
    writeln!(f, "{line}").expect("written");
}

/// Keys whose values never leave memory.
const SECRET_KEYS: &[&str] = &[
    "client_secret",
    "client_id",
    "password",
    "new_password",
    "pending_authentication_token",
    "access_token",
    "refresh_token",
    "secret",
    "qr_code",
    "uri",
    "token",
    "password_reset_token",
    "password_reset_url",
    "accept_invitation_url",
    "invitation_token",
    "totp_secret",
    "sealed_session",
];

/// A copy of `value` with secrets, one-time codes and the client ID replaced.
fn scrub(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let hidden = (SECRET_KEYS.contains(&k.as_str()) && v.is_string())
                        || (k == "code"
                            && v.as_str()
                                .is_some_and(|c| c.chars().all(|c| c.is_ascii_digit())));
                    let v = if hidden && !v.is_null() {
                        json!("<scrubbed>")
                    } else {
                        scrub(v)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(scrub).collect()),
        Value::String(s) => Value::String(scrub_str(s)),
        other => other.clone(),
    }
}

fn scrub_str(s: &str) -> String {
    let mut s = s.to_owned();
    if let Some((key, client)) = credentials() {
        s = s.replace(&key, "<api_key>").replace(&client, "<client_id>");
    }
    // Invitation tokens travel in the path.
    if let Some(at) = s.find("/by_token/") {
        s.truncate(at + "/by_token/".len());
        s.push_str("<scrubbed>");
    }
    // WorkOS echoes a reset token in its message: "Password reset token '…' not found."
    if let Some(at) = s.find("token '") {
        let start = at + "token '".len();
        if let Some(len) = s[start..].find('\'') {
            s.replace_range(start..start + len, "<scrubbed>");
        }
    }
    s
}

/// Records a measurement: `findings.jsonl`, and stderr with `--nocapture`.
fn note(test: &str, label: &str, value: &Value) {
    let line = json!({ "run": run(), "test": test, "label": label, "value": scrub(value) });
    eprintln!("[{test}] {label}: {}", scrub(value));
    append("findings.jsonl", &line.to_string());
}

/// Records an object the run created, before anything can fail.
fn created(kind: &str, id: &str) {
    append("manifest.txt", &format!("{} {kind} {id}", run()));
}

// --- The recording transport ---------------------------------------------------------------------

/// One call the crate made, with WorkOS's answer.
#[derive(Clone, Debug)]
struct Exchange {
    method: String,
    path: String,
    request: Value,
    status: u16,
    retry_after: Option<String>,
    response: Value,
}

/// Sends through `LaravelTransport` and keeps every exchange (unscrubbed in memory, scrubbed on
/// disk).
#[derive(Clone, Default)]
struct Recorder {
    exchanges: Arc<Mutex<Vec<Exchange>>>,
}

impl Recorder {
    async fn current() -> Self {
        Self::clone(&laravel::resolve::<Self>().await.expect("the recorder"))
    }

    fn all(&self) -> Vec<Exchange> {
        self.exchanges.lock().unwrap().clone()
    }

    fn mark(&self) -> usize {
        self.exchanges.lock().unwrap().len()
    }

    fn since(&self, mark: usize) -> Vec<Exchange> {
        self.all().split_off(mark)
    }

    /// The calls since `mark`, without bodies' secrets: method, path, status, WorkOS's `code`.
    fn summary(&self, mark: usize) -> Value {
        Value::Array(
            self.since(mark)
                .iter()
                .map(|e| {
                    json!({
                        "call": format!("{} {}", e.method, scrub_str(&e.path)),
                        "grant_type": e.request.get("grant_type"),
                        "status": e.status,
                        "code": e.response.get("code").or_else(|| e.response.get("error")),
                    })
                })
                .collect(),
        )
    }
}

#[async_trait]
impl HttpTransport for Recorder {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = req.method.to_string();
        let path = url::Url::parse(&req.url).map_or_else(
            |_| req.url.clone(),
            |u| match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_owned(),
            },
        );
        let request = req
            .body
            .as_ref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        let response = LaravelTransport.execute(req).await?;
        let exchange = Exchange {
            method,
            path,
            request,
            status: response.status.as_u16(),
            retry_after: response
                .headers
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            response: serde_json::from_slice(&response.body).unwrap_or(Value::Null),
        };
        append(
            "exchanges.jsonl",
            &json!({
                "run": run(),
                "call": format!("{} {}", exchange.method, scrub_str(&exchange.path)),
                "request": scrub(&exchange.request),
                "status": exchange.status,
                "retry_after": exchange.retry_after,
                "response": scrub(&exchange.response),
            })
            .to_string(),
        );
        self.exchanges.lock().unwrap().push(exchange);
        Ok(response)
    }
}

// --- The app -------------------------------------------------------------------------------------

fn env() -> Env {
    let (key, client) =
        credentials().unwrap_or_else(|| ("sk_test_unset".to_owned(), "client_unset".to_owned()));
    let mut env = Env::default();
    env.set(
        [
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ),
            ("APP_NAME", "Live Signin".to_owned()),
            ("WORKOS_CLIENT_ID", client),
            ("WORKOS_API_KEY", key),
            (
                "WORKOS_REDIRECT_URL",
                "http://localhost:8000/workos/callback".to_owned(),
            ),
            ("WORKOS_SIGNIN_REGISTER", "true".to_owned()),
            ("WORKOS_SIGNIN_MAGIC_CODE", "true".to_owned()),
            ("WORKOS_SIGNIN_INVITATIONS", "true".to_owned()),
            ("WORKOS_LOCALE", "pt-BR".to_owned()),
            ("WORKOS_LOGOUT", "revoke".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect(),
    );
    env
}

async fn page() -> &'static str {
    "page"
}

async fn whoami(member: Member<WorkosUser>) -> String {
    json!({
        "email": member.email,
        "organization": member.organization(),
        "role": member.role(),
    })
    .to_string()
}

/// The library call with a wrong password, for WorkOS's `429` as `SignInError`.
async fn library_password(request: Request) -> laravel::Result<String> {
    let email = request
        .header("x-live-email")
        .unwrap_or_default()
        .to_owned();
    Ok(
        match signin::password(request, &email, "not-the-password").await {
            Ok(_) => "signed in".to_owned(),
            Err(error) => format!("{error:?}"),
        },
    )
}

fn install(builder: ApplicationBuilder) -> ApplicationBuilder {
    builder
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get("/login", page);
                r.get("/whoami", whoami);
                r.post("/live/password", library_password);
            });
        })
        .with_services(|app| {
            let config = app
                .config()
                .get::<WorkosConfig>()
                .cloned()
                .unwrap_or_default();
            let recorder = Recorder::default();
            let workos = Workos::with_transport(&config, Arc::new(recorder.clone()))
                .expect("credentials are set");
            app.instance(workos);
            app.instance(recorder);
        })
}

fn create() -> Application {
    install(
        Application::configure()
            .replace_env(env())
            .with_workos::<MemoryStore>(),
    )
    .create()
}

/// An invite-only store: refuses every `@example.net` user named `…-refused@`.
struct Refusing(MemoryStore);

impl UserStore for Refusing {
    type User = WorkosUser;

    async fn build(_container: &Container) -> laravel::Result<Self> {
        Ok(Self(MemoryStore::new()))
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        self.0.find(id).await
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        self.0.find_by_workos_id(workos_id).await
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        if profile.email.contains("-refused@") {
            return Err(Refused::new("You need an invitation to sign in.").into());
        }
        self.0.sync(profile).await
    }
}

fn create_refusing() -> Application {
    install(
        Application::configure()
            .replace_env(env())
            .with_workos::<Refusing>(),
    )
    .create()
}

// --- Direct API calls ----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Reply {
    status: u16,
    retry_after: Option<String>,
    body: Value,
}

impl Reply {
    fn code(&self) -> Value {
        self.body
            .get("code")
            .or_else(|| self.body.get("error"))
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// Status, code and the body's keys, without secrets.
    fn shape(&self) -> Value {
        json!({
            "status": self.status,
            "code": self.code(),
            "retry_after": self.retry_after,
            "body": scrub(&self.body),
        })
    }
}

async fn api(method: Method, path: &str, body: Option<Value>) -> Reply {
    let (key, _) = credentials().expect("live credentials");
    let mut request = client::request(method, format!("{BASE}{path}"))
        .header("authorization", format!("Bearer {key}"));
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.expect("WorkOS reachable");
    Reply {
        status: response.status().as_u16(),
        retry_after: response.header("retry-after").map(str::to_owned),
        body: serde_json::from_slice(response.bytes()).unwrap_or(Value::Null),
    }
}

/// `POST /user_management/authenticate` with the client credentials added.
async fn grant(mut body: Value) -> Reply {
    let (key, client) = credentials().expect("live credentials");
    body["client_id"] = json!(client);
    body["client_secret"] = json!(key);
    body["ip_address"] = json!("203.0.113.7");
    body["user_agent"] = json!(UA);
    api(Method::POST, "/user_management/authenticate", Some(body)).await
}

async fn create_user(name: &str, password: Option<&str>, verified: bool) -> (String, String) {
    let email = email(name);
    let mut body = json!({ "email": email, "email_verified": verified, "first_name": "Live" });
    if let Some(password) = password {
        body["password"] = json!(password);
    }
    let reply = api(Method::POST, "/user_management/users", Some(body)).await;
    assert_eq!(reply.status, 201, "create_user {email}: {}", reply.shape());
    let id = reply.body["id"].as_str().unwrap().to_owned();
    created("user", &id);
    (id, email)
}

async fn create_organization(name: &str) -> String {
    let reply = api(
        Method::POST,
        "/organizations",
        Some(json!({ "name": format!("live-{}-{name}", run()) })),
    )
    .await;
    assert!(reply.status < 300, "create_organization: {}", reply.shape());
    let id = reply.body["id"].as_str().unwrap().to_owned();
    created("organization", &id);
    id
}

async fn add_membership(user_id: &str, organization_id: &str) -> Reply {
    let reply = api(
        Method::POST,
        "/user_management/organization_memberships",
        Some(json!({ "user_id": user_id, "organization_id": organization_id })),
    )
    .await;
    assert!(reply.status < 300, "membership: {}", reply.shape());
    reply
}

async fn invite(email: &str, organization_id: Option<&str>, role: Option<&str>) -> Reply {
    let mut body = json!({ "email": email });
    if let Some(org) = organization_id {
        body["organization_id"] = json!(org);
    }
    if let Some(role) = role {
        body["role_slug"] = json!(role);
    }
    let reply = api(Method::POST, "/user_management/invitations", Some(body)).await;
    if let Some(id) = reply.body["id"].as_str() {
        created("invitation", id);
    }
    reply
}

async fn verification_code(id: &str) -> Reply {
    api(
        Method::GET,
        &format!("/user_management/email_verification/{id}"),
        None,
    )
    .await
}

async fn get_user(id: &str) -> Reply {
    api(Method::GET, &format!("/user_management/users/{id}"), None).await
}

async fn sessions(user_id: &str) -> Reply {
    api(
        Method::GET,
        &format!("/user_management/users/{user_id}/sessions"),
        None,
    )
    .await
}

async fn factors(user_id: &str) -> Reply {
    api(
        Method::GET,
        &format!("/user_management/users/{user_id}/auth_factors"),
        None,
    )
    .await
}

async fn list_users_by_email(email: &str) -> Reply {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("email", email)
        .finish();
    api(
        Method::GET,
        &format!("/user_management/users?{query}"),
        None,
    )
    .await
}

async fn sleep(secs: u64) {
    eprintln!("(waiting {secs} s)");
    tokio::time::sleep(Duration::from_secs(secs)).await;
}

// --- TOTP ----------------------------------------------------------------------------------------

fn base32(input: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut count = 0;
    let mut out = Vec::new();
    for c in input.bytes().filter(|c| *c != b'=' && *c != b' ') {
        let value = ALPHABET
            .iter()
            .position(|a| *a == c.to_ascii_uppercase())
            .expect("a base32 secret") as u64;
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&Sha1::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().to_vec()
}

fn totp_at(secret: &str, step: u64) -> String {
    let mac = hmac_sha1(&base32(secret), &step.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let value = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    format!("{:06}", value % 1_000_000)
}

fn step_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30
}

/// A user's authenticator: one code per 30-second window, so no code is sent twice.
#[derive(Clone, Debug)]
struct Authenticator {
    secret: String,
    last: u64,
}

impl Authenticator {
    fn new(secret: &str) -> Self {
        Self {
            secret: secret.to_owned(),
            last: 0,
        }
    }

    async fn code(&mut self) -> String {
        while step_now() <= self.last {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        self.last = step_now();
        totp_at(&self.secret, self.last)
    }
}

#[test]
fn totp_matches_rfc_6238() {
    // RFC 6238's SHA-1 vector: secret "12345678901234567890", T = 59 s → 94287082 (8 digits).
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(totp_at(secret, 1), "287082");
    assert_eq!(totp_at(secret, 1_111_111_109 / 30), "081804");
}

// --- A browser on the crate's routes -------------------------------------------------------------

struct Browser<'a> {
    app: &'a Application,
    last: Option<TestResponse>,
}

impl<'a> Browser<'a> {
    fn new(app: &'a Application) -> Self {
        Self { app, last: None }
    }

    async fn send(&mut self, method: Method, uri: &str, body: Value) -> (u16, Value) {
        let mut request = match method {
            Method::DELETE => self.app.delete(uri),
            _ => self.app.post(uri),
        }
        .header("sec-fetch-site", "same-origin")
        .header("referer", "http://localhost/login")
        .header("user-agent", UA)
        .json(body);
        if let Some(last) = &self.last {
            request = request.with_cookies_from(last);
        }
        let response = request.await;
        let status = response.status().as_u16();
        let json =
            serde_json::from_str(&response.text()).unwrap_or_else(|_| json!(response.text()));
        self.last = Some(response);
        (status, json)
    }

    async fn post(&mut self, uri: &str, body: Value) -> (u16, Value) {
        self.send(Method::POST, uri, body).await
    }

    async fn get(&mut self, uri: &str) -> (u16, String) {
        let mut request = self.app.get(uri).header("user-agent", UA);
        if let Some(last) = &self.last {
            request = request.with_cookies_from(last);
        }
        let response = request.await;
        let status = response.status().as_u16();
        let text = response.text();
        self.last = Some(response);
        (status, text)
    }
}

/// What `drive` saw on the way to a signed-in user.
#[derive(Debug, Default)]
struct Drive {
    steps: Vec<String>,
    authenticator: Option<Authenticator>,
    signed_in: bool,
    last: Value,
}

/// Answers each step of a JSON sign-in until it signs in (or fails): TOTP codes from the
/// enrolment's secret (or `authenticator`), verification codes from WorkOS, the first
/// organization.
async fn drive(
    browser: &mut Browser<'_>,
    recorder: &Recorder,
    mut answer: (u16, Value),
    mut authenticator: Option<Authenticator>,
) -> Drive {
    let mut drive = Drive::default();
    for _ in 0..8 {
        let (status, body) = &answer;
        if *status != 200 && *status != 201 {
            drive.last = body.clone();
            break;
        }
        let Some(step) = body["next"].as_str() else {
            drive.signed_in = body["redirect"].is_string();
            drive.last = body.clone();
            break;
        };
        drive.steps.push(step.to_owned());
        answer = match step {
            "two-factor-enrol" => {
                let secret = body["totp"]["secret"]
                    .as_str()
                    .expect("the enrolment's secret");
                let mut auth = Authenticator::new(secret);
                let code = auth.code().await;
                authenticator = Some(auth);
                browser
                    .post("/workos/two-factor-challenge", json!({ "code": code }))
                    .await
            }
            "two-factor" => {
                let auth = authenticator.as_mut().expect("a known TOTP secret");
                let code = auth.code().await;
                browser
                    .post("/workos/two-factor-challenge", json!({ "code": code }))
                    .await
            }
            "verify-email" => {
                let id = recorder
                    .all()
                    .iter()
                    .rev()
                    .find_map(|e| {
                        e.response["email_verification_id"]
                            .as_str()
                            .map(str::to_owned)
                    })
                    .expect("an email_verification_id");
                let code = verification_code(&id).await.body["code"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                browser
                    .post("/workos/email/verify", json!({ "code": code }))
                    .await
            }
            "organization" => {
                let id = body["organizations"][0]["id"].as_str().unwrap().to_owned();
                browser
                    .post("/workos/organization", json!({ "organization_id": id }))
                    .await
            }
            "sso" => {
                drive.last = body.clone();
                break;
            }
            other => panic!("unexpected step {other}: {}", scrub(body)),
        };
    }
    drive.authenticator = authenticator;
    drive
}

// --- Smoke ---------------------------------------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn a00_smoke(_app: Application) {
    if !live() {
        return;
    }
    let reply = api(Method::GET, "/user_management/users?limit=1", None).await;
    note(
        "smoke",
        "list_users",
        &json!({ "status": reply.status, "count": reply.body["data"].as_array().map(Vec::len) }),
    );
    assert_eq!(reply.status, 200);
}

// --- C2 + C6: password grant, enrolment, challenge, IP and user agent, logout=revoke -------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn b01_password_enrol_challenge_and_logout(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "password_mfa";
    let recorder = Recorder::current().await;
    let (user_id, email) = create_user("mfa", Some("Live-signin-pass-1!"), true).await;

    // First sign-in: MFA required, no factor yet.
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let seen = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
        .unwrap();
    note(
        T,
        "password grant, no factor: WorkOS",
        &json!({ "status": seen.status, "body": scrub(&seen.response) }),
    );
    note(
        T,
        "password grant: what the crate sent",
        &json!({
            "ip_address": seen.request["ip_address"],
            "user_agent": seen.request["user_agent"],
            "signals_id": seen.request.get("signals_id"),
        }),
    );
    note(
        T,
        "route answer",
        &json!({ "status": first.0, "body": scrub(&first.1) }),
    );
    assert_eq!(first.1["next"], "two-factor-enrol", "{}", scrub(&first.1));

    // A wrong code on the enrolment's own challenge.
    let mark = recorder.mark();
    let wrong = browser
        .post("/workos/two-factor-challenge", json!({ "code": "000000" }))
        .await;
    note(T, "enrolment: wrong code (calls)", &recorder.summary(mark));
    note(
        T,
        "enrolment: wrong code (route)",
        &json!({ "status": wrong.0, "body": wrong.1 }),
    );
    let totp_grant = recorder.since(mark).into_iter().find(|e| {
        e.request["grant_type"]
            .as_str()
            .is_some_and(|g| g.contains("mfa-totp"))
    });
    if let Some(e) = totp_grant {
        note(
            T,
            "enrolment: wrong code (WorkOS body)",
            &json!({ "status": e.status, "body": scrub(&e.response) }),
        );
    }

    // The right code, on the enrolment's challenge.
    let mark = recorder.mark();
    let done = drive(&mut browser, &recorder, first.clone(), None).await;
    note(T, "enrolment → signed in (calls)", &recorder.summary(mark));
    note(
        T,
        "enrolment → signed in",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    assert!(done.signed_in, "{:?} {}", done.steps, scrub(&done.last));
    let mut auth = done.authenticator.clone().unwrap();
    let (status, me) = browser.get("/whoami").await;
    note(
        T,
        "whoami after enrolment",
        &json!({ "status": status, "body": me }),
    );

    // What WorkOS stored for the session.
    let s = sessions(&user_id).await;
    note(
        T,
        "sessions after sign-in",
        &json!({
            "status": s.status,
            "sessions": s.body["data"].as_array().map(|d| d.iter().map(|x| json!({
                "ip_address": x["ip_address"], "user_agent": x["user_agent"], "status": x["status"], "auth_method": x["auth_method"],
            })).collect::<Vec<_>>()),
        }),
    );

    // WORKOS_LOGOUT=revoke: the real call.
    let mark = recorder.mark();
    let (status, _) = browser.post("/workos/logout", json!({})).await;
    note(T, "logout=revoke (calls)", &recorder.summary(mark));
    note(T, "logout=revoke (route status)", &json!(status));
    let s = sessions(&user_id).await;
    note(
        T,
        "sessions after logout",
        &json!(
            s.body["data"]
                .as_array()
                .map(|d| d.iter().map(|x| x["status"].clone()).collect::<Vec<_>>())
        ),
    );

    // Second sign-in: the factor exists → mfa_challenge.
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let second = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let seen = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
        .unwrap();
    note(
        T,
        "password grant, with a factor: WorkOS",
        &json!({ "status": seen.status, "body": scrub(&seen.response) }),
    );
    assert_eq!(second.1["next"], "two-factor", "{}", scrub(&second.1));
    let mark = recorder.mark();
    let done = drive(&mut browser, &recorder, second, Some(auth.clone())).await;
    note(T, "challenge → signed in (calls)", &recorder.summary(mark));
    assert!(done.signed_in, "{:?} {}", done.steps, scrub(&done.last));
    auth = done.authenticator.unwrap();

    // WorkOS's own lock on a TOTP challenge, measured directly.
    sleep(61).await;
    let pending = grant_password(&email, "Live-signin-pass-1!").await;
    let token = pending.body["pending_authentication_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let factor = pending.body["authentication_factors"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let challenge = api(
        Method::POST,
        &format!("/auth/factors/{factor}/challenge"),
        Some(json!({})),
    )
    .await;
    note(T, "challenge_factor", &challenge.shape());
    let challenge_id = challenge.body["id"].as_str().unwrap().to_owned();
    for attempt in 1..=4 {
        let r = grant(json!({
            "grant_type": "urn:workos:oauth:grant-type:mfa-totp",
            "code": "000000",
            "pending_authentication_token": token,
            "authentication_challenge_id": challenge_id,
        }))
        .await;
        note(T, &format!("totp wrong code #{attempt}"), &r.shape());
    }
    let right = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:mfa-totp",
        "code": auth.code().await,
        "pending_authentication_token": token,
        "authentication_challenge_id": challenge_id,
    }))
    .await;
    note(
        T,
        "totp right code after 4 wrong (same challenge)",
        &right.shape(),
    );
    // A new challenge on the same pending token: is the lock per challenge or per token?
    let challenge = api(
        Method::POST,
        &format!("/auth/factors/{factor}/challenge"),
        Some(json!({})),
    )
    .await;
    let new_id = challenge.body["id"].as_str().unwrap_or_default().to_owned();
    let right = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:mfa-totp",
        "code": auth.code().await,
        "pending_authentication_token": token,
        "authentication_challenge_id": new_id,
    }))
    .await;
    note(
        T,
        "totp right code, new challenge, same pending token",
        &right.shape(),
    );
}

async fn grant_password(email: &str, password: &str) -> Reply {
    grant(json!({ "grant_type": "password", "email": email, "password": password })).await
}

// --- C6: an abandoned enrolment -----------------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn b02_abandoned_enrolment(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "abandoned_enrolment";
    let recorder = Recorder::current().await;
    let (user_id, email) = create_user("abandon", Some("Live-signin-pass-1!"), true).await;
    let mut browser = Browser::new(&app);
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    assert_eq!(first.1["next"], "two-factor-enrol");
    note(
        T,
        "factors after the enrolment page",
        &scrub(&factors(&user_id).await.body),
    );
    // Abandon: "use another account", then sign in again.
    let (status, _) = browser
        .send(Method::DELETE, "/workos/pending", json!({}))
        .await;
    note(T, "DELETE /pending", &json!(status));
    let mark = recorder.mark();
    let again = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let seen = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
        .unwrap();
    note(
        T,
        "next sign-in: WorkOS",
        &json!({ "status": seen.status, "body": scrub(&seen.response) }),
    );
    note(
        T,
        "next sign-in: route",
        &json!({ "next": again.1["next"], "factors": again.1["factors"] }),
    );
    // Finish it, with the abandoned secret if WorkOS asks for that factor.
    let secret = first.1["totp"]["secret"].as_str().unwrap();
    let done = drive(
        &mut browser,
        &recorder,
        again,
        Some(Authenticator::new(secret)),
    )
    .await;
    note(
        T,
        "finished",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    note(
        T,
        "factors at the end",
        &scrub(&factors(&user_id).await.body),
    );
}

// --- C2 + C3: an unverified user: verify-email, resend, the lock, then MFA ----------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn b03_unverified_password_chain(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "verify_chain";
    let recorder = Recorder::current().await;
    let (_, email) = create_user("unverified", Some("Live-signin-pass-1!"), false).await;
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let seen = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
        .unwrap();
    note(
        T,
        "password grant, unverified: WorkOS",
        &json!({ "status": seen.status, "body": scrub(&seen.response) }),
    );
    assert_eq!(first.1["next"], "verify-email", "{}", scrub(&first.1));
    let id = seen.response["email_verification_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = verification_code(&id).await;
    note(
        T,
        "email_verification object",
        &json!({
            "status": before.status,
            "keys": before.body.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
            "lifetime_s": lifetime(&before.body),
        }),
    );

    // Resend through the route; then does the old ID give the new code?
    let mark = recorder.mark();
    let resent = browser
        .post("/workos/email/verification-notification", json!({}))
        .await;
    note(T, "resend (calls)", &recorder.summary(mark));
    note(
        T,
        "resend (route)",
        &json!({ "status": resent.0, "body": resent.1 }),
    );
    if let Some(e) = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.path.ends_with("/email_verification/send"))
    {
        note(
            T,
            "resend: WorkOS body",
            &json!({ "status": e.status, "body": scrub(&e.response) }),
        );
    }
    let after = verification_code(&id).await;
    note(
        T,
        "old verification ID after a resend",
        &json!({
            "same_code": before.body["code"] == after.body["code"],
            "same_expires_at": before.body["expires_at"] == after.body["expires_at"],
            "updated_at_changed": before.body["updated_at"] != after.body["updated_at"],
        }),
    );

    // A wrong code through the route.
    let mark = recorder.mark();
    let wrong = browser
        .post("/workos/email/verify", json!({ "code": "000000" }))
        .await;
    note(
        T,
        "wrong verification code (calls)",
        &recorder.summary(mark),
    );
    note(
        T,
        "wrong verification code (route)",
        &json!({ "status": wrong.0, "body": wrong.1 }),
    );

    // The resend's code lives under a new verification ID, which a fresh grant names.
    let fresh = grant_password(&email, "Live-signin-pass-1!").await;
    let fresh_id = fresh.body["email_verification_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let latest = verification_code(&fresh_id).await;
    note(
        T,
        "a fresh grant after the resend",
        &json!({
            "status": fresh.status,
            "new_id": fresh_id != id,
            "code_differs_from_old": latest.body["code"] != before.body["code"],
            "lifetime_s": lifetime(&latest.body),
        }),
    );
    let code = latest.body["code"].as_str().unwrap().to_owned();
    let mark = recorder.mark();
    let next = browser
        .post("/workos/email/verify", json!({ "code": code }))
        .await;
    note(
        T,
        "verify with the current code (calls)",
        &recorder.summary(mark),
    );
    note(
        T,
        "after verify: route",
        &json!({ "status": next.0, "next": next.1["next"] }),
    );
    let done = drive(&mut browser, &recorder, next, None).await;
    note(
        T,
        "password → verify → MFA",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    assert!(done.signed_in, "{:?} {}", done.steps, scrub(&done.last));
}

fn lifetime(body: &Value) -> Option<i64> {
    let parse = |k: &str| {
        body[k].as_str().and_then(|s| {
            // RFC 3339 → seconds, enough for a difference.
            let s = s.trim_end_matches('Z');
            let (date, time) = s.split_once('T')?;
            let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
            let (y, m, day) = (d.next()??, d.next()??, d.next()??);
            let time = time.split('.').next()?;
            let mut t = time.split(':').map(|p| p.parse::<i64>().ok());
            let (h, min, sec) = (t.next()??, t.next()??, t.next()??);
            Some((((y * 400 + m * 31 + day) * 24 + h) * 60 + min) * 60 + sec)
        })
    };
    Some(parse("expires_at")? - parse("created_at")?)
}

/// WorkOS's lock on email-verification codes: per code, or per pending token?
#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn b04_verification_lock(_app: Application) {
    if !live() {
        return;
    }
    const T: &str = "verification_lock";
    let (user_id, email) = create_user("vlock", Some("Live-signin-pass-1!"), false).await;
    let pending = grant_password(&email, "Live-signin-pass-1!").await;
    note(T, "password grant", &pending.shape());
    let token = pending.body["pending_authentication_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let id = pending.body["email_verification_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for attempt in 1..=4 {
        let r = grant(json!({
            "grant_type": "urn:workos:oauth:grant-type:email-verification:code",
            "code": "000000",
            "pending_authentication_token": token,
        }))
        .await;
        note(T, &format!("wrong code #{attempt}"), &r.shape());
    }
    let code = verification_code(&id).await.body["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:email-verification:code",
        "code": code,
        "pending_authentication_token": token,
    }))
    .await;
    note(T, "right code after 4 wrong", &r.shape());
    let resend = api(
        Method::POST,
        &format!("/user_management/users/{user_id}/email_verification/send"),
        Some(json!({})),
    )
    .await;
    note(T, "resend", &resend.shape());
    let new = verification_code(&id).await;
    note(
        T,
        "old ID after resend",
        &json!({ "same_code": new.body["code"] == json!(code) }),
    );
    let fresh = grant_password(&email, "Live-signin-pass-1!").await;
    let fresh_id = fresh.body["email_verification_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let new = verification_code(&fresh_id).await;
    note(
        T,
        "fresh grant's verification",
        &json!({ "new_id": fresh_id != id, "code_differs": new.body["code"] != json!(code) }),
    );
    let r = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:email-verification:code",
        "code": new.body["code"],
        "pending_authentication_token": token,
    }))
    .await;
    note(
        T,
        "new code, same pending token, after the lock",
        &r.shape(),
    );
}

// --- C3: magic codes ------------------------------------------------------------------------------

fn last_magic(recorder: &Recorder) -> Option<Exchange> {
    recorder
        .all()
        .into_iter()
        .rev()
        .find(|e| e.method == "POST" && e.path == "/user_management/magic_auth")
}

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn c01_magic_code_known_user(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "magic_known";
    let recorder = Recorder::current().await;
    let (_, email) = create_user("magic", None, true).await;
    let mut browser = Browser::new(&app);
    let sent = browser
        .post("/workos/magic-code", json!({ "email": email }))
        .await;
    note(
        T,
        "send (route)",
        &json!({ "status": sent.0, "body": sent.1 }),
    );
    let magic = last_magic(&recorder).expect("create_magic_auth");
    note(
        T,
        "create_magic_auth",
        &json!({
            "status": magic.status,
            "request": scrub(&magic.request),
            "response": scrub(&magic.response),
            "lifetime_s": lifetime(&magic.response),
        }),
    );
    let mark = recorder.mark();
    let wrong = browser
        .post("/workos/magic-code/verify", json!({ "code": "000000" }))
        .await;
    note(T, "wrong code (calls)", &recorder.summary(mark));
    note(
        T,
        "wrong code (route)",
        &json!({ "status": wrong.0, "body": wrong.1 }),
    );
    if let Some(e) = recorder.since(mark).first() {
        note(
            T,
            "wrong code: WorkOS body",
            &json!({ "status": e.status, "body": scrub(&e.response) }),
        );
    }
    let code = magic.response["code"].as_str().unwrap().to_owned();
    let mark = recorder.mark();
    let next = browser
        .post("/workos/magic-code/verify", json!({ "code": code }))
        .await;
    note(T, "right code (calls)", &recorder.summary(mark));
    let done = drive(&mut browser, &recorder, next, None).await;
    note(
        T,
        "magic → MFA",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
}

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn c02_magic_code_lock_and_errors(_app: Application) {
    if !live() {
        return;
    }
    const T: &str = "magic_lock";
    let (_, email) = create_user("mlock", None, true).await;
    let created = api(
        Method::POST,
        "/user_management/magic_auth",
        Some(json!({ "email": email })),
    )
    .await;
    note(
        T,
        "create_magic_auth",
        &json!({ "status": created.status, "lifetime_s": lifetime(&created.body) }),
    );
    let code = created.body["code"].as_str().unwrap().to_owned();
    let magic = |code: String| {
        grant(
            json!({ "grant_type": "urn:workos:oauth:grant-type:magic-auth:code", "email": email, "code": code }),
        )
    };
    for attempt in 1..=4 {
        note(
            T,
            &format!("wrong code #{attempt}"),
            &magic("000000".to_owned()).await.shape(),
        );
    }
    note(
        T,
        "right code after 4 wrong",
        &magic(code.clone()).await.shape(),
    );
    let again = api(
        Method::POST,
        "/user_management/magic_auth",
        Some(json!({ "email": email })),
    )
    .await;
    note(T, "second create_magic_auth", &again.shape());
    if let Some(new_code) = again.body["code"].as_str() {
        note(
            T,
            "new code after the lock",
            &magic(new_code.to_owned()).await.shape(),
        );
        note(
            T,
            "the new code again (used)",
            &magic(new_code.to_owned()).await.shape(),
        );
    }
    // A code for an email with no magic auth at all.
    let stranger = email_for("mstranger");
    let r = grant(json!({ "grant_type": "urn:workos:oauth:grant-type:magic-auth:code", "email": stranger, "code": "123456" })).await;
    note(T, "magic grant, unknown email", &r.shape());
}

fn email_for(name: &str) -> String {
    email(name)
}

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn c03_magic_code_unknown_and_unverified(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "magic_unknown";
    let recorder = Recorder::current().await;
    // An unknown email through the route (the sign-up toggle's effect).
    let unknown = email("magicnew");
    let mut browser = Browser::new(&app);
    let sent = browser
        .post("/workos/magic-code", json!({ "email": unknown }))
        .await;
    note(
        T,
        "unknown email: send (route)",
        &json!({ "status": sent.0, "body": sent.1 }),
    );
    let magic = last_magic(&recorder).expect("create_magic_auth");
    note(
        T,
        "unknown email: create_magic_auth",
        &json!({ "status": magic.status, "body": scrub(&magic.response) }),
    );
    let listed = list_users_by_email(&unknown).await;
    note(
        T,
        "unknown email: users after send",
        &json!(listed.body["data"].as_array().map(Vec::len)),
    );
    if let Some(id) = listed.body["data"][0]["id"].as_str() {
        created("user", id);
    }
    if let Some(code) = magic.response["code"].as_str() {
        let next = browser
            .post("/workos/magic-code/verify", json!({ "code": code }))
            .await;
        let done = drive(&mut browser, &recorder, next, None).await;
        note(
            T,
            "unknown email: verify",
            &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
        );
        let listed = list_users_by_email(&unknown).await;
        if let Some(id) = listed.body["data"][0]["id"].as_str() {
            created("user", id);
            note(
                T,
                "unknown email: user after verify",
                &json!({ "email_verified": listed.body["data"][0]["email_verified"] }),
            );
        }
    }

    // An unverified user's magic grant.
    let (user_id, email) = create_user("magicunv", None, false).await;
    let created_magic = api(
        Method::POST,
        "/user_management/magic_auth",
        Some(json!({ "email": email })),
    )
    .await;
    let r = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:magic-auth:code",
        "email": email,
        "code": created_magic.body["code"],
    }))
    .await;
    note(T, "unverified user: magic grant", &r.shape());
    note(
        T,
        "unverified user: email_verified after",
        &get_user(&user_id).await.body["email_verified"],
    );
}

// --- C4: invitations, list_users, weak password, Refused ---------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn d01_invitation_register(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "invitation";
    let events = laravel::event::fake();
    let recorder = Recorder::current().await;
    let org = create_organization("invite").await;
    let email = email("invitee");
    let sent = invite(&email, Some(&org), Some("member")).await;
    note(T, "send_invitation", &sent.shape());
    let token = sent.body["token"]
        .as_str()
        .expect("an invitation token")
        .to_owned();
    if let Some(id) = list_users_by_email(&email).await.body["data"][0]["id"].as_str() {
        created("user", id);
    }

    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let first = browser
        .post(
            "/workos/register",
            json!({
                "email": email,
                "password": "Live-signin-pass-1!",
                "password_confirmation": "Live-signin-pass-1!",
                "first_name": "Ivy",
                "invitation_token": token,
            }),
        )
        .await;
    note(T, "register (calls)", &recorder.summary(mark));
    note(
        T,
        "register (route)",
        &json!({ "status": first.0, "next": first.1["next"] }),
    );
    let done = drive(&mut browser, &recorder, first, None).await;
    note(
        T,
        "register → signed in",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    let (status, me) = browser.get("/whoami").await;
    note(T, "whoami", &json!({ "status": status, "body": me }));
    note(
        T,
        "InvitationAccepted events",
        &json!(events.dispatched::<InvitationAccepted>().len()),
    );
    let found = api(
        Method::GET,
        &format!("/user_management/invitations/by_token/{token}"),
        None,
    )
    .await;
    note(T, "find_invitation_by_token after use", &found.shape());

    // The used token, and an unknown one, through the route.
    let mut browser = Browser::new(&app);
    let used = browser
        .post("/workos/register", json!({
            "email": email, "password": "Live-signin-pass-2!", "password_confirmation": "Live-signin-pass-2!",
            "invitation_token": token,
        }))
        .await;
    note(
        T,
        "register with a used token (route)",
        &json!({ "status": used.0, "body": used.1 }),
    );
    let unknown = api(
        Method::GET,
        "/user_management/invitations/by_token/not-a-real-token-123",
        None,
    )
    .await;
    note(T, "find_invitation_by_token, unknown", &unknown.shape());
    let bogus = browser
        .post("/workos/register", json!({
            "email": email, "password": "Live-signin-pass-2!", "password_confirmation": "Live-signin-pass-2!",
            "invitation_token": "not-a-real-token-123",
        }))
        .await;
    note(
        T,
        "register with an unknown token (route)",
        &json!({ "status": bogus.0, "body": bogus.1 }),
    );
}

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn d02_weak_password_and_list_users(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "weak_and_list";
    let recorder = Recorder::current().await;
    let email = email("weak");
    let sent = invite(&email, None, None).await;
    let token = sent.body["token"].as_str().unwrap().to_owned();
    let user = list_users_by_email(&email).await;
    let user_id = user.body["data"][0]["id"].as_str().unwrap().to_owned();
    created("user", &user_id);
    let direct = api(
        Method::PUT,
        &format!("/user_management/users/{user_id}"),
        Some(json!({ "password": "weak" })),
    )
    .await;
    note(T, "update_user weak password (direct)", &direct.shape());
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let answer = browser
        .post("/workos/register", json!({
            "email": email, "password": "weak", "password_confirmation": "weak", "invitation_token": token,
        }))
        .await;
    note(T, "register weak password (calls)", &recorder.summary(mark));
    note(
        T,
        "register weak password (route)",
        &json!({ "status": answer.0, "body": answer.1 }),
    );
    // A plain sign-up with a weak password: create_user's shape.
    let plain = api(
        Method::POST,
        "/user_management/users",
        Some(json!({ "email": email_for("weakplain"), "password": "weak" })),
    )
    .await;
    note(T, "create_user weak password (direct)", &plain.shape());
    if let Some(id) = plain.body["id"].as_str() {
        created("user", id);
    }

    // list_users { email }: exact, case-insensitive, or a prefix match?
    let (_, a) = create_user("list", None, true).await;
    let (_, _) = create_user("list2", None, true).await;
    let prefix = a.trim_end_matches("@example.net").to_owned();
    for (label, query) in [
        ("exact", a.clone()),
        ("upper case", a.to_uppercase()),
        ("prefix", prefix),
        ("domain only", "example.net".to_owned()),
    ] {
        let r = list_users_by_email(&query).await;
        note(
            T,
            &format!("list_users email = {label}"),
            &json!({
                "status": r.status,
                "emails": r.body["data"].as_array().map(|d| d.iter().map(|u| u["email"].clone()).collect::<Vec<_>>()),
            }),
        );
    }
}

#[laravel::test(app = create_refusing)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn d03_refused_revokes_the_session(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "refused";
    let recorder = Recorder::current().await;
    let (user_id, email) = create_user("refused", Some("Live-signin-pass-1!"), true).await;
    let mut browser = Browser::new(&app);
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let mark = recorder.mark();
    let done = drive(&mut browser, &recorder, first, None).await;
    note(
        T,
        "sign-in through the refusing store (calls)",
        &recorder.summary(mark),
    );
    note(
        T,
        "answer",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    let s = sessions(&user_id).await;
    note(
        T,
        "WorkOS sessions after the refusal",
        &json!(
            s.body["data"]
                .as_array()
                .map(|d| d.iter().map(|x| x["status"].clone()).collect::<Vec<_>>())
        ),
    );
}

// --- C5: password reset ---------------------------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn e01_password_reset(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "reset";
    let recorder = Recorder::current().await;
    let (_, email) = create_user("reset", Some("Live-signin-pass-1!"), false).await;
    let mut browser = Browser::new(&app);
    let sent = browser
        .post("/workos/forgot-password", json!({ "email": email }))
        .await;
    note(
        T,
        "forgot-password (route)",
        &json!({ "status": sent.0, "body": sent.1 }),
    );
    let created_reset = recorder
        .all()
        .into_iter()
        .rev()
        .find(|e| e.path == "/user_management/password_reset")
        .expect("reset_password");
    note(
        T,
        "password_reset",
        &json!({
            "status": created_reset.status,
            "request": scrub(&created_reset.request),
            "response": scrub(&created_reset.response),
            "lifetime_s": lifetime(&created_reset.response),
        }),
    );
    let token = created_reset.response["password_reset_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mark = recorder.mark();
    let reset = browser
        .post("/workos/reset-password", json!({
            "token": token, "password": "Live-signin-pass-2!", "password_confirmation": "Live-signin-pass-2!",
        }))
        .await;
    note(
        T,
        "reset-password (route)",
        &json!({ "status": reset.0, "body": reset.1 }),
    );
    if let Some(e) = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.path == "/user_management/password_reset/confirm")
    {
        note(
            T,
            "confirm: user.email_verified",
            &json!({ "status": e.status, "email_verified": e.response["user"]["email_verified"], "keys": e.response.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()) }),
        );
    }
    // Signing in after a reset: verify-email skipped?
    let mut browser = Browser::new(&app);
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-2!" }),
        )
        .await;
    note(
        T,
        "sign-in after reset",
        &json!({ "next": first.1["next"] }),
    );

    // WorkOS's own reset limit (3 a minute per email), measured directly.
    for attempt in 1..=5 {
        let r = api(
            Method::POST,
            "/user_management/password_reset",
            Some(json!({ "email": email })),
        )
        .await;
        note(
            T,
            &format!("password_reset #{attempt}"),
            &json!({ "status": r.status, "retry_after": r.retry_after, "code": r.code(), "body": if r.status == 429 { scrub(&r.body) } else { json!("…") } }),
        );
    }
}

// --- C7: organizations, SSO, auth methods -------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn f01_organization_selection(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "organizations";
    let recorder = Recorder::current().await;
    let (user_id, email) = create_user("orgs", Some("Live-signin-pass-1!"), true).await;
    let a = create_organization("org-a").await;
    let b = create_organization("org-b").await;
    add_membership(&user_id, &a).await;
    add_membership(&user_id, &b).await;
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    let seen = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
        .unwrap();
    note(
        T,
        "password grant, two orgs + MFA: WorkOS",
        &json!({ "status": seen.status, "body": scrub(&seen.response) }),
    );
    let mark = recorder.mark();
    let done = drive(&mut browser, &recorder, first, None).await;
    note(T, "steps (calls)", &recorder.summary(mark));
    note(
        T,
        "steps",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    let (_, me) = browser.get("/whoami").await;
    note(T, "whoami", &json!(me));
    // An organization the sign-in didn't offer, directly.
    let r = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:organization-selection",
        "pending_authentication_token": "not-a-token",
        "organization_id": "org_01NOTREAL",
    }))
    .await;
    note(T, "organization selection, bad token + org", &r.shape());
}

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn f02_sso_required(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "sso";
    let recorder = Recorder::current().await;
    let sso_email = format!("live-{}-sso@example.com", run());
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let answer = browser
        .post(
            "/workos/login",
            json!({ "email": sso_email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    if let Some(e) = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.request["grant_type"] == "password")
    {
        note(
            T,
            "password grant, SSO domain: WorkOS",
            &json!({ "status": e.status, "body": scrub(&e.response) }),
        );
    }
    let redirect = answer.1["redirect"].as_str().unwrap_or_default();
    let query: Vec<(String, String)> = url::Url::parse(redirect)
        .map(|u| {
            u.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .filter(|(k, _)| k != "state" && k != "code_challenge" && k != "client_id")
                .collect()
        })
        .unwrap_or_default();
    note(
        T,
        "route answer",
        &json!({ "status": answer.0, "next": answer.1["next"], "redirect_query": query }),
    );
    let listed = list_users_by_email(&sso_email).await;
    note(
        T,
        "users for the SSO email after",
        &json!(listed.body["data"].as_array().map(Vec::len)),
    );
}

// --- C2: WorkOS's 429 on the password grant -------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn g01_password_rate_limit(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "rate_limit";
    let (_, email) = create_user("ratelimit", Some("Live-signin-pass-1!"), true).await;
    let mut limited = None;
    for attempt in 1..=12 {
        let r = grant_password(&email, "wrong-password").await;
        if r.status == 429 {
            note(T, &format!("wrong password #{attempt}: 429"), &r.shape());
            limited = Some(attempt);
            break;
        }
        note(
            T,
            &format!("wrong password #{attempt}"),
            &json!({ "status": r.status, "code": r.code() }),
        );
    }
    note(T, "429 after", &json!(limited));
    // The library call while limited.
    let response = app
        .post("/live/password")
        .header("sec-fetch-site", "same-origin")
        .header("x-live-email", &email)
        .await;
    note(T, "signin::password while limited", &json!(response.text()));
}

// --- Sign-up toggle, Radar -----------------------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn h01_plain_sign_up_and_radar_fields(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "signup_radar";
    let recorder = Recorder::current().await;
    let email = email("signup");
    let mut browser = Browser::new(&app);
    let mark = recorder.mark();
    let answer = browser
        .post("/workos/register", json!({
            "email": email, "password": "Live-signin-pass-1!", "password_confirmation": "Live-signin-pass-1!",
            "first_name": "Sam", "signals_id": "live-run-not-a-real-signal",
        }))
        .await;
    note(T, "register (calls)", &recorder.summary(mark));
    for e in recorder.since(mark) {
        if let Some(id) = e.response["user"]["id"]
            .as_str()
            .or(e.response["id"].as_str())
            && id.starts_with("user_")
        {
            created("user", id);
        }
        note(
            T,
            &format!("{} {}", e.method, e.path),
            &json!({
                "status": e.status,
                "sent_signals_id": e.request.get("signals_id").is_some(),
                "radar_auth_attempt_id": e.response.get("radar_auth_attempt_id").or_else(|| e.request.get("radar_auth_attempt_id")),
                "body": scrub(&e.response),
            }),
        );
    }
    note(
        T,
        "register (route)",
        &json!({ "status": answer.0, "next": answer.1["next"] }),
    );
    let done = drive(&mut browser, &recorder, answer, None).await;
    note(
        T,
        "sign-up → signed in",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
}

// --- C5 + C2: what a reset does to an unverified user; WorkOS's limits under load ---------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn e02_reset_verification_and_limits(_app: Application) {
    if !live() {
        return;
    }
    const T: &str = "reset_limits";
    let (user_id, email) = create_user("reset2", Some("Live-signin-pass-1!"), false).await;
    let started = api(
        Method::POST,
        "/user_management/password_reset",
        Some(json!({ "email": email })),
    )
    .await;
    let token = started.body["password_reset_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let weak = api(
        Method::POST,
        "/user_management/password_reset/confirm",
        Some(json!({ "token": token, "new_password": "weak" })),
    )
    .await;
    note(T, "confirm with a weak password", &weak.shape());
    let confirmed = api(
        Method::POST,
        "/user_management/password_reset/confirm",
        Some(json!({ "token": token, "new_password": "Live-signin-pass-2!" })),
    )
    .await;
    note(
        T,
        "confirm: response email_verified",
        &json!({ "status": confirmed.status, "email_verified": confirmed.body["user"]["email_verified"] }),
    );
    note(
        T,
        "user email_verified right after",
        &get_user(&user_id).await.body["email_verified"],
    );
    sleep(3).await;
    note(
        T,
        "user email_verified 3 s later",
        &get_user(&user_id).await.body["email_verified"],
    );
    let signed = grant_password(&email, "Live-signin-pass-2!").await;
    note(
        T,
        "password grant after the reset",
        &json!({ "status": signed.status, "code": signed.code() }),
    );
    note(
        T,
        "user email_verified after the grant",
        &get_user(&user_id).await.body["email_verified"],
    );
    let used = api(
        Method::POST,
        "/user_management/password_reset/confirm",
        Some(json!({ "token": token, "new_password": "Live-signin-pass-3!" })),
    )
    .await;
    note(T, "confirm with the used token", &used.shape());

    // Wrong passwords until WorkOS answers 429 (or 40 tries).
    let (_, limited) = create_user("ratelimit2", Some("Live-signin-pass-1!"), true).await;
    let started = SystemTime::now();
    let mut seen = None;
    for attempt in 1..=40 {
        let r = grant_password(&limited, "wrong-password").await;
        if r.status != 400 {
            note(T, &format!("wrong password #{attempt}"), &r.shape());
            seen = Some(attempt);
            break;
        }
    }
    note(
        T,
        "password grant limit",
        &json!({ "first_non_400_at": seen, "elapsed_s": started.elapsed().unwrap().as_secs() }),
    );
    let mut seen = None;
    for attempt in 6..=20 {
        let r = api(
            Method::POST,
            "/user_management/password_reset",
            Some(json!({ "email": limited })),
        )
        .await;
        if r.status != 201 {
            note(T, &format!("password_reset #{attempt}"), &r.shape());
            seen = Some(attempt);
            break;
        }
    }
    note(
        T,
        "password_reset limit",
        &json!({ "first_non_201_at": seen }),
    );
    let mut seen = None;
    for attempt in 1..=8 {
        let r = api(
            Method::POST,
            "/user_management/magic_auth",
            Some(json!({ "email": limited })),
        )
        .await;
        if r.status != 201 {
            note(T, &format!("magic_auth #{attempt}"), &r.shape());
            seen = Some(attempt);
            break;
        }
    }
    note(T, "magic_auth limit", &json!({ "first_non_201_at": seen }));
}

// --- C4: an invitation older than 10 minutes ------------------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID; waits 11 minutes"]
async fn x01_stale_invitation(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "stale_invitation";
    let recorder = Recorder::current().await;
    let org = create_organization("stale").await;
    let email = email("stale");
    let sent = invite(&email, Some(&org), Some("member")).await;
    let token = sent.body["token"].as_str().unwrap().to_owned();
    if let Some(id) = list_users_by_email(&email).await.body["data"][0]["id"].as_str() {
        created("user", id);
    }
    sleep(11 * 60).await;
    let mut browser = Browser::new(&app);
    let first = browser
        .post("/workos/register", json!({
            "email": email, "password": "Live-signin-pass-1!", "password_confirmation": "Live-signin-pass-1!",
            "invitation_token": token,
        }))
        .await;
    note(
        T,
        "register after 11 minutes",
        &json!({ "status": first.0, "next": first.1["next"] }),
    );
    let done = drive(&mut browser, &recorder, first, None).await;
    note(
        T,
        "→ signed in",
        &json!({ "steps": done.steps, "signed_in": done.signed_in, "last": scrub(&done.last) }),
    );
    let (_, me) = browser.get("/whoami").await;
    note(T, "whoami", &json!(me));
}

// --- C6: a TOTP challenge older than its 10 minutes ----------------------------------------------

#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID; waits 11 minutes"]
async fn x02_expired_totp_challenge(app: Application) {
    if !live() {
        return;
    }
    const T: &str = "expired_challenge";
    let recorder = Recorder::current().await;
    let (_, email) = create_user("expired", Some("Live-signin-pass-1!"), true).await;
    // An enrolment shown (its challenge created), answered 11 minutes later.
    let mut browser = Browser::new(&app);
    let first = browser
        .post(
            "/workos/login",
            json!({ "email": email, "password": "Live-signin-pass-1!" }),
        )
        .await;
    assert_eq!(first.1["next"], "two-factor-enrol");
    let mut auth = Authenticator::new(first.1["totp"]["secret"].as_str().unwrap());
    sleep(11 * 60).await;
    let mark = recorder.mark();
    let late = browser
        .post(
            "/workos/two-factor-challenge",
            json!({ "code": auth.code().await }),
        )
        .await;
    note(
        T,
        "enrolment answered after 11 min (calls)",
        &recorder.summary(mark),
    );
    if let Some(e) = recorder
        .since(mark)
        .into_iter()
        .find(|e| e.path == "/user_management/authenticate")
    {
        note(
            T,
            "enrolment after 11 min: WorkOS body",
            &json!({ "status": e.status, "body": scrub(&e.response) }),
        );
    }
    note(
        T,
        "enrolment after 11 min: route",
        &json!({ "status": late.0, "body": scrub(&late.1) }),
    );
    // Since the fix: a new challenge and the same code, so the late answer signs in.
    assert_eq!(late.1["next"], Value::Null, "{}", scrub(&late.1));
    assert!(late.1["redirect"].is_string(), "{}", scrub(&late.1));
}

/// A new challenge on an enrolled but unverified factor: usable for the TOTP grant? (The
/// crate's way out of an expired enrolment challenge.)
#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn b05_new_challenge_on_an_enrolment(_app: Application) {
    if !live() {
        return;
    }
    const T: &str = "rechallenge";
    let (user_id, email) = create_user("rechallenge", Some("Live-signin-pass-1!"), true).await;
    let pending = grant_password(&email, "Live-signin-pass-1!").await;
    let token = pending.body["pending_authentication_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let enrolled = api(
        Method::POST,
        &format!("/user_management/users/{user_id}/auth_factors"),
        Some(json!({ "type": "totp", "totp_issuer": "Live Signin", "totp_user": email })),
    )
    .await;
    let factor = enrolled.body["authentication_factor"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let secret = enrolled.body["authentication_factor"]["totp"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    note(
        T,
        "enrolment challenge lifetime",
        &json!(lifetime(&enrolled.body["authentication_challenge"])),
    );
    let challenge = api(
        Method::POST,
        &format!("/auth/factors/{factor}/challenge"),
        Some(json!({})),
    )
    .await;
    note(
        T,
        "challenge_factor on the unverified factor",
        &challenge.shape(),
    );
    let mut auth = Authenticator::new(&secret);
    let r = grant(json!({
        "grant_type": "urn:workos:oauth:grant-type:mfa-totp",
        "code": auth.code().await,
        "pending_authentication_token": token,
        "authentication_challenge_id": challenge.body["id"],
    }))
    .await;
    note(
        T,
        "TOTP grant with the new challenge",
        &json!({ "status": r.status, "code": r.code() }),
    );
}

// --- Cleanup ---------------------------------------------------------------------------------------

/// Deletes every user and organization this run created (the manifest, then a sweep of
/// `live-<run>-` emails and organization names), and revokes its pending invitations.
#[laravel::test(app = create)]
#[ignore = "live: needs WORKOS_LIVE_API_KEY and WORKOS_LIVE_CLIENT_ID"]
async fn z99_sweep(_app: Application) {
    if !live() {
        return;
    }
    let prefix = format!("live-{}-", run());
    let all_runs = std::env::var("WORKOS_LIVE_SWEEP_ALL").is_ok();
    let ours = |s: &str| {
        if all_runs {
            s.starts_with("live-")
        } else {
            s.starts_with(&prefix)
        }
    };

    // Invitations first (pending ones are revoked; the rest go with their user).
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(a) => format!("/user_management/invitations?limit=100&after={a}"),
            None => "/user_management/invitations?limit=100".to_owned(),
        };
        let page = api(Method::GET, &path, None).await;
        for inv in page.body["data"].as_array().cloned().unwrap_or_default() {
            if inv["state"] == "pending" && inv["email"].as_str().is_some_and(ours) {
                let id = inv["id"].as_str().unwrap();
                let r = api(
                    Method::POST,
                    &format!("/user_management/invitations/{id}/revoke"),
                    Some(json!({})),
                )
                .await;
                eprintln!("revoke invitation {id}: {}", r.status);
            }
        }
        after = page.body["list_metadata"]["after"]
            .as_str()
            .map(str::to_owned);
        if after.is_none() {
            break;
        }
    }

    let mut users = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(a) => format!("/user_management/users?limit=100&after={a}"),
            None => "/user_management/users?limit=100".to_owned(),
        };
        let page = api(Method::GET, &path, None).await;
        for user in page.body["data"].as_array().cloned().unwrap_or_default() {
            if user["email"].as_str().is_some_and(ours) {
                users.push(user["id"].as_str().unwrap().to_owned());
            }
        }
        after = page.body["list_metadata"]["after"]
            .as_str()
            .map(str::to_owned);
        if after.is_none() {
            break;
        }
    }
    for id in &users {
        let r = api(
            Method::DELETE,
            &format!("/user_management/users/{id}"),
            None,
        )
        .await;
        eprintln!("delete user {id}: {}", r.status);
    }

    let mut orgs = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(a) => format!("/organizations?limit=100&after={a}"),
            None => "/organizations?limit=100".to_owned(),
        };
        let page = api(Method::GET, &path, None).await;
        for org in page.body["data"].as_array().cloned().unwrap_or_default() {
            if org["name"].as_str().is_some_and(ours) {
                orgs.push(org["id"].as_str().unwrap().to_owned());
            }
        }
        after = page.body["list_metadata"]["after"]
            .as_str()
            .map(str::to_owned);
        if after.is_none() {
            break;
        }
    }
    for id in &orgs {
        let r = api(Method::DELETE, &format!("/organizations/{id}"), None).await;
        eprintln!("delete organization {id}: {}", r.status);
    }

    // Anything in the manifest the sweep missed (an email that never matched).
    let manifest = std::fs::read_to_string(out_dir().join("manifest.txt")).unwrap_or_default();
    for line in manifest.lines() {
        let mut parts = line.split(' ');
        let (Some(r), Some(kind), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if !all_runs && r != run() {
            continue;
        }
        let path = match kind {
            "user" if !users.iter().any(|u| u == id) => format!("/user_management/users/{id}"),
            "organization" if !orgs.iter().any(|o| o == id) => format!("/organizations/{id}"),
            _ => continue,
        };
        let r = api(Method::DELETE, &path, None).await;
        eprintln!("delete {kind} {id} (manifest): {}", r.status);
    }
    note(
        "sweep",
        "deleted",
        &json!({ "users": users.len(), "organizations": orgs.len() }),
    );
}
