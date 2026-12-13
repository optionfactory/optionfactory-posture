pub(crate) mod pages;

use crate::collect::Client;
use crate::machines;
use axum::Router;
use axum::extract::{Extension, Path as UrlPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use oidc_login::axum::{AuditEvent, AuthError, OidcAuth};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const STYLE: &str = include_str!("web/posture.css");
/// Under the SIL Open Font License, `web/fonts/OFL.txt`.
const FONTS: [(&str, &[u8]); 3] = [
    (
        "/fonts/space-grotesk-latin.woff2",
        include_bytes!("web/fonts/space-grotesk-latin.woff2"),
    ),
    (
        "/fonts/inter-latin.woff2",
        include_bytes!("web/fonts/inter-latin.woff2"),
    ),
    (
        "/fonts/jetbrains-mono-latin.woff2",
        include_bytes!("web/fonts/jetbrains-mono-latin.woff2"),
    ),
];
const ADMINS_ONLY: &str = "Only the admins see this page.";

/// Who is signed in: an admin reads every page, an owner of machines on the list only the pages of those machines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Viewer {
    pub email: String,
    pub admin: bool,
}

struct Web {
    reports: PathBuf,
    machines: PathBuf,
}

/// The pages of the reports, read-only: all of them for the admins on the list, those of their own machines for the
/// owners.
pub fn pages(
    reports: PathBuf,
    machines: PathBuf,
    admins: PathBuf,
    login: oidc_login::Config,
) -> Result<Router, String> {
    let auth = build_auth(machines.clone(), admins, login)?;
    let web = Arc::new(Web { reports, machines });
    Ok(router(web, &auth))
}

fn build_auth(machines: PathBuf, admins: PathBuf, login: oidc_login::Config) -> Result<OidcAuth, String> {
    OidcAuth::new(Some(login))
        .map_err(|e| format!("login: {e}"))
        .map(|auth| {
            auth.cookie_prefix("posture")
                .authorize(
                    move |session, extensions| match viewer(&admins, &machines, &session.user) {
                        Some(v) => {
                            extensions.insert(v);
                            Ok(())
                        }
                        None => Err(AuthError::Forbidden(format!(
                            "{} is not an admin and owns no machine on the list.",
                            session.user
                        ))),
                    },
                )
                .render_message(message)
                .on_event(|event, extensions| {
                    let client = extensions
                        .get::<Client>()
                        .map(|c| c.0.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    match event {
                        AuditEvent::SignedIn { .. } => {}
                        AuditEvent::Refused {
                            user: Some(email),
                            reason,
                        } => {
                            eprintln!("optionfactory-posture: {email} refused from {client}: {reason}");
                        }
                        AuditEvent::Refused { user: None, reason } | AuditEvent::Error { reason } => {
                            eprintln!("optionfactory-posture: login from {client}: {reason}");
                        }
                    }
                })
        })
}

fn router(web: Arc<Web>, auth: &OidcAuth) -> Router {
    let mut public = Router::new().route(
        "/posture.css",
        get(|| async {
            (
                [
                    (header::CONTENT_TYPE, "text/css; charset=utf-8"),
                    (header::CACHE_CONTROL, "max-age=3600"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                STYLE,
            )
        }),
    );
    for (path, font) in FONTS {
        public = public.route(
            path,
            get(move || async move {
                (
                    [
                        (header::CONTENT_TYPE, "font/woff2"),
                        (header::CACHE_CONTROL, "max-age=604800"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    font,
                )
            }),
        );
    }
    let protected = Router::new()
        .route("/", get(overview))
        .route("/machines/{name}", get(machine))
        .route("/people", get(people))
        .route("/people/{owner}", get(person))
        .route("/types", get(kinds))
        .route("/types/{kind}", get(kind))
        .route("/checks", get(checks))
        .route("/checks/{name}", get(check));

    public
        .merge(auth.routes())
        .merge(auth.protect(protected))
        .with_state(web)
}

/// `?show=attention`, `?show=passing` or `?show=silent`: the machines of a summary card.
#[derive(Deserialize)]
struct Show {
    show: Option<String>,
}

async fn overview(
    State(web): State<Arc<Web>>,
    Extension(viewer): Extension<Viewer>,
    Query(query): Query<Show>,
) -> Response {
    render_page(web, viewer, "", move |web, viewer| {
        pages::render_overview(web, viewer, query.show.as_deref())
    })
    .await
}

async fn machine(
    State(web): State<Arc<Web>>,
    Extension(viewer): Extension<Viewer>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    render_page(web, viewer, "Not on the list of machines.", move |web, viewer| {
        pages::render_machine(web, viewer, &name)
    })
    .await
}

async fn people(State(web): State<Arc<Web>>, Extension(viewer): Extension<Viewer>) -> Response {
    render_page(web, viewer, ADMINS_ONLY, pages::render_people).await
}

async fn person(
    State(web): State<Arc<Web>>,
    Extension(viewer): Extension<Viewer>,
    UrlPath(owner): UrlPath<String>,
    Query(query): Query<Show>,
) -> Response {
    render_page(web, viewer, "Owns no machine on the list.", move |web, viewer| {
        pages::render_person(web, viewer, &owner, query.show.as_deref())
    })
    .await
}

async fn kinds(State(web): State<Arc<Web>>, Extension(viewer): Extension<Viewer>) -> Response {
    render_page(web, viewer, ADMINS_ONLY, pages::render_types).await
}

async fn kind(
    State(web): State<Arc<Web>>,
    Extension(viewer): Extension<Viewer>,
    UrlPath(kind): UrlPath<String>,
    Query(query): Query<Show>,
) -> Response {
    render_page(web, viewer, "No such type of machine.", move |web, viewer| {
        pages::render_kind(web, viewer, &kind, query.show.as_deref())
    })
    .await
}

async fn checks(State(web): State<Arc<Web>>, Extension(viewer): Extension<Viewer>) -> Response {
    render_page(web, viewer, ADMINS_ONLY, pages::render_checks).await
}

async fn check(
    State(web): State<Arc<Web>>,
    Extension(viewer): Extension<Viewer>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    render_page(web, viewer, "No such check.", move |web, viewer| {
        pages::render_check(web, viewer, &name)
    })
    .await
}

/// `missing` is the message when the page has nothing to show, for a name not on the list.
async fn render_page(
    web: Arc<Web>,
    viewer: Viewer,
    missing: &'static str,
    render: impl FnOnce(&Web, &Viewer) -> Result<Option<String>, String> + Send + 'static,
) -> Response {
    let rendered = tokio::task::spawn_blocking(move || render(&web, &viewer)).await;
    match rendered {
        Ok(Ok(Some(page))) => html(StatusCode::OK, page),
        Ok(Ok(None)) => message(StatusCode::NOT_FOUND, missing),
        Ok(Err(e)) => {
            eprintln!("optionfactory-posture: {e}");
            message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The reports cannot be read: see the log of the collector.",
            )
        }
        Err(e) => {
            eprintln!("optionfactory-posture: {e}");
            message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong: see the log of the collector.",
            )
        }
    }
}

/// Read again at every request: who is taken off the admins, or whose last machine leaves the list, is signed out.
fn viewer(admins: &Path, machines_file: &Path, email: &str) -> Option<Viewer> {
    let admin = is_admin(admins, email);
    let owner = || match machines::read(machines_file) {
        Ok(machines) => machines.iter().any(|machine| machine.owner.eq_ignore_ascii_case(email)),
        Err(e) => {
            eprintln!("optionfactory-posture: {e}");
            false
        }
    };
    (admin || owner()).then(|| Viewer {
        email: email.to_string(),
        admin,
    })
}

fn is_admin(admins: &Path, email: &str) -> bool {
    match std::fs::read_to_string(admins) {
        Ok(text) => text
            .lines()
            .map(str::trim)
            .any(|line| !line.starts_with('#') && !line.is_empty() && line.eq_ignore_ascii_case(email)),
        Err(e) => {
            eprintln!("optionfactory-posture: {}: {e}", admins.display());
            false
        }
    }
}

pub(crate) fn url_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn html(status: StatusCode, page: String) -> Response {
    (
        status,
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; \
                 base-uri 'none'; form-action 'none'",
            ),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(page),
    )
        .into_response()
}

fn message(status: StatusCode, text: &str) -> Response {
    let body = format!(
        "<div class=\"message\"><p>{}</p><p><a href=\"/login\">Sign in</a></p></div>",
        pages::escape(text)
    );
    html(status, pages::page("Sign in", "", &[], None, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    #[test]
    fn only_an_admin_or_an_owner_is_a_viewer() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        std::fs::write(dir.join("admins"), "# domain-admins\nmario.rossi@optionfactory.net\n").unwrap();
        std::fs::write(
            dir.join("machines"),
            format!("kup luigi.verdi@optionfactory.net {}\n", "0".repeat(64)),
        )
        .unwrap();

        let resolved = [
            "mario.rossi@optionfactory.net",
            "luigi.verdi@optionfactory.net",
            "anna.bianchi@optionfactory.net",
        ]
        .map(|email| viewer(&dir.join("admins"), &dir.join("machines"), email).map(|v| (v.email, v.admin)));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            resolved,
            [
                Some(("mario.rossi@optionfactory.net".to_string(), true)),
                Some(("luigi.verdi@optionfactory.net".to_string(), false)),
                None,
            ]
        );
    }

    #[test]
    fn taking_someone_off_admins_revokes_their_session_immediately() {
        let dir = std::env::temp_dir().join(format!("optionfactory-posture-web-revoke-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        let admins_file = dir.join("admins");
        let machines_file = dir.join("machines");
        std::fs::write(&admins_file, "mario.rossi@optionfactory.net\n").unwrap();
        std::fs::write(&machines_file, "").unwrap();

        let login: oidc_login::Config = serde_json::from_value(serde_json::json!({
            "issuer": "https://accounts.google.com",
            "endpoints": {
                "authorization": "https://accounts.google.com/o/oauth2/v2/auth",
                "token": "https://oauth2.googleapis.com/token"
            },
            "client_id": "client",
            "client_secret": "",
            "public_url": "https://posture.optionfactory.net",
            "allow": "claims.email_verified == true && 'hd' in claims && claims.hd == 'optionfactory.net'"
        }))
        .unwrap();

        let auth = build_auth(machines_file.clone(), admins_file.clone(), login).unwrap();
        let cookie_name = auth.session_cookie_name().unwrap();
        let signed = auth
            .client()
            .unwrap()
            .seal_session(&oidc_login::Session {
                user: "mario.rossi@optionfactory.net".into(),
                expires: Timestamp::now().as_second() + 300,
                claims: Default::default(),
            })
            .unwrap();
        let cookie = format!("{cookie_name}={signed}");
        let app = router(
            Arc::new(Web {
                reports: dir.join("reports"),
                machines: machines_file,
            }),
            &auth,
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (addr, handle) = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(axum::serve(listener, app).into_future());
            (addr, handle)
        });
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into();

        // While on admins, /people is served; taking them off revokes immediately with 403 and clears cookie.
        let url = format!("http://{addr}/people");
        let allowed = rt.block_on(async {
            tokio::task::spawn_blocking({
                let agent = agent.clone();
                let url = url.clone();
                let cookie = cookie.clone();
                move || agent.get(&url).header("Cookie", &cookie).call().unwrap().status()
            })
            .await
            .unwrap()
        });
        assert_eq!(allowed, 200);

        std::fs::write(&admins_file, "").unwrap();
        let (revoked_status, cleared) = rt.block_on(async {
            tokio::task::spawn_blocking(move || {
                let resp = agent.get(&url).header("Cookie", &cookie).call().unwrap();
                let set_cookie = resp
                    .headers()
                    .get("set-cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (resp.status(), set_cookie)
            })
            .await
            .unwrap()
        });
        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(revoked_status, 403);
        assert!(cleared.contains("Max-Age=0"));
    }
}
