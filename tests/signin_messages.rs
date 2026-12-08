//! C10: the sign-in routes' validation messages and WorkOS's password rules, worded by
//! `WorkosConfig.signin.messages`. The defaults are the framework's English; an app translates
//! them (Laravel Rust 0.2 has no lang files, FW-17), field names included.
#![cfg(all(feature = "testing", feature = "signin"))]

use laravel::Application;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesHttpRequests, TestRequest};
use laravel_workos::WithWorkos;
use laravel_workos::WorkosConfig;
use laravel_workos::signin::{FailedPasswordRule, SignInError};
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{FakeWorkos, TestWorkos, profile};
use serde_json::json;

const CLIENT: &str = "client_test";

fn builder() -> ApplicationBuilder {
    let mut env = Env::default();
    env.set(
        [
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_URL", "http://localhost"),
            ("WORKOS_CLIENT_ID", CLIENT),
            ("WORKOS_API_KEY", "sk_test_123"),
            ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
            ("WORKOS_SIGNIN_REGISTER", "true"),
            ("WORKOS_SIGNIN_MAGIC_CODE", "true"),
        ]
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>();
    let fake = FakeWorkos::new(CLIENT).user(profile("user_01", "dora@example.com"));
    TestWorkos::install(builder, &fake)
}

fn english() -> Application {
    builder().create()
}

fn portuguese() -> Application {
    builder()
        .with_config(|config, _| {
            let messages = &mut config.section_mut::<WorkosConfig>().signin.messages;
            messages.required = "O campo :attribute é obrigatório.".into();
            messages.email = "O campo :attribute deve ser um e-mail válido.".into();
            messages.confirmed = "A confirmação de :attribute não confere.".into();
            messages.attributes.insert("email".into(), "e-mail".into());
            messages
                .attributes
                .insert("password".into(), "senha".into());
            messages.attributes.insert("code".into(), "código".into());
            messages.password_rules.insert(
                "password_too_short".into(),
                "A senha precisa ter pelo menos :min caracteres.".into(),
            );
        })
        .create()
}

fn post_json(app: &Application, path: &str) -> TestRequest {
    app.post(path)
        .header("referer", "http://localhost/login")
        .header("sec-fetch-site", "same-origin")
        .header("accept", "application/json")
}

#[laravel::test(app = english)]
async fn the_defaults_are_the_framework_s_english(app: Application) {
    post_json(&app, "/workos/login")
        .json(json!({}))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({
                "email": ["The email field is required."],
                "password": ["The password field is required."],
            }),
        );
    post_json(&app, "/workos/login")
        .json(json!({ "email": "not-an-email", "password": "x" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.email",
            json!(["The email field must be a valid email address."]),
        );
    post_json(&app, "/workos/register")
        .json(json!({ "email": "eva@example.com", "password": "a-good-password", "password_confirmation": "other" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.password",
            json!(["The password field confirmation does not match."]),
        );
    post_json(&app, "/workos/magic-code")
        .json(json!({}))
        .await
        .assert_status(422)
        .assert_json_path("errors.email", json!(["The email field is required."]));
    // WorkOS's own wording for its password rules.
    post_json(&app, "/workos/register")
        .json(json!({ "email": "eva@example.com", "password": "weak", "password_confirmation": "weak" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.password",
            json!([
                "The provided password does not meet the minimum length requirements. Please try a password with 10 or more characters.",
                "The provided password is not strong enough.",
            ]),
        );
}

#[laravel::test(app = portuguese)]
async fn an_app_translates_the_validation_and_the_field_names(app: Application) {
    post_json(&app, "/workos/login")
        .json(json!({}))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({
                "email": ["O campo e-mail é obrigatório."],
                "password": ["O campo senha é obrigatório."],
            }),
        );
    post_json(&app, "/workos/forgot-password")
        .json(json!({ "email": "not-an-email" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.email",
            json!(["O campo e-mail deve ser um e-mail válido."]),
        );
    post_json(&app, "/workos/reset-password")
        .json(json!({ "token": "t", "password": "a-good-password", "password_confirmation": "other" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.password",
            json!(["A confirmação de senha não confere."]),
        );
    post_json(&app, "/workos/magic-code/verify")
        .json(json!({}))
        .await
        .assert_status(422)
        .assert_json_path("errors.code", json!(["O campo código é obrigatório."]));
}

/// A rule with a template is translated (`:min` from WorkOS's policy); one without keeps WorkOS's
/// message.
#[laravel::test(app = portuguese)]
async fn an_app_translates_workos_s_password_rules_by_code(app: Application) {
    post_json(&app, "/workos/register")
        .json(json!({ "email": "eva@example.com", "password": "weak", "password_confirmation": "weak" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.password",
            json!([
                "A senha precisa ter pelo menos 10 caracteres.",
                "The provided password is not strong enough.",
            ]),
        );
}

/// The library call gives the app the codes to translate itself.
#[laravel::test(app = english)]
async fn the_library_error_carries_the_rule_codes(_app: Application) {
    let error = laravel_workos::signin::reset_password("reset_nope", "weak").await;
    assert!(matches!(error, Err(SignInError::InvalidResetToken)));

    let fake = FakeWorkos::current().await;
    let _ = laravel_workos::signin::create_password_reset("dora@example.com").await;
    let token = fake.last_password_reset("dora@example.com").unwrap().token;
    let Err(SignInError::WeakPassword(rules)) =
        laravel_workos::signin::reset_password(&token, "weak").await
    else {
        panic!("a weak password");
    };
    let codes: Vec<(&str, Option<u32>)> = rules
        .iter()
        .map(|rule: &FailedPasswordRule| (rule.code.as_str(), rule.minimum_length))
        .collect();
    assert_eq!(
        codes,
        [
            ("password_too_short", Some(10)),
            ("password_too_weak", None)
        ]
    );
}

/// A browser form sends empty fields (which the `web` stack turns into `null`), not missing ones:
/// they get the same `required` message.
#[laravel::test(app = portuguese)]
async fn empty_form_fields_are_required_too(app: Application) {
    let post_form = |path: &'static str| {
        app.post(path)
            .header("referer", "http://localhost/login")
            .header("sec-fetch-site", "same-origin")
            .header("accept", "application/json")
    };
    post_form("/workos/login")
        .form([("email", ""), ("password", "")])
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({
                "email": ["O campo e-mail é obrigatório."],
                "password": ["O campo senha é obrigatório."],
            }),
        );
    post_form("/workos/forgot-password")
        .form([("email", "")])
        .await
        .assert_status(422)
        .assert_json_path("errors.email", json!(["O campo e-mail é obrigatório."]));
    post_form("/workos/magic-code/verify")
        .form([("code", "")])
        .await
        .assert_status(422)
        .assert_json_path("errors.code", json!(["O campo código é obrigatório."]));
    post_form("/workos/reset-password")
        .form([
            ("token", ""),
            ("password", "a-good-password"),
            ("password_confirmation", "a-good-password"),
        ])
        .await
        .assert_status(422)
        .assert_json_path("errors.token", json!(["O campo token é obrigatório."]));
}
