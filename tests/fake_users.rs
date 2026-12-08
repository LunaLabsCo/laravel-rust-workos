//! C10: what `FakeWorkos` keeps of a user's password, and how an app's own `create_user` call
//! reads WorkOS's refusals. A user created with a `password_hash` (an app's import) signs in with
//! the original password, a reset's new password replaces the old one at the password grant, and
//! `ApiErrorKind` tells a taken email from the other refusals.
#![cfg(feature = "testing")]

use laravel_workos::Workos;
use laravel_workos::config::WorkosConfig;
use laravel_workos::testing::{FakeWorkos, profile};
use laravel_workos::workos::CreateUserPasswordHashType;
use laravel_workos::workos::user_management::{
    AuthenticateWithPasswordParams, CreateUserParams, CreateUserParamsBody, Password,
};

const CLIENT: &str = "client_test";

fn fake() -> (FakeWorkos, Workos) {
    let fake = FakeWorkos::new(CLIENT);
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");
    (fake, workos)
}

/// Laravel's hash of `password`: bcrypt, `$2y$`, 4 rounds to keep the test fast.
fn laravel_hash(password: &str) -> String {
    bcrypt::hash_with_result(password, 4)
        .expect("hash")
        .format_for_version(bcrypt::Version::TwoY)
}

async fn create(workos: &Workos, email: &str, password: Password) -> String {
    let mut body = CreateUserParamsBody::new(email);
    body.email_verified = Some(true);
    body.password = Some(password);
    workos
        .client()
        .user_management()
        .create_user(CreateUserParams::new(body))
        .await
        .expect("create user")
        .id
}

/// The password grant's answer: the user's ID, or WorkOS's error code.
async fn sign_in(workos: &Workos, email: &str, password: &str) -> Result<String, String> {
    workos
        .client()
        .user_management()
        .authenticate_with_password(AuthenticateWithPasswordParams::new(email, password))
        .await
        .map(|answer| answer.user.id)
        .map_err(|error| {
            error
                .api()
                .and_then(|api| api.code.clone())
                .unwrap_or_default()
        })
}

#[tokio::test]
async fn an_imported_bcrypt_hash_signs_in_with_the_original_password() {
    let (fake, workos) = fake();
    let hash = laravel_hash("the-old-password");
    let id = create(
        &workos,
        "ana@example.com",
        Password::Hashed {
            password_hash: hash.clone(),
            password_hash_type: CreateUserPasswordHashType::Bcrypt,
            password_salt_position: None,
        },
    )
    .await;

    assert_eq!(
        sign_in(&workos, "ana@example.com", "the-old-password").await,
        Ok(id.clone())
    );
    assert_eq!(
        sign_in(&workos, "ana@example.com", "a-wrong-password").await,
        Err("invalid_credentials".to_owned())
    );

    let imported = fake.password_hash_of(&id).expect("the imported hash");
    assert_eq!(imported.hash, hash);
    assert_eq!(imported.hash_type, "bcrypt");
    assert_eq!(fake.password_of(&id), None);
}

#[tokio::test]
async fn another_hash_type_is_recorded_but_never_matches() {
    let (fake, workos) = fake();
    let id = create(
        &workos,
        "bia@example.com",
        Password::Hashed {
            password_hash: "c2NyeXB0".to_owned(),
            password_hash_type: CreateUserPasswordHashType::Scrypt,
            password_salt_position: None,
        },
    )
    .await;

    assert_eq!(
        fake.password_hash_of(&id)
            .map(|imported| imported.hash_type),
        Some("scrypt".to_owned())
    );
    assert_eq!(
        sign_in(&workos, "bia@example.com", "c2NyeXB0").await,
        Err("invalid_credentials".to_owned())
    );
}

#[tokio::test]
async fn a_plaintext_password_is_kept_as_sent() {
    let (fake, workos) = fake();
    let id = create(
        &workos,
        "carla@example.com",
        Password::Plaintext {
            password: "senha-da-carla".to_owned(),
        },
    )
    .await;

    assert_eq!(fake.password_of(&id).as_deref(), Some("senha-da-carla"));
    assert_eq!(fake.password_hash_of(&id), None);
    assert_eq!(
        sign_in(&workos, "carla@example.com", "senha-da-carla").await,
        Ok(id)
    );
}

#[cfg(feature = "signin")]
mod reset {
    use laravel_workos::workos::resources::user_management::{
        ConfirmPasswordResetParams, ResetPasswordParams,
    };
    use laravel_workos::workos::{CreatePasswordReset, CreatePasswordResetToken};

    use super::*;

    async fn reset(workos: &Workos, fake: &FakeWorkos, email: &str, password: &str) {
        let users = workos.client().user_management();
        users
            .reset_password(ResetPasswordParams::new(CreatePasswordResetToken {
                email: email.to_owned(),
                locale: None,
            }))
            .await
            .expect("reset link");
        let token = fake.last_password_reset(email).expect("a link").token;
        users
            .confirm_password_reset(ConfirmPasswordResetParams::new(CreatePasswordReset {
                token: token.into(),
                new_password: password.to_owned().into(),
            }))
            .await
            .expect("confirm");
    }

    #[tokio::test]
    async fn a_reset_s_new_password_signs_in_and_the_old_one_no_longer_does() {
        let fake = FakeWorkos::new(CLIENT)
            .user_with_password(profile("user_01", "dora@example.com"), "the-old-password");
        let workos = fake.workos(&WorkosConfig::default()).expect("workos");

        reset(&workos, &fake, "dora@example.com", "the-new-password").await;

        assert_eq!(
            sign_in(&workos, "dora@example.com", "the-new-password").await,
            Ok("user_01".to_owned())
        );
        assert_eq!(
            sign_in(&workos, "dora@example.com", "the-old-password").await,
            Err("invalid_credentials".to_owned())
        );
        assert_eq!(
            fake.password_of("user_01").as_deref(),
            Some("the-new-password")
        );
    }

    #[tokio::test]
    async fn a_reset_replaces_an_imported_hash() {
        let (fake, workos) = fake();
        let id = create(
            &workos,
            "eva@example.com",
            Password::Hashed {
                password_hash: laravel_hash("the-old-password"),
                password_hash_type: CreateUserPasswordHashType::Bcrypt,
                password_salt_position: None,
            },
        )
        .await;

        reset(&workos, &fake, "eva@example.com", "the-new-password").await;

        assert_eq!(fake.password_hash_of(&id), None);
        assert_eq!(
            sign_in(&workos, "eva@example.com", "the-old-password").await,
            Err("invalid_credentials".to_owned())
        );
        assert_eq!(
            sign_in(&workos, "eva@example.com", "the-new-password").await,
            Ok(id)
        );
    }

    /// A weak password is refused and leaves the old one.
    #[tokio::test]
    async fn a_refused_reset_keeps_the_old_password() {
        let fake = FakeWorkos::new(CLIENT)
            .user_with_password(profile("user_01", "dora@example.com"), "the-old-password");
        let workos = fake.workos(&WorkosConfig::default()).expect("workos");
        let users = workos.client().user_management();
        users
            .reset_password(ResetPasswordParams::new(CreatePasswordResetToken {
                email: "dora@example.com".to_owned(),
                locale: None,
            }))
            .await
            .expect("reset link");
        let token = fake.last_password_reset("dora@example.com").unwrap().token;
        users
            .confirm_password_reset(ConfirmPasswordResetParams::new(CreatePasswordReset {
                token: token.into(),
                new_password: "weak".to_owned().into(),
            }))
            .await
            .expect_err("weak");

        assert_eq!(
            sign_in(&workos, "dora@example.com", "the-old-password").await,
            Ok("user_01".to_owned())
        );
    }
}

/// `ApiErrorKind` on the fake's answers to `create_user`: what an import or a console command
/// sees (C10).
mod create_user_errors {
    use laravel_workos::ApiErrorKind;
    use laravel_workos::workos::user_management::{CreateUserParams, CreateUserParamsBody};

    use super::*;

    async fn refusal(workos: &Workos, email: &str, password: &str) -> ApiErrorKind {
        let mut body = CreateUserParamsBody::new(email);
        body.password = Some(Password::Plaintext {
            password: password.to_owned(),
        });
        let error = workos
            .client()
            .user_management()
            .create_user(CreateUserParams::new(body))
            .await
            .expect_err("refused");
        ApiErrorKind::of(&error)
    }

    #[tokio::test]
    async fn a_taken_email_is_email_taken() {
        let fake = FakeWorkos::new(CLIENT).user(profile("user_01", "dora@example.com"));
        let workos = fake.workos(&WorkosConfig::default()).expect("workos");
        assert_eq!(
            refusal(&workos, "Dora@Example.com", "a-good-password").await,
            ApiErrorKind::EmailTaken
        );
    }

    #[tokio::test]
    async fn the_documented_top_level_code_is_email_taken_too() {
        let (fake, workos) = fake();
        fake.reply_once(
            http::Method::POST,
            "/user_management/users",
            400,
            serde_json::json!({ "code": "email_already_in_use", "message": "Taken." }),
        );
        assert_eq!(
            refusal(&workos, "eva@example.com", "a-good-password").await,
            ApiErrorKind::EmailTaken
        );
    }

    #[tokio::test]
    async fn a_bad_email_and_a_weak_password() {
        let (_, workos) = fake();
        assert_eq!(
            refusal(&workos, "not-an-email", "a-good-password").await,
            ApiErrorKind::InvalidEmail
        );
        assert_eq!(
            refusal(&workos, "eva@example.com", "weak").await,
            ApiErrorKind::WeakPassword
        );
    }
}
