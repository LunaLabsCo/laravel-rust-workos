//! The `signin` part of the `workos` config section ([`WorkosConfig::signin`](crate::WorkosConfig)).
//!
//! | Env var | Field | Default |
//! | --- | --- | --- |
//! | `WORKOS_SIGNIN_ROUTES` | `routes` | `true` |
//! | `WORKOS_SIGNIN_PREFIX` | `prefix` | `WORKOS_PREFIX` |
//! | `WORKOS_SIGNIN_PASSWORD` | `password` | `true` |
//! | `WORKOS_SIGNIN_REGISTER` | `register` | `false` |
//! | `WORKOS_SIGNIN_MAGIC_CODE` | `magic_code` | `false` |
//! | `WORKOS_SIGNIN_INVITATIONS` | `invitations` | `false` |
//! | `WORKOS_SIGNIN_PROVIDERS` | `providers` (comma-separated) | `authkit` |
//! | `WORKOS_SIGNIN_SSO` | `sso` | `false` |
//! | `WORKOS_EMAILS` | `emails`: `workos` or `app` | `workos` |
//! | `WORKOS_LOCALE` | `locale`, such as `pt-BR` | none |
//! | `WORKOS_SIGNIN_LOGIN_PAGE` | `pages.login` | the app's login page, else `/login` |
//! | `WORKOS_SIGNIN_VERIFY_EMAIL_PAGE` | `pages.verify_email` | `pages.login` |
//! | `WORKOS_SIGNIN_MAGIC_CODE_PAGE` | `pages.magic_code` | `pages.login` |
//! | `WORKOS_SIGNIN_TWO_FACTOR_PAGE` | `pages.two_factor` | `pages.login` |
//! | `WORKOS_SIGNIN_ORGANIZATION_PAGE` | `pages.organization` | `pages.login` |
//! | `WORKOS_SIGNIN_RADAR_PAGE` | `pages.radar` | `pages.login` |
//! | `WORKOS_SIGNIN_RESET_PASSWORD_PAGE` | `pages.reset_password` | `/reset-password` |
//!
//! [`messages`](SigninConfig::messages) has no env vars: set them in `with_config`.

use std::collections::BTreeMap;

use crate::error::ConfigError;

use super::Step;

/// The `signin` feature's settings: which flows are on, where the app's pages are, and the
/// messages its field errors use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigninConfig {
    /// `WORKOS_SIGNIN_ROUTES=false` keeps the library API but registers none of the sign-in
    /// routes. `WORKOS_ROUTES=false` turns them off too.
    pub routes: bool,
    /// `WORKOS_SIGNIN_PREFIX`: the sign-in routes' prefix. `None` uses `WORKOS_PREFIX`.
    pub prefix: Option<String>,
    /// `WORKOS_SIGNIN_PASSWORD`: password sign-in.
    pub password: bool,
    /// `WORKOS_SIGNIN_REGISTER`: sign-up. Off by default: creating a user is an API-key call, so
    /// the dashboard's "Sign up" toggle may not stop it.
    pub register: bool,
    /// `WORKOS_SIGNIN_MAGIC_CODE`: email codes. Off by default, like `register`: WorkOS's magic
    /// auth signs unknown emails up. Sending the code already creates the WorkOS user
    /// (unverified), before anyone enters it, unless the dashboard turns sign-up off.
    pub magic_code: bool,
    /// `WORKOS_SIGNIN_INVITATIONS`: accept `invitation_token`, and sign-up with one even when
    /// `register` is off.
    pub invitations: bool,
    /// `WORKOS_SIGNIN_PROVIDERS`: the `provider` values `GET {prefix}/login` accepts, such as
    /// `authkit` and `GoogleOAuth`.
    pub providers: Vec<String>,
    /// `WORKOS_SIGNIN_SSO`: allow `GET {prefix}/login?connection_id=` (direct SSO).
    pub sso: bool,
    /// `WORKOS_EMAILS`: who sends the magic-code, verification and reset emails. It must match
    /// the WorkOS dashboard (Emails → Configuration), which is per environment.
    pub emails: Emails,
    /// `WORKOS_LOCALE`: the language of WorkOS's emails, such as `pt-BR`.
    pub locale: Option<String>,
    /// Where the app's sign-in pages are.
    pub pages: Pages,
    /// The field-error messages.
    pub messages: Messages,
}

impl Default for SigninConfig {
    fn default() -> Self {
        Self {
            routes: true,
            prefix: None,
            password: true,
            register: false,
            magic_code: false,
            invitations: false,
            providers: vec!["authkit".to_owned()],
            sso: false,
            emails: Emails::Workos,
            locale: None,
            pages: Pages::default(),
            messages: Messages::default(),
        }
    }
}

/// Who sends the magic-code, verification and reset emails (`WORKOS_EMAILS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Emails {
    /// `workos` (default): WorkOS sends them, in [`SigninConfig::locale`].
    #[default]
    Workos,
    /// `app`: the app sends them from the crate's events. Switch the matching email types off in
    /// the WorkOS dashboard.
    App,
}

/// The app's sign-in pages: paths (or same-origin URLs) the crate redirects to. Each step page
/// falls back to the login page, so the smallest app has one page that switches on
/// [`PendingSignIn::step`](super::PendingSignIn::step).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pages {
    /// `WORKOS_SIGNIN_LOGIN_PAGE`. `None` uses the app's login page, else `/login`.
    pub login: Option<String>,
    /// `WORKOS_SIGNIN_VERIFY_EMAIL_PAGE`: step `verify-email`.
    pub verify_email: Option<String>,
    /// `WORKOS_SIGNIN_MAGIC_CODE_PAGE`: step `magic-code`.
    pub magic_code: Option<String>,
    /// `WORKOS_SIGNIN_TWO_FACTOR_PAGE`: steps `two-factor` and `two-factor-enrol`.
    pub two_factor: Option<String>,
    /// `WORKOS_SIGNIN_ORGANIZATION_PAGE`: step `organization`.
    pub organization: Option<String>,
    /// `WORKOS_SIGNIN_RADAR_PAGE`: step `radar`.
    pub radar: Option<String>,
    /// `WORKOS_SIGNIN_RESET_PASSWORD_PAGE`: the page a reset link opens (`?token=`).
    pub reset_password: Option<String>,
}

impl Pages {
    /// The default login page when neither `WORKOS_SIGNIN_LOGIN_PAGE` nor the app sets one.
    pub const DEFAULT_LOGIN: &'static str = "/login";

    /// The default reset page.
    pub const DEFAULT_RESET_PASSWORD: &'static str = "/reset-password";

    /// The login page: [`login`](Self::login), else `/login`.
    pub fn login(&self) -> &str {
        self.login.as_deref().unwrap_or(Self::DEFAULT_LOGIN)
    }

    /// The page for `step`, else the login page.
    pub fn for_step(&self, step: Step) -> &str {
        let page = match step {
            Step::VerifyEmail => &self.verify_email,
            Step::MagicCode => &self.magic_code,
            Step::TwoFactor | Step::TwoFactorEnrol => &self.two_factor,
            Step::Organization => &self.organization,
            Step::Radar => &self.radar,
        };
        page.as_deref().unwrap_or_else(|| self.login())
    }

    fn each(&self) -> [(&'static str, Option<&str>); 7] {
        [
            ("WORKOS_SIGNIN_LOGIN_PAGE", self.login.as_deref()),
            (
                "WORKOS_SIGNIN_VERIFY_EMAIL_PAGE",
                self.verify_email.as_deref(),
            ),
            ("WORKOS_SIGNIN_MAGIC_CODE_PAGE", self.magic_code.as_deref()),
            ("WORKOS_SIGNIN_TWO_FACTOR_PAGE", self.two_factor.as_deref()),
            (
                "WORKOS_SIGNIN_ORGANIZATION_PAGE",
                self.organization.as_deref(),
            ),
            ("WORKOS_SIGNIN_RADAR_PAGE", self.radar.as_deref()),
            (
                "WORKOS_SIGNIN_RESET_PASSWORD_PAGE",
                self.reset_password.as_deref(),
            ),
        ]
    }
}

/// The messages of the sign-in routes' field errors: English Laravel defaults, keyed like
/// Laravel's lang files (`auth.failed`, `validation.required`, …). `:seconds`, `:attribute` and
/// `:min` are replaced.
///
/// Laravel Rust 0.2 has no translator or lang files, and its validation messages are English
/// literals (FW-17 in `docs/UPSTREAM.md`), so this is where an app translates the sign-in routes:
/// the crate's own errors, the input validation ([`required`](Self::required),
/// [`email`](Self::email), [`confirmed`](Self::confirmed) and the field names in
/// [`attributes`](Self::attributes)), and WorkOS's password rules
/// ([`password_rules`](Self::password_rules)).
///
/// ```no_run
/// # fn app() -> laravel::Application {
/// laravel::Application::configure()
///     .with_config(|config, _| {
///         let messages = &mut config.section_mut::<laravel_workos::WorkosConfig>().signin.messages;
///         messages.failed = "Essas credenciais não correspondem aos nossos registros.".into();
///         messages.required = "O campo :attribute é obrigatório.".into();
///         messages.attributes.insert("password".into(), "senha".into());
///         messages.password_rules.insert(
///             "password_too_short".into(),
///             "A senha precisa ter pelo menos :min caracteres.".into(),
///         );
///     })
/// #   .create()
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Messages {
    /// Wrong email or password, or an unknown email (`auth.failed`).
    pub failed: String,
    /// Too many attempts, from the app's throttle or WorkOS's (`auth.throttle`).
    pub throttle: String,
    /// The sign-in method is turned off for this environment or organization.
    pub method_disabled: String,
    /// Sign-up with an email that already has an account (`validation.unique`).
    pub email_taken: String,
    /// An email WorkOS doesn't accept (`validation.email`).
    pub email_invalid: String,
    /// A wrong, expired or used one-time code.
    pub code_invalid: String,
    /// Too many wrong codes: the sign-in starts over.
    pub too_many_attempts: String,
    /// The pending sign-in expired (or WorkOS no longer knows it).
    pub expired: String,
    /// A bad or expired reset token (`passwords.token`).
    pub reset_token_invalid: String,
    /// An organization the sign-in didn't offer (`validation.in`).
    pub organization_invalid: String,
    /// Radar (or another WorkOS policy) refused the sign-in.
    pub denied: String,
    /// The organization requires another sign-in method (SSO, a provider).
    pub other_method: String,
    /// The `status` flashed after `POST {prefix}/magic-code`, whether or not the email has an
    /// account.
    pub code_sent: String,
    /// The status after `POST {prefix}/forgot-password`, for a known or unknown email alike
    /// (`passwords.sent`).
    pub reset_link_sent: String,
    /// The status after a reset (`passwords.reset`).
    pub password_reset: String,
    /// Another reset link for the same email within a minute (`passwords.throttled`).
    pub reset_throttled: String,
    /// An unknown invitation token, or an invitation that is no longer pending.
    pub invitation_invalid: String,
    /// An email other than the one the invitation was sent to.
    pub invitation_email: String,
    /// A missing field on a sign-in route (`validation.required`).
    pub required: String,
    /// An `email` field that isn't an email address (`validation.email`).
    pub email: String,
    /// A `password_confirmation` that doesn't match (`validation.confirmed`).
    pub confirmed: String,
    /// The names the validation messages give fields for `:attribute`, by input name, such as
    /// `"password" => "senha"` (`validation.attributes`). A field without one is named by its input
    /// name, with `_` as a space (`organization id`).
    pub attributes: BTreeMap<String, String>,
    /// Templates for WorkOS's password rules ([`FailedPasswordRule`](crate::signin::FailedPasswordRule)), by
    /// WorkOS's code, such as `password_too_short` or `password_too_weak`. `:min` is the
    /// policy's minimum length. A rule without a template keeps WorkOS's English message. Empty
    /// by default.
    pub password_rules: BTreeMap<String, String>,
}

impl Default for Messages {
    fn default() -> Self {
        Self {
            failed: "These credentials do not match our records.".into(),
            throttle: "Too many login attempts. Please try again in :seconds seconds.".into(),
            method_disabled: "This sign-in method isn't available.".into(),
            email_taken: "The email has already been taken.".into(),
            email_invalid: "The email field must be a valid email address.".into(),
            code_invalid: "The code is invalid or has expired.".into(),
            too_many_attempts: "Too many attempts. Please start again.".into(),
            expired: "Your sign-in expired. Please start again.".into(),
            reset_token_invalid: "This password reset token is invalid.".into(),
            organization_invalid: "The selected organization is invalid.".into(),
            denied: "We couldn't sign you in. Please contact support.".into(),
            other_method: "Your organization requires a different sign-in method.".into(),
            code_sent: "We sent a code to your email.".into(),
            reset_link_sent: "We have emailed your password reset link.".into(),
            password_reset: "Your password has been reset.".into(),
            reset_throttled: "Please wait before retrying.".into(),
            invitation_invalid: "This invitation is invalid or has expired.".into(),
            invitation_email: "The email must be the one the invitation was sent to.".into(),
            required: "The :attribute field is required.".into(),
            email: "The :attribute field must be a valid email address.".into(),
            confirmed: "The :attribute field confirmation does not match.".into(),
            attributes: BTreeMap::new(),
            password_rules: BTreeMap::new(),
        }
    }
}

impl Messages {
    /// [`throttle`](Self::throttle) for `seconds`.
    pub fn throttle(&self, seconds: u64) -> String {
        self.throttle.replace(":seconds", &seconds.to_string())
    }

    /// The message for a failed password rule: its [`password_rules`](Self::password_rules)
    /// template (`:min` replaced), else WorkOS's message.
    pub fn password_rule(&self, rule: &crate::signin::FailedPasswordRule) -> String {
        match self.password_rules.get(&rule.code) {
            Some(template) => template.replace(
                ":min",
                &rule
                    .minimum_length
                    .map_or_else(String::new, |min| min.to_string()),
            ),
            None => rule.message.clone(),
        }
    }
}

impl SigninConfig {
    /// Reads the section. Values that don't parse go to `invalid`, which boot reports.
    pub(crate) fn read(
        get: &dyn Fn(&str) -> Option<String>,
        flag: &dyn Fn(&str, bool) -> bool,
        invalid: &mut Vec<ConfigError>,
    ) -> Self {
        let mut config = Self {
            routes: flag("WORKOS_SIGNIN_ROUTES", true),
            prefix: get("WORKOS_SIGNIN_PREFIX").map(|v| crate::config::normalize_prefix(&v)),
            password: flag("WORKOS_SIGNIN_PASSWORD", true),
            register: flag("WORKOS_SIGNIN_REGISTER", false),
            magic_code: flag("WORKOS_SIGNIN_MAGIC_CODE", false),
            invitations: flag("WORKOS_SIGNIN_INVITATIONS", false),
            sso: flag("WORKOS_SIGNIN_SSO", false),
            locale: get("WORKOS_LOCALE"),
            ..Self::default()
        };
        if let Some(v) = get("WORKOS_SIGNIN_PROVIDERS") {
            config.providers = v
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Some(v) = get("WORKOS_EMAILS") {
            match v.to_ascii_lowercase().as_str() {
                "workos" => config.emails = Emails::Workos,
                "app" => config.emails = Emails::App,
                _ => invalid.push(ConfigError::Invalid {
                    key: "WORKOS_EMAILS",
                    reason: "must be `workos` or `app`".into(),
                }),
            }
        }
        let pages = &mut config.pages;
        pages.login = get("WORKOS_SIGNIN_LOGIN_PAGE");
        pages.verify_email = get("WORKOS_SIGNIN_VERIFY_EMAIL_PAGE");
        pages.magic_code = get("WORKOS_SIGNIN_MAGIC_CODE_PAGE");
        pages.two_factor = get("WORKOS_SIGNIN_TWO_FACTOR_PAGE");
        pages.organization = get("WORKOS_SIGNIN_ORGANIZATION_PAGE");
        pages.radar = get("WORKOS_SIGNIN_RADAR_PAGE");
        pages.reset_password = get("WORKOS_SIGNIN_RESET_PASSWORD_PAGE");
        config
    }

    /// Boot-time checks.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if let Some(prefix) = &self.prefix {
            crate::config::check_path("WORKOS_SIGNIN_PREFIX", prefix)?;
        }
        for (key, page) in self.pages.each() {
            if let Some(page) = page
                && !page.starts_with('/')
            {
                crate::config::check_absolute_url(key, page)?;
            }
            if page.is_some_and(|page| page.starts_with("//")) {
                return Err(ConfigError::Invalid {
                    key,
                    reason: "must be a path starting with `/` or an absolute http(s) URL".into(),
                });
            }
        }
        if let Some(provider) = self
            .providers
            .iter()
            .find(|p| !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(ConfigError::Invalid {
                key: "WORKOS_SIGNIN_PROVIDERS",
                reason: format!(
                    "has `{provider}`: providers are WorkOS names such as `authkit` or `GoogleOAuth`"
                ),
            });
        }
        if let Some(locale) = &self.locale {
            use workos::enums::CreatePasswordResetTokenLocale as Locale;
            if matches!(locale.parse::<Locale>(), Ok(Locale::Unknown(_))) {
                return Err(ConfigError::Invalid {
                    key: "WORKOS_LOCALE",
                    reason: format!("`{locale}` is not a locale WorkOS's emails support"),
                });
            }
        }
        if self.register && !self.password {
            return Err(ConfigError::Invalid {
                key: "WORKOS_SIGNIN_REGISTER",
                reason: "needs `WORKOS_SIGNIN_PASSWORD` (sign-up signs in with the password)"
                    .into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::WorkosConfig;

    fn config(vars: &[(&str, &str)]) -> WorkosConfig {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        WorkosConfig::from_lookup(|key| vars.get(key).cloned())
    }

    #[test]
    fn defaults_keep_sign_up_and_codes_off() {
        let c = config(&[]);
        assert_eq!(c.signin, SigninConfig::default());
        assert!(c.signin.routes && c.signin.password);
        assert!(!c.signin.register && !c.signin.magic_code && !c.signin.invitations);
        assert!(!c.signin.sso);
        assert_eq!(c.signin.providers, ["authkit"]);
        assert_eq!(c.signin.emails, Emails::Workos);
        assert_eq!(c.signin_prefix(), "/workos");
        assert_eq!(c.signin.pages.login(), "/login");
        assert_eq!(c.signin.pages.for_step(Step::TwoFactor), "/login");
        c.validate().unwrap();
    }

    #[test]
    fn reads_every_var() {
        let c = config(&[
            ("WORKOS_SIGNIN_ROUTES", "false"),
            ("WORKOS_SIGNIN_PREFIX", "auth/"),
            ("WORKOS_SIGNIN_PASSWORD", "true"),
            ("WORKOS_SIGNIN_REGISTER", "true"),
            ("WORKOS_SIGNIN_MAGIC_CODE", "1"),
            ("WORKOS_SIGNIN_INVITATIONS", "yes"),
            ("WORKOS_SIGNIN_PROVIDERS", "authkit, GoogleOAuth,,"),
            ("WORKOS_SIGNIN_SSO", "on"),
            ("WORKOS_EMAILS", "App"),
            ("WORKOS_LOCALE", "pt-BR"),
            ("WORKOS_SIGNIN_LOGIN_PAGE", "/entrar"),
            ("WORKOS_SIGNIN_TWO_FACTOR_PAGE", "https://app.test/2fa"),
            ("WORKOS_SIGNIN_RESET_PASSWORD_PAGE", "/senha/nova"),
        ]);
        let s = &c.signin;
        assert!(!s.routes && s.password && s.register && s.magic_code && s.invitations && s.sso);
        assert_eq!(c.signin_prefix(), "/auth");
        assert_eq!(s.providers, ["authkit", "GoogleOAuth"]);
        assert_eq!(s.emails, Emails::App);
        assert_eq!(s.locale.as_deref(), Some("pt-BR"));
        assert_eq!(s.pages.login(), "/entrar");
        assert_eq!(
            s.pages.for_step(Step::TwoFactorEnrol),
            "https://app.test/2fa"
        );
        assert_eq!(s.pages.for_step(Step::VerifyEmail), "/entrar");
        assert_eq!(s.pages.reset_password.as_deref(), Some("/senha/nova"));
        c.validate().unwrap();
    }

    fn invalid_key(vars: &[(&str, &str)]) -> &'static str {
        match config(vars).validate() {
            Err(ConfigError::Invalid { key, .. }) => key,
            other => panic!("{vars:?} should be invalid, got {other:?}"),
        }
    }

    #[test]
    fn boot_rejects_malformed_values() {
        assert_eq!(invalid_key(&[("WORKOS_EMAILS", "smtp")]), "WORKOS_EMAILS");
        assert_eq!(invalid_key(&[("WORKOS_LOCALE", "xx-YY")]), "WORKOS_LOCALE");
        assert_eq!(
            invalid_key(&[("WORKOS_SIGNIN_LOGIN_PAGE", "login")]),
            "WORKOS_SIGNIN_LOGIN_PAGE"
        );
        assert_eq!(
            invalid_key(&[("WORKOS_SIGNIN_RADAR_PAGE", "//evil.test/radar")]),
            "WORKOS_SIGNIN_RADAR_PAGE"
        );
        assert_eq!(
            invalid_key(&[("WORKOS_SIGNIN_PROVIDERS", "authkit,Google OAuth")]),
            "WORKOS_SIGNIN_PROVIDERS"
        );
        assert_eq!(
            invalid_key(&[
                ("WORKOS_SIGNIN_REGISTER", "true"),
                ("WORKOS_SIGNIN_PASSWORD", "false")
            ]),
            "WORKOS_SIGNIN_REGISTER"
        );
        let mut c = config(&[]);
        c.signin.prefix = Some("signin".into());
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_SIGNIN_PREFIX",
                ..
            })
        ));
    }

    #[test]
    fn the_throttle_message_takes_the_seconds() {
        assert_eq!(
            Messages::default().throttle(42),
            "Too many login attempts. Please try again in 42 seconds."
        );
    }
}
