//! An app's own `users` table from before WorkOS (no `workos_id`, `avatar` or
//! `email_verified_at`), with a nullable `password`.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.string("password").nullable();
            table.remember_token();
            table.timestamps();
        })
        .await
}
