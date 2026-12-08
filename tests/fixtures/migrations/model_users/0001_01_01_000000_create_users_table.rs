//! The `users` table of an app from the official starter kit (password login), plus the
//! migration such an app writes for `ModelStore`: a nullable, unique `workos_id` and a nullable
//! `avatar`.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.timestamp("email_verified_at").nullable();
            table.string("password");
            table.remember_token();
            table.string("workos_id").nullable().unique();
            table.text("avatar").nullable();
            table.timestamps();
        })
        .await
}
