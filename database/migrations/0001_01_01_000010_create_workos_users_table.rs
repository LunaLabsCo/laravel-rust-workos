//! `DbStore`'s `users` table, with the columns of the WorkOS Laravel starter kit: a unique
//! `workos_id`, an `avatar`, and a nullable `email_verified_at`.
//!
//! The name sorts after the framework's `0001_01_01_000000_create_users_table`. When the app
//! already has a `users` table, the migration only adds the columns it lacks. The added
//! `workos_id` and `avatar` are nullable there, because existing rows have no value for them.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_table("users").await? {
        return tx
            .schema()
            .create("users", |table| {
                table.id();
                table.string("name");
                table.string("email").unique();
                table.timestamp("email_verified_at").nullable();
                table.string("workos_id").unique();
                table.remember_token();
                table.text("avatar");
                table.timestamps();
            })
            .await;
    }

    let has_workos_id = tx.schema().has_column("users", "workos_id").await?;
    let has_avatar = tx.schema().has_column("users", "avatar").await?;
    let has_email_verified_at = tx.schema().has_column("users", "email_verified_at").await?;
    if has_workos_id && has_avatar && has_email_verified_at {
        return Ok(());
    }

    tx.schema()
        .alter("users", |table| {
            if !has_workos_id {
                table.string("workos_id").nullable().unique();
            }
            if !has_avatar {
                table.text("avatar").nullable();
            }
            if !has_email_verified_at {
                table.timestamp("email_verified_at").nullable();
            }
        })
        .await
}
