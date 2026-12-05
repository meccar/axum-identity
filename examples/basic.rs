//! Run with the backend feature and `DATABASE_URL` you want.

#[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
fn main() {
	eprintln!("enable one database feature: postgres, mysql or sqlite");
}

#[cfg(feature = "postgres")]
type Db = sqlx::Postgres;
#[cfg(all(feature = "mysql", not(feature = "postgres")))]
type Db = sqlx::MySql;
#[cfg(all(feature = "sqlite", not(any(feature = "postgres", feature = "mysql"))))]
type Db = sqlx::Sqlite;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
	use axum_identity::{
		IdentityBuilder, UserAccount, UserAccountManager,
		core::abstractions::user_account_manager::TUserAccountManager,
	};

	let url = std::env::var("DATABASE_URL")?;
	let pool = sqlx::Pool::<Db>::connect(&url).await?;
	let builder = IdentityBuilder::new(pool.clone());
	builder.migrate().await?;

	let store = SqlUserAccountStore::<Db, String>::new(pool);
	let manager = UserAccountManager::<String, _>::new(store);
	let user = UserAccount::<String>::create("alice");
	manager.create(&user).await?;

	let found = manager.find_by_id(&user.id).await?.unwrap();
	println!("registered and found: {}", found.id);
	Ok(())
}
