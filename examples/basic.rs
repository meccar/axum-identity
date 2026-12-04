//! Run with the database feature you want, e.g.:
//!   `DATABASE_URL=postgres://user:pass@localhost/identity` \
//!     cargo run --example basic --no-default-features --features postgres,bcrypt
//!   `DATABASE_URL=mysql://user:pass@localhost/identity` \
//!     cargo run --example basic --no-default-features --features mysql,bcrypt
//!   `DATABASE_URL=sqlite://identity.db?mode=rwc` \
//!     cargo run --example basic --no-default-features --features sqlite,bcrypt

#[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
fn main() {
	eprintln!("enable one database feature: postgres, mysql or sqlite");
}

// Exactly one alias is active. With several features on, Postgres wins, then MySQL.
#[cfg(feature = "postgres")]
type Db = sqlx::Postgres;
#[cfg(all(feature = "mysql", not(feature = "postgres")))]
type Db = sqlx::MySql;
#[cfg(all(feature = "sqlite", not(any(feature = "postgres", feature = "mysql"))))]
type Db = sqlx::Sqlite;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	use axum_identity::{IdentityBuilder, IdentityOptions};

	let url = std::env::var("DATABASE_URL")
		.map_err(|_| "set DATABASE_URL, e.g. postgres://user:pass@localhost/identity")?;

	let pool = sqlx::Pool::<Db>::connect(&url).await?;

	let mut options = IdentityOptions::default();
	options.password.required_length = 12;
	options.lockout.max_failed_attempts = 3;

	let _builder = IdentityBuilder::new(pool).with_options(options);

	println!("axum-identity is configured");
	Ok(())
}
