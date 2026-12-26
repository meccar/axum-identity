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
		Argon2PasswordHasher, IdentityOptions, SignInManager, SignInResult, TIdentityManager,
		UserAccount, UserAccountManager,
	};

	let url = std::env::var("DATABASE_URL")?;
	let pool = sqlx::Pool::<Db>::connect(&url).await?;
	axum_identity::migrate(&pool).await?;

	let users = UserAccountManager::new(SqlUserAccountStore::<Db, String>::new(pool));
	let hasher = Argon2PasswordHasher::default();
	let sign_in = SignInManager::new(users, hasher, IdentityOptions::default());

	// A new name each time, because user names are unique.
	let mut user = UserAccount::<String>::create("");
	let name = format!("user-{}", user.id);
	user.user_name = Some(name.clone());
	let password = "correct horse battery";
	sign_in
		.identity_manager()
		.create(&mut user, password)
		.await?;

	let attempt = sign_in.authenticate(&name, password, true).await?;
	assert_eq!(attempt.result, SignInResult::Success);
	let verified = attempt.user.ok_or("no user")?;
	let session = sign_in.create_session(&verified).await?;

	let owner = sign_in.find_session_user(session.expose()).await?;
	assert_eq!(owner.map(|user| user.id), Some(user.id));
	println!("registered {name} and signed in");

	sign_in.revoke_session(session.expose()).await?;
	assert!(sign_in.find_session_user(session.expose()).await?.is_none());
	println!("signed out");
	Ok(())
}
