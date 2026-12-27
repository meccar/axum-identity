#[allow(unused_imports)]
use crate::core::abstractions::public::Dialect;

#[cfg(feature = "postgres")]
impl Dialect for sqlx::Postgres {
	fn quote(i: &str) -> String {
		format!("\"{}\"", i.replace('"', "\"\""))
	}
}

#[cfg(feature = "sqlite")]
impl Dialect for sqlx::Sqlite {
	/// Backticks, because `SQLite` reads an unknown name in double quotes as a string. A mistake
	/// would then match rows instead of failing.
	fn quote(i: &str) -> String {
		format!("`{}`", i.replace('`', "``"))
	}
}

#[cfg(feature = "mysql")]
impl Dialect for sqlx::MySql {
	fn quote(i: &str) -> String {
		format!("`{}`", i.replace('`', "``"))
	}
}
