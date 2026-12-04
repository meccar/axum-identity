#[allow(unused_imports)]
use crate::core::abstractions::public::Dialect;

#[cfg(feature = "postgres")]
impl Dialect for sqlx::Postgres {
	fn placeholder(n: usize) -> String {
		format!("${n}")
	}

	fn quote(i: &str) -> String {
		format!("\"{}\"", i.replace('"', "\"\""))
	}

	const SUPPORTS_RETURNING: bool = true;
}

#[cfg(feature = "sqlite")]
impl Dialect for sqlx::Sqlite {
	fn placeholder(_: usize) -> String {
		"?".into()
	}

	fn quote(i: &str) -> String {
		format!("\"{}\"", i.replace('"', "\"\""))
	}

	const SUPPORTS_RETURNING: bool = true; // SQLite 3.35+
}

#[cfg(feature = "mysql")]
impl Dialect for sqlx::MySql {
	fn placeholder(n: usize) -> String {
		format!("? /* {n} */")
	}

	fn quote(i: &str) -> String {
		format!("`{}`", i.replace('`', "``"))
	}

	const SUPPORTS_RETURNING: bool = false; // MySQL has no RETURNING
}
