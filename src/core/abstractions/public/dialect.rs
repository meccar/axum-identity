/// How the SQL of a database differs. Implemented for SQLite, PostgreSQL and MySQL.
pub trait Dialect: sqlx::Database {
	fn quote(ident: &str) -> String;
}
