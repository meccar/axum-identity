pub trait Dialect: sqlx::Database {
	fn quote(ident: &str) -> String;
}
