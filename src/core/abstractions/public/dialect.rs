pub trait Dialect: sqlx::Database {
	fn placeholder(n: usize) -> String;
	fn quote(ident: &str) -> String;
	const SUPPORTS_RETURNING: bool;
}
