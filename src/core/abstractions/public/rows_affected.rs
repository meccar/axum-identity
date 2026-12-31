/// How many rows a statement changed.
pub trait RowsAffected {
	fn rows_affected(&self) -> u64;
}
