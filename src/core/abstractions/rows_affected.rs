pub trait RowsAffected {
	fn rows_affected(&self) -> u64;
}
