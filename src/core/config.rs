use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DatabaseProvider {
	#[default]
	Sqlite,
	Postgres,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IdentityIdType {
	#[default]
	String,
	Int64,
	Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IdentityConfig {
	pub database_provider: DatabaseProvider,
	pub id_type: IdentityIdType,
}

impl IdentityConfig {
	pub fn sqlite() -> Self {
		Self {
			database_provider: DatabaseProvider::Sqlite,
			id_type: IdentityIdType::String,
		}
	}

	pub fn postgres() -> Self {
		Self {
			database_provider: DatabaseProvider::Postgres,
			id_type: IdentityIdType::String,
		}
	}

	#[must_use]
	pub fn with_database_provider(mut self, database_provider: DatabaseProvider) -> Self {
		self.database_provider = database_provider;
		self
	}

	#[must_use]
	pub fn with_id_type(mut self, id_type: IdentityIdType) -> Self {
		self.id_type = id_type;
		self
	}
}
