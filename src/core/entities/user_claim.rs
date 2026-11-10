use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct AspNetUserClaim {
    pub id: i64,
    pub user_id: String,
    pub claim_type: Option<String>,
    pub claim_value: Option<String>,
}
