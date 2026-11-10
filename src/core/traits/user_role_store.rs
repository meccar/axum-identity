use std::error::Error;

pub trait UserRoleStore<TDb, TUserRole>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn add_to_role(db: &TDb, user_role: &TUserRole) -> Result<(), Self::Error>;
    async fn remove_from_role(db: &TDb, user_id: &str, role_id: &str) -> Result<bool, Self::Error>;
    async fn get_roles_for_user(db: &TDb, user_id: &str) -> Result<Vec<TUserRole>, Self::Error>;
    async fn get_users_in_role(db: &TDb, role_id: &str) -> Result<Vec<TUserRole>, Self::Error>;
}
