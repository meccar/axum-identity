//! Behaviour every backend must share. Compiled into each backend's test binary, so a failure
//! names both the check and the database.

mod accounts;
mod bulk;
mod lockout;
mod memberships;
mod migrations;
mod races;
mod roles;
mod sessions;
mod users;
