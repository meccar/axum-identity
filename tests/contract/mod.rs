//! Behaviour every backend must share. Compiled into each backend's test binary, so a failure
//! names both the check and the database.

mod accounts;
mod bulk;
mod hardening;
#[cfg(feature = "web")]
mod http;
mod integrity;
mod issued_sessions;
mod lockout;
mod memberships;
mod migrations;
mod normalization;
mod races;
mod reset;
mod roles;
mod secrets;
mod session_details;
mod sessions;
mod users;
