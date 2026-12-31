//! Behaviour every backend must share. Compiled into each backend's test binary, so a failure
//! names both the check and the database.

mod accounts;
mod bulk;
mod cancellation;
mod confirmation;
#[cfg(feature = "web")]
mod cookies;
mod email_change;
mod guards;
mod hardening;
#[cfg(feature = "web")]
mod http;
mod integrity;
mod issued_sessions;
mod limits;
mod lockout;
mod memberships;
mod migrations;
mod normalization;
mod passwords;
mod races;
mod reset;
mod roles;
mod secrets;
mod session_details;
mod session_list;
mod sessions;
mod takeover;
#[cfg(feature = "mfa")]
mod two_factor;
mod users;
