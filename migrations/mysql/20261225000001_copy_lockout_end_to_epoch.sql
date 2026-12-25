UPDATE user_accounts
SET lockout_end_epoch = FLOOR(TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', lockout_end) / 1000000);
