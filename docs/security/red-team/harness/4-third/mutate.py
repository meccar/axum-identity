import sys, re, pathlib
ROOT=pathlib.Path("./attack")
def patch(path, old, new):
    p=ROOT/path; s=p.read_text()
    assert s.count(old)==1, f"anchor count {s.count(old)} for {path}:\n{old!r}"
    p.write_text(s.replace(old,new)); print("patched",path)
name=sys.argv[1]
if name=="6a":  # end_session without the proof
    patch("examples/browser_app.rs",
      "\tlet cookie = RenewedCookie::prepare(&state, &user).await?;\n\tlet cookie = cookie.with(&prove(&state, session.expose(), &input).await?);\n\t// The ID of the signed-in user, so that nobody can end someone else's session.\n\tlet ended = state.sign_in.revoke_session_by_id(user.id(), &id).await;",
      "\tlet cookie = RenewedCookie::prepare(&state, &user).await?;\n\tlet cookie = cookie.with(&session); // MUT6a: no proof\n\tlet ended = state.sign_in.revoke_session_by_id(user.id(), &id).await;")
elif name=="6b":  # without the two-factor check
    patch("examples/browser_app.rs",
      "\tif input.code.is_none() && state.two_factor.status(user.id()).await?.enabled {\n\t\treturn Err(IdentityError::ProofRequired);\n\t}\n",
      "\t// MUT6b: two-factor gate removed\n")
elif name=="6c":  # cookie dropped on an error
    patch("examples/browser_app.rs",
      "\t\tErr(error) => (cookie, error).into_response(),",
      "\t\tErr(error) => error.into_response(), // MUT6c: cookie dropped")
elif name=="6d":  # a use re-inserts (revives) a session being ended
    patch("src/services/identity/sign_in_manager.rs",
      "\t\t\t\t// The session was valid for this request. A failure only makes it end sooner.\n\t\t\t\tlet _ = self.store().extend_session(token_hash, extension).await;",
      "\t\t\t\tlet _ = self.store().extend_session(token_hash, extension).await;\n\t\t\t\t// MUT6d: deliberately re-insert (revive) the row after the use\n\t\t\t\tlet revive = NewSession {\n\t\t\t\t\ttoken_hash,\n\t\t\t\t\tuser_id: &session.user.id,\n\t\t\t\t\tsecurity_stamp: session.user.security_stamp.as_deref().unwrap_or_default(),\n\t\t\t\t\tsession_id: session.session_id.as_deref().unwrap_or_default(),\n\t\t\t\t\tcreated_at: now,\n\t\t\t\t\texpires_at: session.expires_at,\n\t\t\t\t\tauthenticated_at: session.authenticated_at,\n\t\t\t\t\tauth_methods: session.auth_methods.as_deref(),\n\t\t\t\t\tidle_expires_at: session.idle_expires_at,\n\t\t\t\t};\n\t\t\t\tlet _ = self.store().issue_session(revive).await;")
elif name=="6e":  # normalize without upper case for non-ascii
    patch("src/core/normalization.rs",
      "\tif text.is_ascii() {\n\t\t// The same, only faster.\n\t\treturn text.to_ascii_uppercase();\n\t}\n\tnormalize_unicode(text)",
      "\tif text.is_ascii() {\n\t\treturn text.to_ascii_uppercase();\n\t}\n\ttext.to_string() // MUT6e: no upper case for non-ascii")
else:
    print("unknown",name); sys.exit(1)
