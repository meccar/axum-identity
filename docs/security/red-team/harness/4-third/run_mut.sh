set -u
ROOT=./attack
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=./rt_target
cd "$ROOT"
file_for() { case "$1" in
  6a|6b|6c) echo "examples/browser_app.rs";;
  6d) echo "src/services/identity/sign_in_manager.rs";;
  6e) echo "src/core/normalization.rs";; esac; }
tests_for() { case "$1" in
  6a) echo "ending_another_session_takes_the_password a_thief_who_sweeps_sessions_does_not_stop_a_new_password";;
  6b) echo "ending_another_session_takes_a_code_with_two_factor_on";;
  6c) echo "a_failure_while_ending_another_session_does_not_cost_this_one";;
  6d) echo "use_never_saves_a_session_that_is_being_ended";;
  6e) echo "both_forms_of_sigma_are_the_same_letter";; esac; }
for m in 6a 6b 6c 6d 6e; do
  f=$(file_for "$m")
  cp "$ROOT/$f" "$ROOT/$f.orig"
  echo "===== MUTATION $m on $f ====="
  if ! python3 mutate.py "$m"; then
    echo "$m PATCH FAILED"; cp "$ROOT/$f.orig" "$ROOT/$f"; rm -f "$ROOT/$f.orig"; continue
  fi
  nice -n 10 cargo test --features mfa --test sqlite -- --test-threads=1 $(tests_for "$m") > /tmp/mut_$m.log 2>&1
  echo "$m cargo exit=$?"
  grep -E "test result|error\[|could not compile|FAILED|panicked at|^test .* \.\.\." /tmp/mut_$m.log | head -14
  cp "$ROOT/$f.orig" "$ROOT/$f"; rm -f "$ROOT/$f.orig"
  echo "----- reverted $m -----"
done
echo "ALL MUTATIONS DONE"
