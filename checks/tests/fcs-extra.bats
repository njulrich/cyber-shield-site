#!/usr/bin/env bats
# Small checks for the Mac helpers. Run with: bats checks/tests/fcs-extra.bats

setup() {
  # shellcheck disable=SC1091
  source "$BATS_TEST_DIRNAME/../mac/fcs-assessment.sh"
}

@test "a debugger permission is high risk" {
  run fcs_extension_risk 'debugger' '' 1 normal
  [ "$status" -eq 0 ]
  [[ "$output" == High* ]]
}

@test "a plain store extension is low risk" {
  run fcs_extension_risk 'storage' '' 1 normal
  [ "$status" -eq 0 ]
  [[ "$output" == Low* ]]
}

@test "an earlier computer name is worth confirming" {
  run fcs_history_finding 'DESKTOP-RGNHQSD' 'NICKSLAPTOP' '' 'nickm'
  [ "$status" -eq 0 ]
  [[ "$output" == *another\ name/account* ]]
}

@test "wallet.dat is a secret file name and notes.txt is not" {
  run fcs_wallet_secret_name 'wallet.dat'
  [ "$output" = "yes" ]
  run fcs_wallet_secret_name 'notes.txt'
  [ -z "$output" ]
}
