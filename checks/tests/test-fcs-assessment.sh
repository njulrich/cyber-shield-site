#!/bin/bash
# Tests for the macOS assessment. Safe to run on Linux.
set -u
cd "$(dirname "$0")"
SCRIPT=$(CDPATH= cd .. && pwd)/mac/fcs-assessment.sh
fail=0

ok() { printf '  ok  %s\n' "$1"; }
bad() { printf '  FAIL %s\n' "$1"; fail=1; }

# shellcheck disable=SC1090
source "$SCRIPT"

printf '%s\n' 'client folder and label'
got=$(fcs_safe_client 'Hale Family')
[ "$got" = "Hale-Family" ] && ok 'Hale Family' || bad "Hale Family -> $got"
tricky=$(fcs_safe_client '../Windows\System')
printf '%s' "$tricky" | grep -q '[\/]' && bad 'slash survived' || ok 'no slash'
printf '%s' "$tricky" | grep -q '\.\.' && bad 'dotdot survived' || ok 'no dotdot'
fcs_valid_label 'Mac-1' && ok 'Mac-1' || bad 'Mac-1'
fcs_valid_label '../Mac' && bad 'rejected path label' || ok 'rejects path label'
[ "$(fcs_norm_yesno N)" = "no" ] && ok 'N is no' || bad 'N'
[ "$(fcs_norm_yesno yes)" = "yes" ] && ok 'yes' || bad 'yes'
[ "$(fcs_norm_location 'home-office')" = "home office" ] && ok 'location' || bad 'location'

printf '%s\n' 'header'
FCS_CLIENT='Hale Family Workshop'
FCS_CONTACT='Jordan Hale'
FCS_INFO='916-555-0142'
FCS_LABEL='Mac-1'
FCS_USER='Sam Rivera'
FCS_LOCATION='home office'
FCS_CONCERN='Browser popups and a slow computer'
FCS_TECH='Nick Ulrich'
FCS_GENERATED='2026-12-11 15:30'
FCS_SAVE_NOTE=''
FCS_REDACT=0
open=$(fcs_header)
printf '%s' "$open" | grep -q 'Client: Hale Family Workshop' && ok 'open client' || bad 'open client'
printf '%s' "$open" | grep -q 'Technician: Nick Ulrich' && ok 'open tech' || bad 'open tech'
printf '%s' "$open" | grep -q 'Device label: Mac-1' && ok 'open label' || bad 'open label'
FCS_REDACT=1
shut=$(fcs_header)
printf '%s' "$shut" | grep -q 'Device label: Mac-1' && ok 'shut label' || bad 'shut label'
printf '%s' "$shut" | grep -q 'Date: 2026-12-11 15:30' && ok 'shut date' || bad 'shut date'
if printf '%s' "$shut" | grep -E -q 'Hale|Jordan|Sam|Rivera|916-555-0142|Nick Ulrich|popup|home office'; then
  bad 'redacted header still has client details'
else
  ok 'redacted header drops client details'
fi

printf '%s\n' 'redaction'
export FCS_LABEL=PC-1
export FCS_COMPUTER=HALE-OFFICE
export FCS_DOMAIN=HALEFAMILY
export FCS_USERS="$(printf 'Jordan\nAnnette\nAnn')"
export FCS_CLIENTS='Hale Family'
export FCS_CONTACTS='916-555-0142'
export FCS_SERIALS="$(printf '5CG1234ABC\nTo Be Filled By O.E.M.')"
export FCS_MACS='3C-22-FB-1A-09-44'
export FCS_IPS='192.168.1.42'
export FCS_TECH='Nick Ulrich'
got=$(printf '%s\n' 'Device label: PC-1 Jordan on HALE-OFFICE in HALEFAMILY path /Users/Jordan serial 5CG1234ABC oem To Be Filled By O.E.M. mac 3c:22:fb:1a:09:44 ip 192.168.1.42 build 10.0.22631.6199 client Hale Family phone 916-555-0142 tech Nick Ulrich Annette and Ann' | fcs_redact)
want='Device label: PC-1 USER1 on PC1 in DOMAIN1 path /Users/USER1 serial SERIAL1 oem To Be Filled By O.E.M. mac MAC1 ip IP1 build 10.0.22631.6199 client CLIENT1 phone CONTACT1 tech TECH1 USER2 and USER3'
if [ "$got" = "$want" ]; then
  ok 'redact line'
else
  bad 'redact line'
  printf ' got %s\n' "$got"
  printf ' want %s\n' "$want"
fi
twice=$(printf '%s\n' "$got" | fcs_redact)
[ "$twice" = "$got" ] && ok 'idempotent' || bad 'idempotent'

printf '%s\n' 'static safety scan'
code=$(awk '
  /^[[:space:]]*#/ { next }
  { print }
' "$SCRIPT")
check_bad() {
  if printf '%s\n' "$code" | grep -E -q "$1"; then
    bad "found $1"
  else
    ok "absent $1"
  fi
}
check_bad 'defaults[[:space:]]+write'
check_bad 'launchctl[[:space:]]+(load|unload|bootstrap|bootout|enable|disable|kickstart|start|stop)'
check_bad 'softwareupdate.*( -i| --install| --download)'
check_bad 'fdesetup[[:space:]]+(enable|disable)'
check_bad 'socketfilterfw.*--set'
check_bad '\bsudo\b'
check_bad '\brm[[:space:]]'
# kill is allowed only for the scanner pid this script started after the time cap.
if printf '%s\n' "$code" | grep -n 'kill' | grep -v 'scanner_pid' | grep -q .; then
  bad 'unexpected kill'
else
  ok 'kill only stops the scanner this script started'
fi
check_bad 'sharing[[:space:]]+-[aer]'
check_bad 'tmutil[[:space:]]+(enable|setdestination|startbackup|delete)'
# mkdir is allowed only as: mkdir -p -- for the report folder. 
if printf '%s\n' "$code" | grep -n 'mkdir' | grep -v 'mkdir -p --' | grep -q .; then
  bad 'unexpected mkdir'
else
  ok 'mkdir only for the report folder'
fi
if printf '%s\n' "$code" | grep -E 'softwareupdate[[:space:]]+-[id]|softwareupdate[[:space:]]+--(install|download)' | grep -q .; then
  bad 'softwareupdate is not list-only'
else
  ok 'softwareupdate is list only'
fi

printf '%s\n' 'authorization refusal writes nothing'
tmp=$(mktemp -d)
cp "$SCRIPT" "$tmp/fcs-assessment.sh"
chmod +x "$tmp/fcs-assessment.sh"
set +e
out=$(bash "$tmp/fcs-assessment.sh" --noninteractive --authorized N 2>&1)
code_n=$?
set -e
[ "$code_n" -eq 2 ] && ok "exit $code_n" || bad "exit $code_n"
printf '%s' "$out" | grep -q 'signed client authorization' && ok 'refusal text' || bad 'refusal text'
printf '%s' "$out" | grep -q 'Step 1 of' && bad 'ran a check' || ok 'no checks'
[ -d "$tmp/Reports" ] && bad 'wrote Reports' || ok 'no report folder'

printf '%s\n' 'redacted run keeps the label and hides the client name'
set +e
bash "$tmp/fcs-assessment.sh" --noninteractive --authorized Y --redact \
  --client 'Hale Family Workshop' --contact 'Jordan Hale' --contact-info '916-555-0142' \
  --label Mac-1 --device-user 'Sam Rivera' --location 'home office' \
  --concern 'Browser popups and a slow computer' --technician 'Nick Ulrich' >/tmp/fcs-mac-run.txt 2>&1
code_y=$?
set -e
[ "$code_y" -eq 0 ] && ok 'redacted run exit 0' || bad "redacted run exit $code_y"
if [ -d "$tmp/Reports/redacted" ]; then
  ok 'neutral redacted folder'
else
  bad 'missing Reports/redacted'
fi
if find "$tmp/Reports" -type d -name '*Hale*' | grep -q .; then
  bad 'client name in a folder'
else
  ok 'client name not in the folder path'
fi
report=$(find "$tmp/Reports" -name 'FCS-Report_Mac-1_*.txt' | head -n 1)
if [ -n "$report" ]; then
  ok "report $report"
  if grep -E -q 'Hale|Jordan|Sam Rivera|916-555-0142|Nick Ulrich|Browser popups' "$report"; then
    bad 'secrets in redacted report'
    grep -E -n 'Hale|Jordan|Sam Rivera|916-555-0142|Nick Ulrich|Browser popups' "$report" || true
  else
    ok 'redacted report has no client details'
  fi
  grep -q 'Device label: Mac-1' "$report" && ok 'label kept' || bad 'label missing'
  grep -q 'read-only' "$report" && ok 'read-only notice' || bad 'read-only notice'
else
  bad 'no report file'
  cat /tmp/fcs-mac-run.txt || true
fi

printf '%s\n' 'account verdicts'
now=1765497600
old=$((now - 143 * 86400))
created=$((now - 3 * 86400))
normal=$(fcs_account_verdict Quiet 1 0 "$now" 0 "$now" jordan '' 0 1 0 0 '' 0)
case "$normal" in
  'Looks normal|') ok 'quiet account looks normal' ;;
  *) bad "quiet account: $normal" ;;
esac
oldv=$(fcs_account_verdict OldAdmin 1 1 "$old" 0 "$now" jordan '' 0 1 0 0 '' 0)
printf '%s\n' "$oldv" | grep -q 'Worth a look' && printf '%s\n' "$oldv" | grep -q 'Admin account other than the main user' && printf '%s\n' "$oldv" | grep -q 'Enabled but unused for 143 days' && ok 'old admin reasons' || bad "old admin: $oldv"
newv=$(fcs_account_verdict NewUser 1 0 "$now" 0 "$now" jordan "$created" 0 1 0 12 2026-12-09 0)
printf '%s\n' "$newv" | grep -q 'Created 3 days ago' && printf '%s\n' "$newv" | grep -q '12 failed sign-ins on 2026-12-09' && ok 'new account reasons' || bad "new account: $newv"
guestv=$(fcs_account_verdict Guest 1 0 '' 1 "$now" jordan '' '' '' 0 0 '' 0)
printf '%s\n' "$guestv" | grep -q 'Guest account is enabled' && ok 'guest reason' || bad "guest: $guestv"
pm=$(fcs_pm_label 'Proton Pass')
[ "$pm" = 'Proton Pass' ] && ok 'proton pass label' || bad "proton pass label: $pm"
eol=$(fcs_eol_note 'Microsoft Visual C++ 2015-2022 Redistributable')
[ -z "$eol" ] && ok '2015-2022 not flagged' || bad "2015-2022 flagged: $eol"
printf '%s\n' 'preserved account name'
export FCS_PRESERVE='jordan'
export FCS_COMPUTER='Hale-MacBook'
export FCS_STATIONS='OTHER-MAC'
export FCS_USERS=''
export FCS_CLIENTS=''
export FCS_CONTACTS=''
export FCS_SERIALS=''
export FCS_MACS=''
export FCS_IPS=''
export FCS_TECH=''
export FCS_LABEL='Mac-1'
export FCS_DOMAIN=''
kept=$(printf '%s\n' 'jordan on OTHER-MAC from 203.0.113.9 path /Users/jordan' | fcs_redact)
printf '%s\n' "$kept" | grep -q 'jordan' && printf '%s\n' "$kept" | grep -q '/Users/jordan' && printf '%s\n' "$kept" | grep -q 'WORKSTATION1' && ! printf '%s\n' "$kept" | grep -q 'OTHER-MAC' && ! printf '%s\n' "$kept" | grep -q '203.0.113.9' && ok 'account name kept, source redacted' || bad "preserve line: $kept"

printf '%s\n' 'device history, tasks, and wallets'
hist=$(fcs_history_finding 'DESKTOP-RGNHQSD' 'NICKSLAPTOP' 'Darrin DeYoung' 'nickm')
printf '%s\n' "$hist" | grep -q 'another name/account' && ok 'history finding' || bad "history finding: $hist"
same=$(fcs_history_finding 'NICKSLAPTOP' 'NICKSLAPTOP' 'nickm' 'nickm')
[ -z "$same" ] && ok 'no history finding for the current names' || bad "unexpected history: $same"
good=$(fcs_task_verdict 'GoogleUpdate' '/Applications/Google/GoogleUpdater.app' 1 'Google LLC' 1 '' 0 0)
printf '%s\n' "$good" | grep -q 'updater - keep' && ok 'signed updater kept' || bad "updater: $good"
badv=$(fcs_task_verdict 'A1B2C3D4-E5F6-7890-ABCD-EF1234567890' '/tmp/clipper' 0 '' 0 '' 1 1)
printf '%s\n' "$badv" | grep -q 'Worth a look' && printf '%s\n' "$badv" | grep -q 'missing' && ok 'bad launch item' || bad "launch: $badv"
risk=$(fcs_extension_risk 'debugger' '' 1 normal)
printf '%s\n' "$risk" | grep -q '^High|' && ok 'debugger extension is high' || bad "extension risk: $risk"
quiet=$(fcs_extension_risk 'storage' '' 1 normal)
printf '%s\n' "$quiet" | grep -q '^Low|' && ok 'store extension is low' || bad "quiet extension: $quiet"
sec=$(fcs_wallet_secret_name 'wallet.dat')
[ "$sec" = yes ] && ok 'wallet.dat name' || bad 'wallet.dat name'
plain=$(fcs_wallet_secret_name 'notes.txt')
[ -z "$plain" ] && ok 'notes.txt is not a secret name' || bad 'notes.txt matched'

printf '%s\n' 'required prompts and the signed-in user'
set +e
stop_out=$(bash -c '
  source "$1"
  FCS_NONINTERACTIVE=0
  FCS_AUTH=Y
  FCS_CLIENT=Acme
  FCS_CONTACT=Pat
  FCS_LABEL=Mac-1
  FCS_USER=Pat
  FCS_CONCERN=email
  FCS_TECH="Nick Ulrich"
  FCS_INPUT_QUEUE=$(printf "\n\n\n")
  fcs_resolve_intake
' bash "$SCRIPT" 2>&1)
stop_code=$?
set -e
[ "$stop_code" -eq 2 ] && printf '%s\n' "$stop_out" | grep -q 'Stopped, no report written.' && ok 'second blank stops' || bad "blank stop code=$stop_code out=$stop_out"
ok_out=$(bash -c '
  source "$1"
  FCS_NONINTERACTIVE=0
  FCS_AUTH=Y
  FCS_CLIENT=Acme
  FCS_CONTACT=Pat
  FCS_LABEL=Mac-1
  FCS_USER=Pat
  FCS_CONCERN=email
  FCS_TECH="Nick Ulrich"
  FCS_INPUT_QUEUE=$(printf "\nhom\nhome\n")
  fcs_resolve_intake
  printf "LOCATION=%s\n" "$FCS_LOCATION"
' bash "$SCRIPT" 2>&1)
printf '%s\n' "$ok_out" | grep -q 'LOCATION=home' && ok 'invalid location does not quit' || bad "location retry: $ok_out"
SUDO_USER=nick
fcs_set_target_user
[ "$FCS_SIGNED_IN" = "nick" ] && ok 'sudo user is the signed-in user' || bad "signed in: $FCS_SIGNED_IN"
[ "$FCS_TARGET_HOME" = "/Users/nick" ] && ok 'sudo user profile' || bad "home: $FCS_TARGET_HOME"
unset SUDO_USER
fcs_set_target_user

printf '%s\n' 'unredacted folder uses the sanitized client name'
tmp2=$(mktemp -d)
cp "$SCRIPT" "$tmp2/fcs-assessment.sh"
set +e
bash "$tmp2/fcs-assessment.sh" --noninteractive --authorized Y \
  --client 'Hale Family' --contact 'Jordan Hale' --label Laptop-1 \
  --device-user 'Jordan Hale' --location office --concern 'Email' >/tmp/fcs-mac-open.txt 2>&1
set -e
if [ -d "$tmp2/Reports/Hale-Family" ]; then
  ok 'client folder'
else
  bad 'client folder missing'
  find "$tmp2" -type d | head
fi
open_report=$(find "$tmp2/Reports" -name 'FCS-Report_Laptop-1_*.txt' | head -n 1)
if [ -n "$open_report" ] && grep -q 'Client: Hale Family' "$open_report"; then
  ok 'unredacted header'
else
  bad 'unredacted header'
fi

rm -rf "$tmp" "$tmp2"
if [ "$fail" -ne 0 ]; then
  printf '%s\n' 'FAILED'
  exit 1
fi
printf '%s\n' 'All mac tests passed.'
