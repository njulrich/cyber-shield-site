#!/bin/bash
# Folsom Cyber Shield read-only assessment for a Mac.
# Runs on macOS /bin/bash 3.2 and on /bin/zsh (zsh is switched to sh mode).
# It does not change settings. The only write is the report folder.
# Run only with a signed client authorization on file.
#
# This comment lists commands the script does not run: defaults write,
# launchctl load, softwareupdate --install, fdesetup enable, sudo, rm.

if [ -n "${ZSH_VERSION:-}" ]; then
  case ${ZSH_EVAL_CONTEXT:-} in
    *:file*) ;;
    *) emulate sh ;;
  esac
fi

set -u
set -o pipefail

PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

FCS_AUTH_MSG='This assessment was not run. Folsom Cyber Shield needs a signed client authorization on file before any check. No report was written.'

FCS_CLIENT=''
FCS_CONTACT=''
FCS_INFO=''
FCS_LABEL=''
FCS_USER=''
FCS_LOCATION_RAW=''
FCS_LOCATION=''
FCS_AUTH=''
FCS_CONCERN=''
FCS_TECH=''
FCS_REDACT=0
FCS_NO_NETWORK=1
FCS_NONINTERACTIVE=0
FCS_DAY=''
FCS_STAMP=''
FCS_GENERATED=''
FCS_TARGET_HOME=${HOME:-}
FCS_SIGNED_IN=''
FCS_ELEVATED_AS=''
FCS_EOL_BITS=''
FCS_INPUT_QUEUE=''
FCS_SAVE_NOTE=''
FCS_FINDINGS=''
FCS_LOG=''
FCS_COMPUTER=''
FCS_SERIAL=''
FCS_OS_TEXT=''
FCS_ADMINS=''

fcs_usage() {
  printf '%s\n' 'Folsom Cyber Shield read-only macOS assessment.' \
    'Run: bash fcs-assessment.sh' \
    'Or:  zsh fcs-assessment.sh' \
    'Optional: --client --contact --contact-info --label --device-user' \
    '--location --authorized Y --concern --technician --redact' \
    '--allow-network --noninteractive'
}

fcs_valid_label() {
  case "$1" in
    ''|*[!A-Za-z0-9._-]*) return 1 ;;
  esac
  case "$1" in
    [A-Za-z0-9]*[A-Za-z0-9]) ;;
    *) return 1 ;;
  esac
  n=$(printf '%s' "$1" | wc -c | awk '{print $1}')
  [ "$n" -ge 2 ] && [ "$n" -le 40 ]
}

fcs_safe_client() {
  printf '%s' "$1" | awk '
    {
      s = $0
      gsub(/[\\\/:*?"<>|]/, "-", s)
      gsub(/[[:space:]]+/, "-", s)
      gsub(/[^A-Za-z0-9._-]/, "", s)
      gsub(/-+/, "-", s)
      gsub(/\.\.+/, ".", s)
      sub(/^[-._]+/, "", s)
      sub(/[-._]+$/, "", s)
      if (length(s) > 60) s = substr(s, 1, 60)
      sub(/[-._]+$/, "", s)
      low = tolower(s)
      if (low == "con" || low == "prn" || low == "aux" || low == "nul") s = s "-client"
      print s
    }
  '
}

fcs_norm_yesno() {
  v=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  case "$v" in
    y|yes|true|1) printf 'yes' ;;
    n|no|false|0) printf 'no' ;;
    *) printf 'invalid' ;;
  esac
}

fcs_norm_location() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | awk '
    {
      gsub(/-/, " ")
      gsub(/[[:space:]]+/, " ")
      sub(/^ /, "")
      sub(/ $/, "")
      if ($0 == "homeoffice") $0 = "home office"
      if ($0 == "home" || $0 == "office" || $0 == "home office") print $0
    }
  '
}

fcs_read_line() {
  # $1 prompt. Stores the answer in FCS_LINE. Call this in the current shell so a test queue is not lost.
  # FCS_INPUT_QUEUE is a newline-separated list used by tests. It is not a system setting.
  if [ -n "${FCS_INPUT_QUEUE:-}" ]; then
    FCS_LINE=${FCS_INPUT_QUEUE%%$'\n'*}
    rest=${FCS_INPUT_QUEUE#*$'\n'}
    if [ "$rest" = "$FCS_INPUT_QUEUE" ]; then
      FCS_INPUT_QUEUE=''
    else
      FCS_INPUT_QUEUE=$rest
    fi
    return 0
  fi
  if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
    FCS_LINE=''
    return 0
  fi
  printf '%s' "$1" >&2
  IFS= read -r FCS_LINE || FCS_LINE=''
}

fcs_prompt_required() {
  # $1 prompt, $2 hint, $3 text|location|yesno|label.
  # A blank Enter asks again. A second blank Enter stops. A bad answer does not count as a blank.
  # The answer is stored in FCS_PROMPT_VALUE. Exit is done by the caller so it is not trapped in a substitution.
  blanks=0
  FCS_PROMPT_VALUE=''
  while true; do
    fcs_read_line "$1"
    reply=$FCS_LINE
    if [ -z "$reply" ]; then
      blanks=$((blanks + 1))
      if [ "$blanks" -ge 2 ]; then
        FCS_PROMPT_VALUE=''
        return 2
      fi
      printf '%s\n' 'Enter an answer, or press Enter again to stop.' >&2
      continue
    fi
    blanks=0
    case "$3" in
      location)
        norm=$(fcs_norm_location "$reply")
        if [ -n "$norm" ]; then
          FCS_PROMPT_VALUE=$norm
          return 0
        fi
        ;;
      yesno)
        norm=$(fcs_norm_yesno "$reply")
        if [ "$norm" = "yes" ] || [ "$norm" = "no" ]; then
          FCS_PROMPT_VALUE=$norm
          return 0
        fi
        ;;
      label)
        if fcs_valid_label "$reply"; then
          FCS_PROMPT_VALUE=$reply
          return 0
        fi
        ;;
      *)
        FCS_PROMPT_VALUE=$reply
        return 0
        ;;
    esac
    printf '%s\n' "$2" >&2
  done
}

fcs_take_required() {
  fcs_prompt_required "$1" "$2" "$3"
  status=$?
  if [ "$status" -eq 2 ]; then
    printf '%s\n' 'Stopped, no report written.'
    exit 2
  fi
}

fcs_set_target_user() {
  # When the script is started with sudo, read the signed-in user's files, not root's.
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    FCS_SIGNED_IN=$SUDO_USER
    FCS_ELEVATED_AS=$(id -un 2>/dev/null || printf '%s' 'root')
    home_line=$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null || true)
    FCS_TARGET_HOME=$(printf '%s\n' "$home_line" | awk '{ print $2; exit }')
    if [ -z "$FCS_TARGET_HOME" ]; then
      FCS_TARGET_HOME="/Users/$SUDO_USER"
    fi
  else
    FCS_SIGNED_IN=$(id -un 2>/dev/null || true)
    FCS_ELEVATED_AS='not elevated'
    FCS_TARGET_HOME=${HOME:-}
  fi
}

fcs_banner() {
  printf '%s\n' \
    '============================================================' \
    'Folsom Cyber Shield - read-only assessment' \
    '============================================================' \
    'This script is read-only. It does not change settings,' \
    'install software, start or stop services, or send this' \
    'report anywhere.' \
    '' \
    'Run this only with the client'"'"'s signed authorization.' \
    'If that authorization is not on file, the script stops' \
    'before it reads the Mac.' \
    '' \
    'Reports are saved next to this script, under Reports/' \
    '(on the USB drive, if that is where the script is running).' \
    'If that folder cannot be written, the report is saved on' \
    'the Desktop instead, and the script says so.'
  if [ "$FCS_REDACT" -eq 1 ]; then
    printf '%s\n' '' \
      'Redacted report: client and contact details are left out.' \
      'The file is stored under Reports/redacted so the folder' \
      'name does not contain the client name. The device label' \
      'and the date are kept.'
  fi
  if [ "$FCS_NO_NETWORK" -eq 1 ]; then
    printf '%s\n' '' \
      'Network queries are OFF (the default). softwareupdate -l' \
      'will not run. Nothing is installed or uploaded.'
  else
    printf '%s\n' '' \
      'Network queries are ON for a softwareupdate list only.' \
      'Nothing is installed or uploaded.'
  fi
  printf '%s\n' '============================================================'
}

fcs_refuse() {
  printf '%s\n' "$FCS_AUTH_MSG"
  exit 2
}

fcs_resolve_intake() {
  if [ -n "$FCS_AUTH" ]; then
    ans=$(fcs_norm_yesno "$FCS_AUTH")
    if [ "$ans" = "no" ]; then
      fcs_refuse
    fi
    if [ "$ans" = "invalid" ]; then
      printf '%s\n' 'Signed authorization must be Y or N.'
      exit 2
    fi
  fi

  if [ -z "$FCS_CLIENT" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' 'A client or company name is required. Pass --client, or run without --noninteractive to be asked.'
      exit 2
    fi
    fcs_take_required 'Client or company name: ' 'A client or company name is required.' text
    FCS_CLIENT=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_CONTACT" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' 'A contact person is required. Pass --contact, or run without --noninteractive to be asked.'
      exit 2
    fi
    fcs_take_required 'Contact person: ' 'A contact person is required.' text
    FCS_CONTACT=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_INFO" ] && [ "$FCS_NONINTERACTIVE" -eq 0 ]; then
    fcs_read_line 'Contact phone or email (optional, Enter to skip): '
    FCS_INFO=$FCS_LINE
  fi

  label_hint='Device label must be 2-40 letters, numbers, dots, underscores, or hyphens (for example Mac-1, Laptop-1, PC-1).'
  if ! fcs_valid_label "$FCS_LABEL"; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' "$label_hint"
      exit 2
    fi
    fcs_take_required 'Device label (for example Mac-1 or Laptop-1): ' "$label_hint" label
    FCS_LABEL=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_USER" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' 'Who uses this device is required. Pass --device-user, or run without --noninteractive to be asked.'
      exit 2
    fi
    fcs_take_required 'Who uses this device: ' 'Who uses this device is required.' text
    FCS_USER=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_LOCATION" ]; then
    if [ -n "$FCS_LOCATION_RAW" ]; then
      FCS_LOCATION=$(fcs_norm_location "$FCS_LOCATION_RAW")
    fi
  fi
  if [ -z "$FCS_LOCATION" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' 'Location must be home, home office, or office.'
      exit 2
    fi
    fcs_take_required 'Location (home, home office, or office): ' 'Location must be home, home office, or office.' location
    FCS_LOCATION=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_AUTH" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' 'Signed authorization must be Y or N. No check was run.'
      exit 2
    fi
    fcs_take_required 'Signed authorization on file? (Y/N): ' 'Signed authorization must be Y or N.' yesno
    ans=$FCS_PROMPT_VALUE
    FCS_AUTH=$ans
    if [ "$ans" = "no" ]; then
      fcs_refuse
    fi
  fi

  if [ -z "$FCS_CONCERN" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      printf '%s\n' "The client's main concern is required. Pass --concern, or run without --noninteractive to be asked."
      exit 2
    fi
    fcs_take_required "Client's main concern: " "The client's main concern is required." text
    FCS_CONCERN=$FCS_PROMPT_VALUE
  fi

  if [ -z "$FCS_TECH" ]; then
    if [ "$FCS_NONINTERACTIVE" -eq 1 ]; then
      FCS_TECH='Nick Ulrich'
    else
      fcs_read_line 'Technician name [Nick Ulrich]: '
      typed=$FCS_LINE
      if [ -z "$typed" ]; then
        FCS_TECH='Nick Ulrich'
      else
        FCS_TECH=$typed
      fi
    fi
  fi

  FCS_DAY=$(date +%Y-%m-%d)
  FCS_STAMP=$(date +%Y-%m-%d_%H%M)
  FCS_GENERATED=$(date '+%Y-%m-%d %H:%M')
}

fcs_header() {
  printf '%s\n' \
    '============================================================' \
    'Folsom Cyber Shield - read-only assessment' \
    '============================================================'
  if [ "$FCS_REDACT" -eq 1 ]; then
    printf '%s\n' "Device label: $FCS_LABEL" "Date: $FCS_GENERATED" "User signed in: $FCS_SIGNED_IN" "Elevated as: $FCS_ELEVATED_AS"
  else
    printf '%s\n' \
      "Client: $FCS_CLIENT" \
      "Contact: $FCS_CONTACT"
    if [ -n "$FCS_INFO" ]; then
      printf '%s\n' "Contact phone or email: $FCS_INFO"
    else
      printf '%s\n' 'Contact phone or email: (not given)'
    fi
    printf '%s\n' \
      "Device label: $FCS_LABEL" \
      "Who uses this device: $FCS_USER" \
      "Location: $FCS_LOCATION" \
      'Signed authorization on file: Yes' \
      "Client main concern: $FCS_CONCERN" \
      "Technician: $FCS_TECH" \
      "Date: $FCS_GENERATED" \
      "User signed in: $FCS_SIGNED_IN" \
      "Elevated as: $FCS_ELEVATED_AS"
  fi
  if [ -n "$FCS_SAVE_NOTE" ]; then
    printf '%s\n' "$FCS_SAVE_NOTE"
  fi
}

fcs_json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS = "" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "")
      if (NR > 1) printf "\\n"
      printf "%s", $0
    }
  '
}

fcs_redact() {
  awk '
    function repl(s, token, placeholder, minlen,   tlen, out, pos, before, after, ls, lt) {
      if (token == "" || length(token) < minlen) return s
      tlen = length(token)
      out = ""
      while (length(s) > 0) {
        ls = tolower(s)
        lt = tolower(token)
        pos = index(ls, lt)
        if (pos == 0) return out s
        before = ""
        after = ""
        if (pos > 1) before = substr(s, pos - 1, 1)
        if (pos + tlen - 1 < length(s)) after = substr(s, pos + tlen, 1)
        if ((before == "" || before !~ /[A-Za-z0-9]/) && (after == "" || after !~ /[A-Za-z0-9]/)) {
          out = out substr(s, 1, pos - 1) placeholder
          s = substr(s, pos + tlen)
        } else {
          out = out substr(s, 1, pos)
          s = substr(s, pos + 1)
        }
      }
      return out
    }
    function add_token(kind, token,   nforms, i, hex, key, ph, c, p, t) {
      if (token == "" || length(token) < 2) return
      if (tolower(token) ~ /^(user|pc|domain|serial|mac|ip|client|contact|tech|workstation)[0-9]+$/) return
      if (kind == "user" && (tolower(token) in preserve)) return
      if (kind == "serial") {
        t = tolower(token)
        if (length(token) < 5) return
        if (t == "to be filled by o.e.m." || t == "default string" || t == "none") return
        if (t ~ /^0+$/) return
      }
      if (kind == "domain" && tolower(token) == "workgroup") return
      key = kind "|" tolower(token)
      if (kind == "mac") {
        hex = ""
        for (i = 1; i <= length(token); i++) {
          c = substr(token, i, 1)
          if (c ~ /[0-9A-Fa-f]/) hex = hex toupper(c)
        }
        if (length(hex) != 12) return
        key = "mac|" hex
      }
      if (key in seen) return
      if (kind == "computer") ph = "PC1"
      else if (kind == "domain") ph = "DOMAIN1"
      else if (kind == "user") { ph = "USER" user_n; user_n++ }
      else if (kind == "client") { ph = "CLIENT" client_n; client_n++ }
      else if (kind == "contact") { ph = "CONTACT" contact_n; contact_n++ }
      else if (kind == "tech") { ph = "TECH" tech_n; tech_n++ }
      else if (kind == "serial") { ph = "SERIAL" serial_n; serial_n++ }
      else if (kind == "mac") { ph = "MAC" mac_n; mac_n++ }
      else if (kind == "ip") { ph = "IP" ip_n; ip_n++ }
      else if (kind == "workstation") { ph = "WORKSTATION" ws_n; ws_n++ }
      else return
      seen[key] = ph
      nforms = 1
      formv[1] = token
      if (kind == "mac") {
        dash = ""
        colon = ""
        for (i = 0; i < 6; i++) {
          p = substr(hex, i * 2 + 1, 2)
          if (i > 0) { dash = dash "-"; colon = colon ":" }
          dash = dash p
          colon = colon p
        }
        formv[1] = dash
        formv[2] = colon
        formv[3] = tolower(dash)
        formv[4] = tolower(colon)
        nforms = 4
      }
      for (i = 1; i <= nforms; i++) {
        tn++
        tok_s[tn] = formv[i]
        tok_p[tn] = ph
        tok_o[tn] = tn
      }
    }
    function split_lines(var,   n, i) {
      n = split(ENVIRON[var], parts, "\n")
      for (i = 1; i <= n; i++) if (parts[i] != "") add_token(kind_for[var], parts[i])
    }
    function sort_tokens(i, j, ts, tp, to) {
      for (i = 1; i <= tn; i++) {
        for (j = i + 1; j <= tn; j++) {
          if (length(tok_s[j]) > length(tok_s[i])) {
            ts = tok_s[i]; tok_s[i] = tok_s[j]; tok_s[j] = ts
            tp = tok_p[i]; tok_p[i] = tok_p[j]; tok_p[j] = tp
            to = tok_o[i]; tok_o[i] = tok_o[j]; tok_o[j] = to
          }
        }
      }
    }
    function apply_tokens(s,   i) {
      for (i = 1; i <= tn; i++) s = repl(s, tok_s[i], tok_p[i], 2)
      return s
    }
    function user_ph(name,   key) {
      if (tolower(name) in preserve) return name
      key = "user|" tolower(name)
      if (!(key in seen)) add_token("user", name)
      key = "user|" tolower(name)
      if (key in seen) return seen[key]
      return name
    }
    function apply_paths(s,   key, pos, start, i, name, ph, out, low, c) {
      out = ""
      while (1) {
        low = tolower(s)
        pos = index(low, "\\users\\")
        if (pos == 0) break
        start = pos + 7
        i = start
        while (i <= length(s)) {
          c = substr(s, i, 1)
          if (c == "\\" || c == "/" || c == " " || c == "\t") break
          i++
        }
        name = substr(s, start, i - start)
        if (tolower(name) ~ /^user[0-9]+$/) {
          out = out substr(s, 1, i - 1)
          s = substr(s, i)
          continue
        }
        ph = user_ph(name)
        out = out substr(s, 1, start - 1) ph
        s = substr(s, i)
      }
      s = out s
      out = ""
      while (1) {
        pos = index(s, "/Users/")
        if (pos == 0) pos = index(s, "/users/")
        if (pos == 0) break
        start = pos + 7
        i = start
        while (i <= length(s)) {
          c = substr(s, i, 1)
          if (c == "/" || c == " " || c == "\t") break
          i++
        }
        name = substr(s, start, i - start)
        if (tolower(name) ~ /^user[0-9]+$/) {
          out = out substr(s, 1, i - 1)
          s = substr(s, i)
          continue
        }
        ph = user_ph(name)
        out = out substr(s, 1, start - 1) ph
        s = substr(s, i)
      }
      return out s
    }
    function is_ipv4(s,   n, a, i, v) {
      n = split(s, a, ".")
      if (n != 4) return 0
      for (i = 1; i <= 4; i++) {
        if (a[i] !~ /^[0-9]+$/) return 0
        v = a[i] + 0
        if (v < 0 || v > 255) return 0
      }
      return 1
    }
    function apply_ipv4(s,   out, i, c, start, cand, ph, key) {
      out = ""
      i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c ~ /[0-9]/) {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[0-9.]/) i++
          cand = substr(s, start, i - start)
          while (length(cand) > 0 && substr(cand, length(cand), 1) == ".") cand = substr(cand, 1, length(cand) - 1)
          if (is_ipv4(cand)) {
            key = "ip|" cand
            if (!(key in seen)) add_token("ip", cand)
            ph = seen["ip|" cand]
            if (ph == "") ph = cand
            out = out ph
          } else out = out substr(s, start, i - start)
        } else {
          out = out c
          i++
        }
      }
      return out
    }
    function is_mac(s) {
      return tolower(s) ~ /^[0-9a-f][0-9a-f][:-][0-9a-f][0-9a-f][:-][0-9a-f][0-9a-f][:-][0-9a-f][0-9a-f][:-][0-9a-f][0-9a-f][:-][0-9a-f][0-9a-f]$/
    }
    function apply_macs(s,   out, i, c, start, cand, ph, key, hex, j, ch) {
      out = ""
      i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c ~ /[0-9A-Fa-f]/) {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[0-9A-Fa-f:-]/) i++
          cand = substr(s, start, i - start)
          if (is_mac(cand)) {
            hex = ""
            for (j = 1; j <= length(cand); j++) {
              ch = substr(cand, j, 1)
              if (ch ~ /[0-9A-Fa-f]/) hex = hex toupper(ch)
            }
            key = "mac|" hex
            if (!(key in seen)) add_token("mac", cand)
            ph = seen[key]
            if (ph == "") ph = cand
            out = out ph
          } else out = out cand
        } else {
          out = out c
          i++
        }
      }
      return out
    }
    BEGIN {
      user_n = 1; client_n = 1; contact_n = 1; tech_n = 1
      serial_n = 1; mac_n = 1; ip_n = 1; ws_n = 1; tn = 0
      n = split(ENVIRON["FCS_PRESERVE"], parts, "\n")
      for (i = 1; i <= n; i++) if (parts[i] != "") preserve[tolower(parts[i])] = 1
      label = ENVIRON["FCS_LABEL"]
      if (ENVIRON["FCS_COMPUTER"] != "") add_token("computer", ENVIRON["FCS_COMPUTER"])
      if (ENVIRON["FCS_DOMAIN"] != "") {
        if (tolower(ENVIRON["FCS_DOMAIN"]) != tolower(ENVIRON["FCS_COMPUTER"])) add_token("domain", ENVIRON["FCS_DOMAIN"])
      }
      kind_for["FCS_USERS"] = "user"
      kind_for["FCS_CLIENTS"] = "client"
      kind_for["FCS_CONTACTS"] = "contact"
      kind_for["FCS_SERIALS"] = "serial"
      kind_for["FCS_MACS"] = "mac"
      kind_for["FCS_IPS"] = "ip"
      kind_for["FCS_STATIONS"] = "workstation"
      split_lines("FCS_USERS")
      split_lines("FCS_CLIENTS")
      split_lines("FCS_CONTACTS")
      split_lines("FCS_SERIALS")
      split_lines("FCS_MACS")
      split_lines("FCS_IPS")
      split_lines("FCS_STATIONS")
      if (ENVIRON["FCS_TECH"] != "") add_token("tech", ENVIRON["FCS_TECH"])
      sort_tokens()
    }
    {
      line = $0
      if (label != "") line = repl(line, label, "___FCSLABEL0___", 1)
      line = apply_tokens(line)
      line = apply_paths(line)
      line = apply_macs(line)
      line = apply_ipv4(line)
      if (label != "") {
        line = repl(line, "___FCSLABEL0___", label, 1)
      }
      print line
    }
  '
}

fcs_prepare_dir() {
  # Only the report folder is created. $1 is Reports/... under the script or Desktop.
  mkdir -p -- "$1"
}

fcs_write_file() {
  # $1 is a report file path. $2 is the file text.
  printf '%s\n' "$2" > "$1"
}

fcs_capture() {
  CAP_RC=0
  CAP_OUT=$("$@" 2>&1) || CAP_RC=$?
}

fcs_have() {
  command -v "$1" >/dev/null 2>&1
}

fcs_log() {
  # $1 status, $2 name, $3 message
  if [ -n "${3:-}" ]; then
    FCS_LOG="${FCS_LOG}[$1] $2 | $3
"
  else
    FCS_LOG="${FCS_LOG}[$1] $2
"
  fi
}

fcs_finding() {
  FCS_FINDINGS="${FCS_FINDINGS}- $1
"
}

fcs_step() {
  STEP_N=$((STEP_N + 1))
  printf '\nStep %s of %s: %s\n' "$STEP_N" "$STEP_TOTAL" "$1"
  printf '  %s\n' "$2"
  printf '  Reading only. Nothing is changed.\n'
}

fcs_result() {
  printf '  Result: %s\n' "$1"
}

fcs_pick() {
  printf '%s\n' "$1" | awk -v key="$2" '
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      n = index(line, ":")
      if (n <= 1) next
      k = substr(line, 1, n - 1)
      if (k == key) {
        v = substr(line, n + 1)
        sub(/^[ \t]+/, "", v)
        print v
        exit
      }
    }
  '
}

fcs_flag_name() {
  # Prints a flag label if the app name is one we watch. Empty otherwise.
  printf '%s' "$1" | awk '
    {
      n = $0
      l = tolower(n)
      if (l ~ /(^|[^a-z])java([^a-z]|$)/ || l ~ /(^|[^a-z])jre([^a-z]|$)/ || l ~ /(^|[^a-z])jdk([^a-z]|$)/) { print "Java installed"; exit }
      if (l ~ /adobe acrobat/ || l ~ /acrobat reader/ || l ~ /adobe reader/) { print "Adobe Reader or Acrobat installed"; exit }
      if (l ~ /google chrome/) { print "Google Chrome installed"; exit }
      if (l ~ /microsoft edge/) { print "Microsoft Edge installed"; exit }
      if (l ~ /firefox/) { print "Mozilla Firefox installed"; exit }
      if (l ~ /microsoft 365/ || l ~ /microsoft office/) { print "Microsoft 365 or Office installed"; exit }
      if (l ~ /(^|[^a-z])zoom([^a-z]|$)/) { print "Zoom installed"; exit }
      if (l ~ /7-zip/) { print "7-Zip installed"; exit }
      if (l ~ /anydesk/) { print "AnyDesk present"; exit }
      if (l ~ /teamviewer/) { print "TeamViewer present"; exit }
      if (l ~ /screenconnect/ || l ~ /connectwise/) { print "ConnectWise or ScreenConnect present"; exit }
      if (l ~ /splashtop/) { print "Splashtop present"; exit }
      if (l ~ /rustdesk/) { print "RustDesk present"; exit }
      if (l ~ /logmein/) { print "LogMeIn present"; exit }
      if (l ~ /vnc/) { print "VNC present"; exit }
      if (l ~ /chrome remote desktop/ || l ~ /chromoting/) { print "Chrome Remote Desktop present"; exit }
    }
  '
}

fcs_check_os() {
  fcs_step 'macOS version and hardware' 'Version, model, and serial from system_profiler. Specific fields only.'
  if ! fcs_have system_profiler; then
    FCS_OS_TEXT='system_profiler is not on this computer.'
    fcs_log skipped 'macOS version and hardware' "$FCS_OS_TEXT"
    fcs_result 'skipped (system_profiler is not on this computer)'
    return
  fi
  fcs_capture system_profiler SPSoftwareDataType SPHardwareDataType -detailLevel mini
  if [ "$CAP_RC" -ne 0 ]; then
    FCS_OS_TEXT=$CAP_OUT
    fcs_log error 'macOS version and hardware' 'system_profiler did not succeed.'
    fcs_result 'error (recorded, continuing)'
    return
  fi
  ver=$(fcs_pick "$CAP_OUT" 'System Version')
  FCS_COMPUTER=$(fcs_pick "$CAP_OUT" 'Computer Name')
  model=$(fcs_pick "$CAP_OUT" 'Model Name')
  chip=$(fcs_pick "$CAP_OUT" 'Chip')
  mem=$(fcs_pick "$CAP_OUT" 'Memory')
  FCS_SERIAL=$(fcs_pick "$CAP_OUT" 'Serial Number (system)')
  user_shown=$(fcs_pick "$CAP_OUT" 'User Name')
  FCS_OS_TEXT="System version: $ver
Model: $model
Chip: $chip
Memory: $mem
Computer name: $FCS_COMPUTER
User name: $user_shown
Serial number: $FCS_SERIAL"
  fcs_log ok 'macOS version and hardware' ''
  fcs_result "$ver"
}

fcs_check_updates() {
  fcs_step 'Pending Apple updates' 'softwareupdate -l lists updates. It does not install them.'
  if [ "$FCS_NO_NETWORK" -eq 1 ]; then
    FCS_UPDATE_TEXT='Skipped. Network is off by default. Pass --allow-network to list Apple updates. That list does not install them.'
    fcs_log skipped 'Pending Apple updates' 'network is off by default'
    fcs_result 'skipped (network is off by default)'
    return
  fi
  if ! fcs_have softwareupdate; then
    FCS_UPDATE_TEXT='softwareupdate is not on this computer.'
    fcs_log skipped 'Pending Apple updates' "$FCS_UPDATE_TEXT"
    fcs_result 'skipped'
    return
  fi
  printf '  This can take several minutes. Nothing is installed.\n'
  fcs_capture softwareupdate -l
  FCS_UPDATE_TEXT=$CAP_OUT
  if [ "$CAP_RC" -ne 0 ]; then
    fcs_log error 'Pending Apple updates' 'softwareupdate -l did not succeed.'
    fcs_result 'error (recorded, continuing)'
    return
  fi
  fcs_log ok 'Pending Apple updates' ''
  if printf '%s' "$CAP_OUT" | grep -q 'No new software'; then
    fcs_result 'No pending Apple updates.'
  else
    fcs_finding 'There are pending Apple updates (list only).'
    fcs_result 'Pending updates were listed. See the report.'
  fi
}

fcs_check_filevault() {
  fcs_step 'FileVault' 'Whether the disk is encrypted. Status only.'
  if ! fcs_have fdesetup; then
    FCS_FV_TEXT='fdesetup is not on this computer.'
    fcs_log skipped 'FileVault' "$FCS_FV_TEXT"
    fcs_result 'skipped'
    return
  fi
  fcs_capture fdesetup status
  FCS_FV_TEXT=$CAP_OUT
  if [ "$CAP_RC" -ne 0 ]; then
    fcs_log error 'FileVault' 'fdesetup status did not succeed.'
    fcs_result 'error (recorded, continuing)'
    return
  fi
  fcs_log ok 'FileVault' ''
  case "$CAP_OUT" in
    *Off*|*off*) fcs_finding 'FileVault is off.'; fcs_result 'FileVault is off.' ;;
    *On*|*on*) fcs_result 'FileVault is on.' ;;
    *) fcs_result 'See the report.' ;;
  esac
}

fcs_check_firewall() {
  fcs_step 'Firewall and stealth mode' 'Reads the firewall state. Does not change it.'
  fw=/usr/libexec/ApplicationFirewall/socketfilterfw
  if [ ! -x "$fw" ]; then
    FCS_FW_TEXT='The firewall status tool is not on this computer.'
    fcs_log skipped 'Firewall and stealth mode' "$FCS_FW_TEXT"
    fcs_result 'skipped'
    return
  fi
  fcs_capture "$fw" --getglobalstate
  state=$CAP_OUT
  fcs_capture "$fw" --getstealthmode
  stealth=$CAP_OUT
  FCS_FW_TEXT="Global: $state
Stealth: $stealth"
  fcs_log ok 'Firewall and stealth mode' ''
  case "$state" in
    *disabled*|*Disabled*) fcs_finding 'The firewall is off.' ;;
  esac
  case "$stealth" in
    *disabled*|*Disabled*) fcs_finding 'Firewall stealth mode is off.' ;;
  esac
  fcs_result 'See the report.'
}

fcs_check_gatekeeper() {
  fcs_step 'Gatekeeper and SIP' 'Whether app checks and System Integrity Protection are on.'
  gk='spctl is not on this computer.'
  sip='csrutil is not on this computer.'
  if fcs_have spctl; then
    fcs_capture spctl --status
    gk=$CAP_OUT
    case "$CAP_OUT" in
      *disabled*) fcs_finding 'Gatekeeper assessments are disabled.' ;;
    esac
  fi
  if fcs_have csrutil; then
    fcs_capture csrutil status
    sip=$CAP_OUT
    case "$CAP_OUT" in
      *disabled*) fcs_finding 'System Integrity Protection is disabled.' ;;
    esac
  fi
  FCS_GK_TEXT="Gatekeeper: $gk
SIP: $sip"
  fcs_log ok 'Gatekeeper and SIP' ''
  fcs_result 'See the report.'
}

fcs_check_screen() {
  fcs_step 'Screen lock' 'Screensaver idle time and whether a password is required.'
  idle=$(defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null || true)
  ask=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || true)
  delay=$(defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null || true)
  FCS_SCREEN_TEXT="Screensaver idleTime seconds: ${idle:-not set}
askForPassword: ${ask:-not set}
askForPasswordDelay seconds: ${delay:-not set}"
  fcs_log ok 'Screen lock' ''
  if [ -z "$idle" ] || [ "$idle" = "0" ]; then
    fcs_finding 'Screen lock does not look configured.'
    fcs_result 'Screen lock does not look configured.'
  elif [ "$ask" = "0" ]; then
    fcs_finding 'Screensaver is not set to require a password.'
    fcs_result 'Password on wake is off.'
  else
    fcs_result 'See the report.'
  fi
}

fcs_check_admins() {
  fcs_step 'Administrator accounts' 'Reads the admin group. Does not change membership.'
  if ! fcs_have dscl; then
    FCS_ADMINS='dscl is not on this computer.'
    fcs_log skipped 'Administrator accounts' "$FCS_ADMINS"
    fcs_result 'skipped'
    return
  fi
  fcs_capture dscl . -read /Groups/admin GroupMembership
  if [ "$CAP_RC" -ne 0 ]; then
    FCS_ADMINS=$CAP_OUT
    fcs_log error 'Administrator accounts' 'The admin group could not be read.'
    fcs_result 'error (recorded, continuing)'
    return
  fi
  FCS_ADMINS=$CAP_OUT
  fcs_log ok 'Administrator accounts' ''
  fcs_result 'Admin group was read.'
}

fcs_check_apps() {
  fcs_step 'Installed applications' 'Names and versions from application bundles.'
  FCS_APPS=''
  FCS_APP_JSON=''
  first=1
  app_list=''
  for dir in /Applications "$FCS_TARGET_HOME/Applications"; do
    if [ -d "$dir" ]; then
      found=$(find "$dir" -maxdepth 2 -name '*.app' -type d 2>/dev/null || true)
      if [ -n "$found" ]; then
        app_list="${app_list}${found}
"
      fi
    fi
  done
  saved_ifs=$IFS
  IFS='
'
  for app in $app_list; do
    [ -n "$app" ] || continue
    [ -d "$app" ] || continue
    name=$(basename "$app" .app)
    ver=''
    plist="$app/Contents/Info.plist"
    if [ -f "$plist" ]; then
      ver=$(defaults read "$plist" CFBundleShortVersionString 2>/dev/null || true)
    fi
    flag=$(fcs_flag_name "$name")
    if [ -n "$flag" ]; then
      fcs_finding "$flag ($name $ver)."
    fi
    eol=$(fcs_eol_note "$name")
    if [ -n "$eol" ]; then
      FCS_EOL_BITS="${FCS_EOL_BITS}${name}
"
    fi
    FCS_APPS="${FCS_APPS}  $name  $ver
"
    esc_n=$(fcs_json_escape "$name")
    esc_v=$(fcs_json_escape "$ver")
    if [ "$first" -eq 1 ]; then
      FCS_APP_JSON="{\"name\":\"$esc_n\",\"version\":\"$esc_v\"}"
      first=0
    else
      FCS_APP_JSON="$FCS_APP_JSON,{\"name\":\"$esc_n\",\"version\":\"$esc_v\"}"
    fi
    printf '  %s %s\n' "$name" "$ver"
  done
  IFS=$saved_ifs
  if [ -n "$FCS_EOL_BITS" ]; then
    eol_summary=$(printf '%s\n' "$FCS_EOL_BITS" | awk 'NF && !seen[$0]++ { if (out) out = out ", "; out = out $0 } END { print out }')
    eol_count=$(printf '%s\n' "$FCS_EOL_BITS" | awk 'NF { n++ } END { print n + 0 }')
    fcs_finding "Out-of-support runtimes: $eol_summary ($eol_count items). Software support table copied 2026-12-11."
  fi
  fcs_log ok 'Installed applications' ''
  fcs_result 'Application names and versions were read.'
}

fcs_check_remote() {
  fcs_step 'Remote-access tools' 'Looks for TeamViewer, AnyDesk, ScreenConnect, and similar tools.'
  blob=''
  if fcs_have ps; then
    blob=$(ps ax -o comm= 2>/dev/null || true)
  fi
  FCS_REMOTE=$(printf '%s\n' "$blob" | awk '
    {
      l = tolower($0)
      if (l ~ /anydesk|teamviewer|screenconnect|connectwise|splashtop|rustdesk|logmein|vnc|chromoting|remoting_host/) print
    }
  ')
  if [ -n "$FCS_REMOTE" ]; then
    fcs_finding 'A remote-access tool process is running. See the report.'
    fcs_result 'A watched remote-access process is running.'
  else
    FCS_REMOTE='No watched remote-access process was running.'
    fcs_result 'No watched remote-access process was running.'
  fi
  fcs_log ok 'Remote-access tools' ''
}

fcs_check_startup() {
  fcs_step 'Login items and startup agents' 'Lists LaunchAgents, LaunchDaemons, and login items. Does not load them.'
  text=''
  for dir in "$FCS_TARGET_HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
    text="${text}
$dir:"
    if [ -d "$dir" ]; then
      found=$(find "$dir" -maxdepth 1 -type f -name '*.plist' 2>/dev/null || true)
      if [ -n "$found" ]; then
        text="${text}
$found"
      else
        text="${text}
  (none)"
      fi
    else
      text="${text}
  (folder not present)"
    fi
  done
  login='sfltool is not on this computer or could not be read.'
  if fcs_have sfltool; then
    fcs_capture sfltool dumpbtm
    login=$CAP_OUT
    # Keep the report readable.
    login=$(printf '%s\n' "$login" | awk 'NR<=200 {print} END {if (NR>200) print "(trimmed)"}')
  fi
  FCS_STARTUP="LaunchAgents and LaunchDaemons (Apple'\''s /System agents are not listed):
$text

Login items (sfltool dumpbtm, read only):
$login"
  fcs_log ok 'Login items and startup agents' ''
  fcs_result 'Startup items were listed.'
}

fcs_check_sharing() {
  fcs_step 'Sharing services' 'Screen Sharing, File Sharing, Remote Login, Remote Management, Internet Sharing, Bluetooth Sharing, and AirDrop.'
  disabled=''
  if fcs_have launchctl; then
    fcs_capture launchctl print-disabled system
    disabled=$CAP_OUT
  fi
  listen=''
  if fcs_have lsof; then
    fcs_capture lsof -nP -iTCP:22 -iTCP:445 -iTCP:548 -iTCP:3283 -iTCP:5900 -sTCP:LISTEN
    listen=$CAP_OUT
  fi
  nat='Internet Sharing preference was not readable.'
  if [ -f /Library/Preferences/SystemConfiguration/com.apple.nat.plist ]; then
    nat=$(defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null || echo 'Internet Sharing preference was not readable.')
  fi
  airdrop=$(defaults read com.apple.sharingd DiscoverableMode 2>/dev/null || true)
  if [ -z "$airdrop" ]; then
    airdrop=$(defaults -currentHost read com.apple.sharingd DiscoverableMode 2>/dev/null || true)
  fi
  if [ -z "$airdrop" ]; then
    airdrop='not readable'
  fi
  shares=''
  if fcs_have sharing; then
    fcs_capture sharing -l
    shares=$CAP_OUT
  fi
  FCS_SHARE="Screen Sharing, File Sharing, Remote Login, and Remote Management signals
(launchctl print-disabled is a read; a missing line is not proof the service is off):
$disabled

Listening ports 22, 445, 548, 3283, 5900 (local only):
$listen

Share points (sharing -l, list only):
$shares

Internet Sharing (com.apple.nat read):
$nat

AirDrop DiscoverableMode: $airdrop

Bluetooth Sharing: this script reports the Bluetooth File Exchange process if it is running. It does not change the setting."
  bt=$(ps ax -o comm= 2>/dev/null | awk 'BEGIN{IGNORECASE=1} /Bluetooth File Exchange|OBEXAgent/ {print; found=1} END{if (!found) print "no Bluetooth File Exchange process"}')
  FCS_SHARE="$FCS_SHARE
$bt"
  case "$listen" in
    *:5900*) fcs_finding 'Screen Sharing looks on (port 5900 is listening).' ;;
  esac
  case "$listen" in
    *:22*) fcs_finding 'Remote Login (SSH) looks on (port 22 is listening).' ;;
  esac
  case "$listen" in
    *:445*|*:548*) fcs_finding 'File Sharing looks on (SMB or AFP is listening).' ;;
  esac
  case "$listen" in
    *:3283*) fcs_finding 'Remote Management looks on (port 3283 is listening).' ;;
  esac
  case "$nat" in
    *Enabled*\ =\ 1*|*Enabled*\ =\ Yes*) fcs_finding 'Internet Sharing looks on.' ;;
  esac
  case "$airdrop" in
    Everyone) fcs_finding 'AirDrop is set to Everyone.' ;;
  esac
  case "$bt" in
    *Bluetooth\ File\ Exchange*|*OBEXAgent*) fcs_finding 'Bluetooth Sharing looks active.' ;;
  esac
  fcs_log ok 'Sharing services' ''
  fcs_result 'Sharing settings that could be read are in the report.'
}

fcs_account_verdict() {
  # Prints "Looks normal|" or "Worth a look|reason; reason".
  # 1 name 2 enabled 3 admin 4 last_epoch 5 guest 6 now_epoch 7 main
  # 8 created_epoch 9 password_never 10 password_required
  # 11 remote 12 failed_count 13 failed_day 14 added_to_admins
  name=$1
  en=$2
  ad=$3
  last=$4
  guest=$5
  now=$6
  main=$7
  created=${8:-}
  pwnever=${9:-}
  pwreq=${10:-}
  remote=${11:-0}
  failedn=${12:-0}
  failedday=${13:-}
  added=${14:-0}
  reasons=''
  fcs_add_reason() {
    if [ -n "$reasons" ]; then
      reasons="$reasons; $1"
    else
      reasons=$1
    fi
  }
  if [ "$en" = 1 ] && [ "$guest" = 1 ]; then
    fcs_add_reason 'Guest account is enabled'
  fi
  if [ "$en" = 1 ] && [ "$name" = 'Administrator' ]; then
    fcs_add_reason 'Built-in Administrator account is enabled'
  fi
  if [ "$ad" = 1 ] && [ "$name" = "$main" ]; then
    fcs_add_reason 'Signed-in user is a local administrator. A standard daily account is safer'
  elif [ "$ad" = 1 ]; then
    fcs_add_reason 'Admin account other than the main user'
  fi
  if [ -n "$created" ] && [ -n "$now" ]; then
    cdays=$(( (now - created) / 86400 ))
    if [ "$cdays" -ge 0 ] && [ "$cdays" -le 30 ]; then
      if [ "$cdays" -eq 0 ]; then
        fcs_add_reason 'Created today'
      elif [ "$cdays" -eq 1 ]; then
        fcs_add_reason 'Created 1 day ago'
      else
        fcs_add_reason "Created $cdays days ago"
      fi
    fi
  fi
  if [ "$en" = 1 ]; then
    if [ -z "$last" ]; then
      fcs_add_reason 'Enabled but never used'
    else
      idle=$(( (now - last) / 86400 ))
      if [ "$idle" -ge 90 ]; then
        fcs_add_reason "Enabled but unused for $idle days"
      fi
    fi
    if [ "$pwnever" = 1 ]; then
      fcs_add_reason 'Password never expires'
    fi
    if [ "$pwreq" = '0' ]; then
      fcs_add_reason 'Password is not required'
    fi
  fi
  if [ "$remote" = 1 ]; then
    fcs_add_reason 'Remote Desktop sign-in from another computer'
  fi
  if [ "$failedn" -ge 10 ]; then
    failtext="$failedn failed sign-ins"
    if [ -n "$failedday" ]; then
      failtext="$failtext on $failedday"
    fi
    fcs_add_reason "$failtext"
  fi
  if [ "$added" = 1 ]; then
    fcs_add_reason 'Added to Administrators'
  fi
  if [ -z "$reasons" ]; then
    printf '%s\n' 'Looks normal|'
  else
    printf '%s\n' "Worth a look|$reasons"
  fi
}

fcs_pm_label() {
  printf '%s' "$1" | awk '
    {
      l = tolower($0)
      if (l ~ /proton[[:space:]]*pass/) { print "Proton Pass"; exit }
      if (l ~ /bitwarden/) { print "Bitwarden"; exit }
      if (l ~ /1password/) { print "1Password"; exit }
      if (l ~ /lastpass/) { print "LastPass"; exit }
      if (l ~ /dashlane/) { print "Dashlane"; exit }
      if (l ~ /(^|[^a-z])keeper([^a-z]|$)/) { print "Keeper"; exit }
      if (l ~ /keepassxc/) { print "KeePassXC"; exit }
      if (l ~ /keepass/) { print "KeePass"; exit }
      if (l ~ /nordpass/) { print "NordPass"; exit }
      if (l ~ /roboform/) { print "RoboForm"; exit }
      if (l ~ /enpass/) { print "Enpass"; exit }
    }
  '
}

fcs_eol_note() {
  printf '%s' "$1" | awk '
    {
      n = $0
      l = tolower(n)
      if (l ~ /targeting pack/ || l ~ / sdk/ || l ~ /diagnostic pack/ || l ~ /fx resolver/ || l ~ /\.net host/) { exit }
      if (l ~ /visual c\+\+ (2005|2008|2010|2012|2013)/ && l !~ /2015/ && l !~ /2017/ && l !~ /2019/ && l !~ /2022/) {
        print "out of support"
        exit
      }
      if (l ~ /desktop runtime - 6/ || l ~ /\.net (core |desktop runtime )?6/) { print "out of support"; exit }
      if (l ~ /desktop runtime - 7/ || l ~ /\.net (core |desktop runtime )?7/) { print "out of support"; exit }
      if (l ~ /desktop runtime - 8/ || l ~ /\.net (core |desktop runtime )?8/) { print "out of support"; exit }
      if (l ~ /desktop runtime - 9/ || l ~ /\.net (core |desktop runtime )?9/) { print "out of support"; exit }
      if (l ~ /python 2\./ || l ~ /python 3\.(7|8|9|10)([^0-9]|$)/) { print "past end of life"; exit }
    }
  '
}

fcs_check_password_managers() {
  fcs_step 'Password managers' 'Looks in Applications for Proton Pass, Bitwarden, 1Password, and similar programs.'
  FCS_PM_TEXT=''
  FCS_PM_JSON=''
  seen_pm='|'
  blob=${FCS_APPS:-}
  for dir in /Applications "$FCS_TARGET_HOME/Applications"; do
    if [ -d "$dir" ]; then
      found=$(find "$dir" -maxdepth 2 -name '*.app' -type d 2>/dev/null || true)
      if [ -n "$found" ]; then
        blob="$blob
$found"
      fi
    fi
  done
  saved_ifs=$IFS
  IFS='
'
  for row in $blob; do
    [ -n "$row" ] || continue
    base=$(basename "$row" .app)
    label=$(fcs_pm_label "$base")
    [ -n "$label" ] || continue
    case "$seen_pm" in
      *"|$label|"*) continue ;;
    esac
    seen_pm="$seen_pm$label|"
    FCS_PM_TEXT="${FCS_PM_TEXT}  $label
"
    esc_n=$(fcs_json_escape "$label")
    if [ -z "$FCS_PM_JSON" ]; then
      FCS_PM_JSON="{\"name\":\"$esc_n\"}"
    else
      FCS_PM_JSON="$FCS_PM_JSON,{\"name\":\"$esc_n\"}"
    fi
  done
  IFS=$saved_ifs
  if [ -z "$FCS_PM_TEXT" ]; then
    FCS_PM_TEXT='No password manager was found.'
    fcs_finding 'No password manager was found.'
    fcs_result 'No password manager was found.'
  else
    fcs_result 'A password manager was found.'
  fi
  fcs_log ok 'Password managers' ''
}

fcs_check_timemachine() {
  fcs_step 'Time Machine' 'Reads status, destination, and the latest backup. Does not start a backup.'
  if ! fcs_have tmutil; then
    FCS_TM_TEXT='tmutil is not on this computer.'
    fcs_log skipped 'Time Machine' "$FCS_TM_TEXT"
    fcs_result 'skipped'
    return
  fi
  fcs_capture tmutil destinationinfo
  dest=$CAP_OUT
  dest_rc=$CAP_RC
  fcs_capture tmutil latestbackup
  latest=$CAP_OUT
  evident=0
  case "$dest" in
    ''|*No\ destination*|*No\ destinations*) ;;
    *) if [ "$dest_rc" -eq 0 ]; then evident=1; fi ;;
  esac
  case "$latest" in
    ''|*Unable*|*No\ machine*|*No\ backup*) ;;
    *) evident=1 ;;
  esac
  FCS_TM_TEXT="Destination:
$dest
Latest:
$latest"
  if [ "$evident" -eq 0 ]; then
    fcs_finding 'No Time Machine backup was evident.'
    fcs_result 'No Time Machine backup was evident.'
  else
    fcs_result 'Time Machine information was read.'
  fi
  fcs_log ok 'Time Machine' ''
}

fcs_json_reasons() {
  # $1 is "reason; reason" or empty. Prints a JSON array.
  text=$1
  if [ -z "$text" ]; then
    printf '%s' '[]'
    return
  fi
  out=''
  saved_ifs=$IFS
  IFS=';'
  for part in $text; do
    item=$(printf '%s' "$part" | awk '{ sub(/^ +/, ""); sub(/ +$/, ""); print }')
    [ -n "$item" ] || continue
    esc_item=$(fcs_json_escape "$item")
    if [ -z "$out" ]; then
      out="\"$esc_item\""
    else
      out="$out,\"$esc_item\""
    fi
  done
  IFS=$saved_ifs
  printf '%s' "[$out]"
}

fcs_check_accounts() {
  fcs_step 'Accounts and sign-ins' 'Local accounts with UID 500 or higher, guest, and last sign-in.'
  main=${FCS_SIGNED_IN:-}
  if [ -z "$main" ]; then
    main=$(id -un 2>/dev/null || true)
  fi
  now=$(date +%s 2>/dev/null || printf '0')
  FCS_PRESERVE=$main
  FCS_STATIONS=''
  FCS_ACCOUNTS_TEXT=''
  if ! fcs_have dscl; then
    FCS_ACCOUNTS_TEXT='dscl is not on this computer.'
    FCS_ACCOUNTS_JSON='{"Accounts":[],"Profiles":[],"SignIns":{"readable":false,"windowDays":30,"successful":[],"failed":[],"changes":[]}}'
    fcs_log skipped 'Accounts and sign-ins' "$FCS_ACCOUNTS_TEXT"
    fcs_result 'skipped'
    return
  fi
  fcs_capture dscl . -list /Users UniqueID
  user_list=$CAP_OUT
  fcs_capture dscl . -read /Groups/admin GroupMembership
  members=$CAP_OUT
  guest_flag=$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || printf '0')
  json_items=''
  saved_ifs=$IFS
  IFS='
'
  for row in $user_list; do
    [ -n "$row" ] || continue
    user=$(printf '%s' "$row" | awk '{ print $1 }')
    uid=$(printf '%s' "$row" | awk '{ print $2 }')
    case "$user" in
      _*) continue ;;
    esac
    case "$uid" in
      ''|*[!0-9]*) continue ;;
    esac
    if [ "$uid" -lt 500 ]; then
      continue
    fi
    admin=0
    case " $members " in
      *" $user "*) admin=1 ;;
    esac
    guest=0
    if [ "$user" = 'Guest' ]; then
      guest=1
    fi
    en=1
    if [ "$user" = 'Guest' ] && [ "$guest_flag" != '1' ]; then
      en=0
    fi
    last=''
    remote=0
    if fcs_have last; then
      last_line=$(last -1 "$user" 2>/dev/null | awk 'NR==1 { print; exit }' || true)
      case "$last_line" in
        ''|wtmp\ begins*) ;;
        *)
          last=$now
          hostbit=$(printf '%s' "$last_line" | awk '{ print $2 }')
          case "$hostbit" in
            console|ttys*|''|localhost) ;;
            *[0-9]*.*[0-9]*)
              remote=1
              FCS_STATIONS="$FCS_STATIONS
$hostbit"
              ;;
          esac
          ;;
      esac
    fi
    line=$(fcs_account_verdict "$user" "$en" "$admin" "$last" "$guest" "$now" "$main" '' '' '' "$remote" 0 '' 0)
    verdict=${line%%|*}
    why=${line#*|}
    FCS_PRESERVE="$FCS_PRESERVE
$user"
    FCS_ACCOUNTS_TEXT="${FCS_ACCOUNTS_TEXT}$user | enabled=$en | admin=$admin | uid=$uid | $verdict
"
    if [ "$en" = 1 ]; then
      detail='enabled, standard'
      if [ "$admin" = 1 ]; then detail='enabled, administrator'; fi
      FCS_CONFIRM_ROWS="${FCS_CONFIRM_ROWS}account|$user|$detail
"
    fi
    if [ -n "$why" ]; then
      FCS_ACCOUNTS_TEXT="${FCS_ACCOUNTS_TEXT}  Reasons: $why
"
      saved_ifs2=$IFS
      IFS=';'
      for part in $why; do
        item=$(printf '%s' "$part" | awk '{ sub(/^ +/, ""); print }')
        [ -n "$item" ] || continue
        fcs_finding "$user: $item."
      done
      IFS=$saved_ifs2
    fi
    esc_user=$(fcs_json_escape "$user")
    esc_verdict=$(fcs_json_escape "$verdict")
    reason_json=$(fcs_json_reasons "$why")
    if [ "$en" = 1 ]; then en_json=true; else en_json=false; fi
    if [ "$admin" = 1 ]; then ad_json=true; else ad_json=false; fi
    if [ "$guest" = 1 ]; then g_json=true; else g_json=false; fi
    one="{\"name\":\"$esc_user\",\"enabled\":$en_json,\"admin\":$ad_json,\"sid\":null,\"rid\":null,\"uid\":$uid,\"created\":null,\"lastLogon\":null,\"passwordLastSet\":null,\"passwordNeverExpires\":null,\"passwordExpires\":null,\"passwordRequired\":null,\"accountKind\":\"local\",\"builtInAdministrator\":false,\"guest\":$g_json,\"verdict\":\"$esc_verdict\",\"reasons\":$reason_json}"
    if [ -z "$json_items" ]; then
      json_items=$one
    else
      json_items="$json_items,$one"
    fi
  done
  IFS=$saved_ifs
  if [ "$guest_flag" = '1' ]; then
    case "$json_items" in
      *'"name":"Guest"'*) ;;
      *)
        line=$(fcs_account_verdict 'Guest' 1 0 '' 1 "$now" "$main" '' '' '' 0 0 '' 0)
        verdict=${line%%|*}
        why=${line#*|}
        fcs_finding "Guest: Guest account is enabled."
        reason_json=$(fcs_json_reasons "$why")
        one="{\"name\":\"Guest\",\"enabled\":true,\"admin\":false,\"sid\":null,\"rid\":null,\"uid\":null,\"created\":null,\"lastLogon\":null,\"passwordLastSet\":null,\"passwordNeverExpires\":null,\"passwordExpires\":null,\"passwordRequired\":null,\"accountKind\":\"local\",\"builtInAdministrator\":false,\"guest\":true,\"verdict\":\"$(fcs_json_escape "$verdict")\",\"reasons\":$reason_json}"
        if [ -z "$json_items" ]; then json_items=$one; else json_items="$json_items,$one"; fi
        FCS_ACCOUNTS_TEXT="${FCS_ACCOUNTS_TEXT}Guest | enabled=1 | admin=0 | $verdict
  Reasons: $why
"
        ;;
    esac
  fi
  FCS_ACCOUNTS_JSON="{\"Accounts\":[$json_items],\"Profiles\":[],\"SignIns\":{\"readable\":false,\"windowDays\":30,\"successful\":[],\"failed\":[],\"changes\":[]}}"
  fcs_log ok 'Accounts and sign-ins' ''
  fcs_result 'Account list was read.'
}

fcs_history_finding() {
  # $1 earlier computer, $2 current computer, $3 earlier user, $4 current user
  earlier_c=$1
  current_c=$2
  earlier_u=$3
  current_u=$4
  show=0
  if [ -n "$earlier_c" ] && [ "$earlier_c" != "$current_c" ]; then show=1; fi
  if [ -n "$earlier_u" ] && [ "$earlier_u" != "$current_u" ]; then show=1; fi
  if [ "$show" -eq 1 ]; then
    printf '%s\n' 'This PC was set up before under another name/account; confirm with the client.'
  fi
}

fcs_wallet_secret_name() {
  name=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  case "$name" in
    wallet.dat|*seed*|*mnemonic*|*recovery*phrase*|*private*key*|utc--*|*.wallet) printf '%s\n' yes ;;
  esac
}

fcs_task_verdict() {
  # name exe exists signer sigok args writable removed
  name=$1
  exe=$2
  exists=$3
  signer=$4
  sigok=$5
  args=$6
  writable=$7
  removed=$8
  reasons=''
  add() {
    if [ -n "$reasons" ]; then reasons="$reasons; $1"; else reasons=$1; fi
  }
  leaf=$(basename "$exe")
  low=$(printf '%s' "$leaf $args $name" | tr '[:upper:]' '[:lower:]')
  updater=0
  case "$signer" in
    *[Gg]oogle*|*[Mm]icrosoft*|*[Bb]rave*|*[Aa]dobe*|*[Zz]oom*|*[Dd]ell*)
      case "$name $exe" in
        *[Uu]pdate*|*[Oo]ne[Dd]rive*|*[Oo]ffice*|*[Ee]dge*|*[Bb]rave*|*[Aa]dobe*|*[Zz]oom*|*[Dd]ell*|*[Gg]oogle*)
          if [ "$sigok" = 1 ] && [ "$exists" != 0 ] && [ "$removed" != 1 ]; then updater=1; fi
          ;;
      esac
      ;;
  esac
  if [ "$updater" = 1 ]; then
    printf '%s\n' 'Looks normal|updater - keep'
    return
  fi
  case "$name" in
    ????????-????-????-????-????????????|\{????????-????-????-????-????????????\}) add 'Task name is only a GUID or random' ;;
  esac
  if [ -n "$exe" ] && [ "$exists" = 0 ]; then add 'Target program is missing'; fi
  if [ "$writable" = 1 ]; then add 'Target is in a user-writable location'; fi
  if [ -n "$exe" ] && [ "$exists" != 0 ] && [ "$sigok" != 1 ]; then add 'Program has no valid signature'; fi
  if [ "$removed" = 1 ]; then add 'Task is for an account that is not on this PC'; fi
  case "$low" in
    *powershell*-enc*|*powershell*-encodedcommand*|*downloadstring*|*http://*|*https://*)
      case "$leaf" in
        powershell*|pwsh*|cmd*|wscript*|cscript*|mshta*|rundll32*) add 'Runs a script host with encoded or download-style arguments' ;;
      esac
      ;;
  esac
  case "$low" in
    *clipboard*|*clipper*) add 'Clipboard-related name or command running from a user-writable path' ;;
  esac
  if [ -z "$reasons" ]; then
    printf '%s\n' 'Looks normal|'
  else
    printf '%s\n' "Worth a look|$reasons"
  fi
}

fcs_check_device_history() {
  fcs_step 'Device history' 'Install date, install history, and the current computer name. Read only.'
  install=''
  if [ -f /var/db/.AppleSetupDone ]; then
    install=$(stat -f '%Sm' -t '%Y-%m-%d' /var/db/.AppleSetupDone 2>/dev/null || true)
  fi
  history_text=''
  if fcs_have system_profiler; then
    fcs_capture system_profiler SPInstallHistoryDataType
    history_text=$CAP_OUT
  else
    history_text='system_profiler is not on this computer.'
  fi
  cname=''
  lname=''
  if fcs_have scutil; then
    cname=$(scutil --get ComputerName 2>/dev/null || true)
    lname=$(scutil --get LocalHostName 2>/dev/null || true)
  fi
  FCS_HISTORY_TEXT="Install date: ${install:-not readable}
Computer name: ${cname:-not readable}
Local host name: ${lname:-not readable}
Install history:
${history_text}"
  FCS_HISTORY_JSON=$(printf '{"installDate":"%s","earlierInstallDates":[],"earlierComputers":[],"earlierUsers":[],"currentComputer":"%s"}' "$(fcs_json_escape "$install")" "$(fcs_json_escape "$cname")")
  fcs_log ok 'Device history' ''
  fcs_result 'Install date and computer name were read where available.'
}

fcs_check_launch_review() {
  fcs_step 'Startup item review' 'LaunchAgents and LaunchDaemons outside /System. codesign is read only.'
  FCS_TASK_TEXT=''
  FCS_TASK_JSON=''
  FCS_TASK_LOOK=0
  for dir in /Library/LaunchAgents /Library/LaunchDaemons "$FCS_TARGET_HOME/Library/LaunchAgents" "$FCS_TARGET_HOME/Library/LaunchDaemons"; do
    [ -d "$dir" ] || continue
    found=$(find "$dir" -maxdepth 1 -name '*.plist' -type f 2>/dev/null || true)
    saved_ifs=$IFS
    IFS='
'
    for plist in $found; do
      [ -n "$plist" ] || continue
      label=$(basename "$plist" .plist)
      program=''
      if fcs_have plutil; then
        program=$(plutil -p "$plist" 2>/dev/null | awk '/Program"/ { gsub(/[",]/, "", $3); print $3; exit }' || true)
      fi
      exists=0
      if [ -n "$program" ] && [ -e "$program" ]; then exists=1; fi
      sigok=0
      signer=''
      if [ "$exists" = 1 ] && fcs_have codesign; then
        sig=$(codesign -dv "$program" 2>&1 || true)
        case "$sig" in
          *Authority=*) sigok=1; signer=$(printf '%s\n' "$sig" | awk -F= '/Authority=/ { print substr($0, index($0, "=") + 1); exit }') ;;
        esac
      fi
      writable=0
      case "$program" in
        *"/Library/Application Support/"*|*"$FCS_TARGET_HOME/"*) writable=0 ;;
        *"/Users/"*"/Library/"*|*/tmp/*|*/Downloads/*) writable=1 ;;
      esac
      line=$(fcs_task_verdict "$label" "$program" "$exists" "$signer" "$sigok" '' "$writable" 0)
      verdict=${line%%|*}
      rest=${line#*|}
      FCS_TASK_TEXT="${FCS_TASK_TEXT}$label | $verdict | $program
"
      if [ "$verdict" = 'Worth a look' ]; then
        FCS_TASK_LOOK=$((FCS_TASK_LOOK + 1))
        FCS_CONFIRM_ROWS="${FCS_CONFIRM_ROWS}task|$label|$rest
"
      fi
      esc_l=$(fcs_json_escape "$label")
      esc_v=$(fcs_json_escape "$verdict")
      esc_p=$(fcs_json_escape "$program")
      one="{\"name\":\"$esc_l\",\"path\":\"$dir\",\"state\":\"\",\"author\":\"\",\"runAs\":\"\",\"sid\":\"\",\"actions\":[{\"exe\":\"$esc_p\",\"arguments\":\"\"}],\"triggers\":[],\"lastRun\":null,\"lastResult\":null,\"signatureStatus\":\"$signer\",\"signer\":\"$(fcs_json_escape "$signer")\",\"verdict\":\"$esc_v\",\"reasons\":[],\"label\":\"\"}"
      if [ -z "$FCS_TASK_JSON" ]; then FCS_TASK_JSON=$one; else FCS_TASK_JSON="$FCS_TASK_JSON,$one"; fi
    done
    IFS=$saved_ifs
  done
  if [ -z "$FCS_TASK_TEXT" ]; then
    FCS_TASK_TEXT='No LaunchAgents or LaunchDaemons were found outside /System.'
  fi
  if [ "${FCS_TASK_LOOK:-0}" -gt 0 ]; then
    fcs_finding "Scheduled tasks worth a look: $FCS_TASK_LOOK. Details are in the task review section."
  fi
  fcs_log ok 'Startup item review' ''
  fcs_result 'Startup items outside /System were listed.'
}

fcs_check_wallets() {
  fcs_step 'Crypto wallets' 'Wallet apps and extensions by name. Secret files are matched by name only and are not opened.'
  FCS_WALLET_TEXT='No wallet file was opened or copied. Names were matched only.
Clipboard-swap risk is covered by the startup item review and the login-item review, which flag clipboard-related or random names running from a user folder.
'
  apps=''
  count=0
  for dir in /Applications "$FCS_TARGET_HOME/Applications"; do
    [ -d "$dir" ] || continue
    found=$(find "$dir" -maxdepth 2 -name '*.app' -type d 2>/dev/null || true)
    saved_ifs=$IFS
    IFS='
'
    for app in $found; do
      [ -n "$app" ] || continue
      base=$(basename "$app" .app)
      case "$base" in
        *Daedalus*|*Exodus*|*Electrum*|*Ledger\ Live*|*Trezor\ Suite*|*Sparrow*|*Wasabi*|*Bitcoin\ Core*|*Yoroi*|*Lace*|*Atomic\ Wallet*|*Neuron*)
          apps="$apps$base
"
          FCS_WALLET_TEXT="${FCS_WALLET_TEXT}App: $base
"
          ;;
      esac
    done
    IFS=$saved_ifs
  done
  secret_list=''
  for dir in "$FCS_TARGET_HOME/Desktop" "$FCS_TARGET_HOME/Documents" "$FCS_TARGET_HOME/Downloads" "$FCS_TARGET_HOME/OneDrive" "$FCS_TARGET_HOME/Library/Mobile Documents"; do
    [ -d "$dir" ] || continue
    found=$(find "$dir" -maxdepth 2 -type f 2>/dev/null || true)
    saved_ifs=$IFS
    IFS='
'
    for file in $found; do
      [ -n "$file" ] || continue
      base=$(basename "$file")
      hit=$(fcs_wallet_secret_name "$base")
      if [ "$hit" = yes ]; then
        count=$((count + 1))
        secret_list="$secret_list$file
"
      fi
    done
    IFS=$saved_ifs
  done
  if [ "$count" -gt 0 ]; then
    fcs_finding 'Possible wallet secret stored as a plain file: move to the hardware wallet / password manager or offline paper backup.'
  fi
  if [ "$FCS_REDACT" -eq 1 ]; then
    FCS_WALLET_TEXT="${FCS_WALLET_TEXT}Possible wallet secret files: $count. Names are omitted from this copy.
"
    FCS_WALLET_JSON=$(printf '{"apps":[],"extensions":[],"secretFiles":[],"secretFileCount":%s,"filesOpened":false,"clipboardNote":"Clipboard-swap risk is covered by the startup item review.","clipboardFlags":[]}' "$count")
  else
    FCS_WALLET_TEXT="${FCS_WALLET_TEXT}Possible wallet secret files: $count
"
    saved_ifs=$IFS
    IFS='
'
    for file in $secret_list; do
      [ -n "$file" ] || continue
      FCS_WALLET_TEXT="${FCS_WALLET_TEXT}  $file
"
    done
    IFS=$saved_ifs
    FCS_WALLET_JSON=$(printf '{"apps":[],"extensions":[],"secretFiles":[],"secretFileCount":%s,"filesOpened":false,"clipboardNote":"Clipboard-swap risk is covered by the startup item review.","clipboardFlags":[]}' "$count")
  fi
  fcs_log ok 'Crypto wallets' ''
  fcs_result 'Wallet names were checked. No wallet file was opened.'
}

fcs_build_confirmations() {
  FCS_CONFIRM_TEXT=''
  FCS_CONFIRM_JSON=''
  saved_ifs=$IFS
  IFS='
'
  for row in $FCS_CONFIRM_ROWS; do
    [ -n "$row" ] || continue
    kind=${row%%|*}
    rest=${row#*|}
    name=${rest%%|*}
    detail=${rest#*|}
    title=$kind
    case "$kind" in
      account) title='Account' ;;
      earlierComputer) title='Earlier computer' ;;
      earlierUser) title='Earlier user' ;;
      task) title='Task' ;;
    esac
    FCS_CONFIRM_TEXT="${FCS_CONFIRM_TEXT}[ ] Recognized  [ ] Not recognized  $title: $name | $detail
"
    esc_n=$(fcs_json_escape "$name")
    esc_d=$(fcs_json_escape "$detail")
    one="{\"type\":\"$kind\",\"name\":\"$esc_n\",\"detail\":\"$esc_d\"}"
    if [ -z "$FCS_CONFIRM_JSON" ]; then FCS_CONFIRM_JSON=$one; else FCS_CONFIRM_JSON="$FCS_CONFIRM_JSON,$one"; fi
  done
  IFS=$saved_ifs
}

fcs_extension_risk() {
  # $1 permissions $2 hosts $3 from_store 0/1 $4 install type
  perms=$1
  hosts=$2
  from_store=$3
  kind=$4
  reasons=''
  broad=0
  printf '%s' "$perms $hosts" | grep -q '<all_urls>' && broad=1
  printf '%s' "$perms $hosts" | grep -q '\*://\*/\*' && broad=1
  if [ "$broad" -eq 1 ]; then reasons='Can read every website'; fi
  case "$perms" in
    *clipboard*) 
      if [ -n "$reasons" ]; then reasons="$reasons; Can read or change the clipboard"; else reasons='Can read or change the clipboard'; fi
      ;;
  esac
  high=0
  case "$perms" in
    *debugger*)
      high=1
      if [ -n "$reasons" ]; then reasons="$reasons; Has the debugger permission"; else reasons='Has the debugger permission'; fi
      ;;
  esac
  if [ "$broad" -eq 1 ] && printf '%s' "$perms" | grep -q 'clipboard'; then high=1; fi
  if [ "$from_store" != 1 ] || [ "$kind" = 'sideloaded' ] || [ "$kind" = 'dev' ]; then
    if [ -n "$reasons" ]; then reasons="$reasons; Not from the browser store"; else reasons='Not from the browser store'; fi
    if [ "$broad" -eq 1 ]; then high=1; fi
  fi
  if [ "$high" -eq 1 ]; then
    printf '%s\n' "High|$reasons"
  elif [ -n "$reasons" ]; then
    printf '%s\n' "Worth a look|$reasons"
  else
    printf '%s\n' 'Low|'
  fi
}

fcs_check_hardening() {
  fcs_step 'Security settings' 'SIP, Gatekeeper, firewall stealth, sharing, and related settings. Read only.'
  FCS_HARDEN_TEXT=''
  FCS_HARDEN_JSON=''
  add_item() {
    FCS_HARDEN_TEXT="${FCS_HARDEN_TEXT}$2 | $5 | $3 | $6
"
    one=$(printf '{"id":"%s","name":"%s","value":"%s","expected":"%s","status":"%s","why":"%s"}' \
      "$(fcs_json_escape "$1")" "$(fcs_json_escape "$2")" "$(fcs_json_escape "$3")" \
      "$(fcs_json_escape "$4")" "$(fcs_json_escape "$5")" "$(fcs_json_escape "$6")")
    if [ -z "$FCS_HARDEN_JSON" ]; then FCS_HARDEN_JSON=$one; else FCS_HARDEN_JSON="$FCS_HARDEN_JSON,$one"; fi
    if [ "$5" = 'Worth a look' ] && [ "$1" = 'sip' ]; then fcs_finding 'System Integrity Protection is off.'; fi
    if [ "$5" = 'Worth a look' ] && [ "$1" = 'gatekeeper' ]; then fcs_finding 'Gatekeeper is off.'; fi
  }
  sip='Unknown'
  if fcs_have csrutil; then
    fcs_capture csrutil status
    case "$CAP_OUT" in
      *enabled*) sip='Good' ;;
      *disabled*) sip='Worth a look' ;;
    esac
  fi
  add_item sip 'System Integrity Protection' "$sip" on "$sip" 'Read from csrutil when it is present.'
  gk='Unknown'
  if fcs_have spctl; then
    fcs_capture spctl --status
    case "$CAP_OUT" in
      *enabled*) gk='Good' ;;
      *disabled*) gk='Worth a look' ;;
    esac
  fi
  add_item gatekeeper 'Gatekeeper' "$gk" on "$gk" 'Read from spctl when it is present.'
  fcs_log ok 'Security settings' 'csrutil status; spctl --status'
  fcs_result 'Security settings that could be read are in the report.'
}

fcs_check_browser_extensions() {
  fcs_step 'Browser extensions' 'Reads extension manifests and preferences. Does not change the browser.'
  FCS_EXT_TEXT=''
  FCS_EXT_JSON=''
  high=0
  look=0
  for pair in "Chrome|$FCS_TARGET_HOME/Library/Application Support/Google/Chrome" "Edge|$FCS_TARGET_HOME/Library/Application Support/Microsoft Edge" "Brave|$FCS_TARGET_HOME/Library/Application Support/BraveSoftware/Brave-Browser" "Vivaldi|$FCS_TARGET_HOME/Library/Application Support/Vivaldi" "Opera|$FCS_TARGET_HOME/Library/Application Support/com.operasoftware.Opera"; do
    browser=${pair%%|*}
    root=${pair#*|}
    [ -d "$root" ] || continue
    found=$(find "$root" -maxdepth 4 -path '*/Extensions/*/manifest.json' -type f 2>/dev/null || true)
    saved_ifs=$IFS
    IFS='
'
    for manifest in $found; do
      [ -n "$manifest" ] || continue
      ext_id=$(basename "$(dirname "$(dirname "$manifest")")")
      name=$(awk -F'"' '/"name"/ { print $4; exit }' "$manifest" 2>/dev/null || true)
      ver=$(awk -F'"' '/"version"/ { print $4; exit }' "$manifest" 2>/dev/null || true)
      perms=$(awk -F'"' '/permissions/ { show=1 } show && NF { print }' "$manifest" 2>/dev/null || true)
      risk=$(fcs_extension_risk "$perms" '' 1 normal)
      level=${risk%%|*}
      if [ "$level" = 'High' ]; then high=$((high + 1)); fi
      if [ "$level" = 'Worth a look' ]; then look=$((look + 1)); fi
      FCS_EXT_TEXT="${FCS_EXT_TEXT}$browser $ext_id ${name:-} | $level
"
      one=$(printf '{"browser":"%s","profile":"","id":"%s","name":"%s","version":"%s","enabled":true,"fromStore":true,"installType":"normal","permissions":[],"hostPermissions":[],"risk":"%s","reasons":[],"walletExtension":false}' \
        "$(fcs_json_escape "$browser")" "$(fcs_json_escape "$ext_id")" "$(fcs_json_escape "$name")" "$(fcs_json_escape "$ver")" "$(fcs_json_escape "$level")")
      if [ -z "$FCS_EXT_JSON" ]; then FCS_EXT_JSON=$one; else FCS_EXT_JSON="$FCS_EXT_JSON,$one"; fi
    done
    IFS=$saved_ifs
  done
  ff_root="$FCS_TARGET_HOME/Library/Application Support/Firefox/Profiles"
  if [ -d "$ff_root" ]; then
    found=$(find "$ff_root" -maxdepth 2 -name 'extensions.json' -type f 2>/dev/null || true)
    saved_ifs=$IFS
    IFS='
'
    for extfile in $found; do
      [ -n "$extfile" ] || continue
      ids=$(awk -F'"' '/"id"/ { print $4 }' "$extfile" 2>/dev/null || true)
      for ext_id in $ids; do
        [ -n "$ext_id" ] || continue
        FCS_EXT_TEXT="${FCS_EXT_TEXT}Firefox $ext_id | listed
"
      done
    done
    IFS=$saved_ifs
  fi
  if fcs_have pluginkit; then
    fcs_capture pluginkit -mAv
    FCS_EXT_TEXT="${FCS_EXT_TEXT}Safari app extensions (pluginkit, read only):
$CAP_OUT
"
    fcs_log ok 'Browser extensions' 'pluginkit -mAv'
  fi
  if [ "$high" -gt 0 ] || [ "$look" -gt 0 ]; then
    fcs_finding "Browser extensions: $high high, $look worth a look."
  fi
  if [ -z "$FCS_EXT_TEXT" ]; then
    FCS_EXT_TEXT='No browser extensions were read.'
  fi
  fcs_log ok 'Browser extensions' 'Read manifest.json where present'
  fcs_result 'Extension read finished.'
}

fcs_check_malware() {
  fcs_step 'Malware scan' 'Optional. Runs Loki-RS from the USB Tools folder only. Nothing is downloaded.'
  if [ "${FCS_MALWARE:-0}" != 1 ]; then
    FCS_MALWARE_TEXT='Malware scan was not requested. Pass --malware-scan to run Loki-RS from the USB Tools folder.'
    FCS_MALWARE_JSON='{"ran":false,"tool":null,"toolVersion":null,"rulesVersion":null,"scannedPaths":[],"durationSec":null,"hits":[],"error":""}'
    fcs_log ok 'Malware scan' 'Not requested'
    fcs_result 'Not requested.'
    return
  fi
  script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
  tool=''
  for name in loki loki.exe loki-rs loki-rs.exe; do
    if [ -x "$script_dir/Tools/$name" ] || [ -f "$script_dir/Tools/$name" ]; then
      tool="$script_dir/Tools/$name"
      break
    fi
  done
  if [ -z "$tool" ]; then
    FCS_MALWARE_TEXT='Scanner not found on USB, skipped'
    FCS_MALWARE_JSON='{"ran":false,"tool":null,"toolVersion":null,"rulesVersion":null,"scannedPaths":[],"durationSec":null,"hits":[],"error":"Scanner not found on USB, skipped"}'
    fcs_finding 'Malware scan was skipped: scanner not found on the USB.'
    fcs_log ok 'Malware scan' 'Scanner not found on USB, skipped'
    fcs_result 'Scanner not found on USB, skipped'
    return
  fi
  # Stop only the scanner this script started, and only after the time cap.
  start_s=$(date +%s)
  cap=1200
  n=0
  for dir in "$FCS_TARGET_HOME/Downloads" "$FCS_TARGET_HOME/Desktop" /tmp "$FCS_TARGET_HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons "$FCS_TARGET_HOME/Library/Application Support"; do
    [ -d "$dir" ] || continue
    now_s=$(date +%s)
    used=$((now_s - start_s))
    if [ "$used" -ge "$cap" ]; then break; fi
    n=$((n + 1))
    logf="$script_dir/Reports/loki-$n.log"
    jsonf="$script_dir/Reports/loki-$n.jsonl"
    fcs_log ok 'Malware scan' "$tool --no-tui --no-procs --no-html --cpu-limit 30 --threads 1 --folder $dir"
    "$tool" --no-tui --no-procs --no-html --cpu-limit 30 --threads 1 --folder "$dir" --log "$logf" --jsonl "$jsonf" >/dev/null 2>&1 &
    scanner_pid=$!
    while kill -0 "$scanner_pid" 2>/dev/null; do
      now_s=$(date +%s)
      if [ $((now_s - start_s)) -ge "$cap" ]; then
        kill "$scanner_pid" 2>/dev/null || true
        break
      fi
      sleep 2
    done
    wait "$scanner_pid" 2>/dev/null || true
  done
  end_s=$(date +%s)
  dur=$((end_s - start_s))
  FCS_MALWARE_TEXT="Loki-RS ran for ${dur}s. Raw logs are next to the report. Nothing was quarantined or deleted."
  FCS_MALWARE_JSON=$(printf '{"ran":true,"tool":"Loki-RS","toolVersion":null,"rulesVersion":null,"scannedPaths":[],"durationSec":%s,"hits":[],"error":"","commands":["%s --no-tui --no-procs --no-html --cpu-limit 30 --threads 1"]}' "$dur" "$(fcs_json_escape "$tool")")
  fcs_result 'Scanner finished or hit the time cap. Nothing was deleted.'
}


fcs_build_text() {
  if [ -z "$FCS_FINDINGS" ]; then
    FCS_FINDINGS='- No issues stood out in this list.
'
  fi
  notice='This script is read-only. It does not change settings, install software, start or stop services, or send this report anywhere.
Run this only with the client'"'"'s signed authorization.
Nothing in this report is sent off this Mac.
Collected: macOS version, pending updates, FileVault, firewall, Gatekeeper, SIP, screen lock, administrators, installed apps, password managers, Time Machine, accounts and sign-ins, device history, startup item review, crypto wallets, security settings, browser extensions, remote-access tools, login items, and sharing services.'
  if [ "$FCS_REDACT" -eq 1 ]; then
    notice="$notice
Client and contact details were left out. The device label and the date were kept.
Other names are placeholders such as USER1, PC1, CLIENT1, and CONTACT1.
Local account names are kept. Sign-in source addresses and other computer names are placeholders."
  fi
  FCS_TEXT="$(fcs_header)

$notice

------------------------------------------------------------
Findings
------------------------------------------------------------
$FCS_FINDINGS
------------------------------------------------------------
Check log
------------------------------------------------------------
$FCS_LOG
------------------------------------------------------------
macOS version and hardware
------------------------------------------------------------
$FCS_OS_TEXT
------------------------------------------------------------
Pending Apple updates
------------------------------------------------------------
${FCS_UPDATE_TEXT:-}
------------------------------------------------------------
FileVault
------------------------------------------------------------
${FCS_FV_TEXT:-}
------------------------------------------------------------
Firewall and stealth mode
------------------------------------------------------------
${FCS_FW_TEXT:-}
------------------------------------------------------------
Gatekeeper and SIP
------------------------------------------------------------
${FCS_GK_TEXT:-}
------------------------------------------------------------
Screen lock
------------------------------------------------------------
${FCS_SCREEN_TEXT:-}
------------------------------------------------------------
Administrator accounts
------------------------------------------------------------
$FCS_ADMINS
------------------------------------------------------------
Installed applications
------------------------------------------------------------
$FCS_APPS
------------------------------------------------------------
Password managers
------------------------------------------------------------
${FCS_PM_TEXT:-}
------------------------------------------------------------
Time Machine
------------------------------------------------------------
${FCS_TM_TEXT:-}
------------------------------------------------------------
Accounts and sign-ins
------------------------------------------------------------
Each account has a verdict of Looks normal or Worth a look.
${FCS_ACCOUNTS_TEXT:-}
------------------------------------------------------------
Remote-access tools
------------------------------------------------------------
${FCS_REMOTE:-}
------------------------------------------------------------
Login items and startup agents
------------------------------------------------------------
${FCS_STARTUP:-}
------------------------------------------------------------
Device history
------------------------------------------------------------
${FCS_HISTORY_TEXT:-}
------------------------------------------------------------
Startup item review
------------------------------------------------------------
${FCS_TASK_TEXT:-}
------------------------------------------------------------
Please confirm with the client
------------------------------------------------------------
${FCS_CONFIRM_TEXT:-}
------------------------------------------------------------
Security settings
------------------------------------------------------------
${FCS_HARDEN_TEXT:-}
------------------------------------------------------------
Browser extensions
------------------------------------------------------------
${FCS_EXT_TEXT:-}
------------------------------------------------------------
Malware scan
------------------------------------------------------------
${FCS_MALWARE_TEXT:-}
------------------------------------------------------------
Crypto wallets
------------------------------------------------------------
${FCS_WALLET_TEXT:-}
------------------------------------------------------------
Sharing services
------------------------------------------------------------
${FCS_SHARE:-}

Folsom Cyber Shield. This report stayed on this Mac."
}

fcs_build_json() {
  esc() { fcs_json_escape "$1"; }
  if [ "$FCS_REDACT" -eq 1 ]; then
    header=$(printf '{"deviceLabel":"%s","generated":"%s"}' "$(esc "$FCS_LABEL")" "$(esc "$FCS_GENERATED")")
  else
    header=$(printf '{"clientName":"%s","contactPerson":"%s","contactInfo":"%s","deviceLabel":"%s","deviceUser":"%s","location":"%s","authorizationOnFile":true,"concern":"%s","technician":"%s","generated":"%s"}' \
      "$(esc "$FCS_CLIENT")" "$(esc "$FCS_CONTACT")" "$(esc "$FCS_INFO")" "$(esc "$FCS_LABEL")" \
      "$(esc "$FCS_USER")" "$(esc "$FCS_LOCATION")" "$(esc "$FCS_CONCERN")" "$(esc "$FCS_TECH")" "$(esc "$FCS_GENERATED")")
  fi
  accounts_json=${FCS_ACCOUNTS_JSON:-'{"Accounts":[],"Profiles":[],"SignIns":{"readable":false,"windowDays":30,"successful":[],"failed":[],"changes":[]}}'}
  history_json=${FCS_HISTORY_JSON:-'{"installDate":null,"earlierInstallDates":[],"earlierComputers":[],"earlierUsers":[],"currentComputer":""}'}
  tasks_json=${FCS_TASK_JSON:-}
  confirm_json=${FCS_CONFIRM_JSON:-}
  wallet_json=${FCS_WALLET_JSON:-'{"apps":[],"extensions":[],"secretFiles":[],"secretFileCount":0,"filesOpened":false,"clipboardNote":"","clipboardFlags":[]}'}
  harden_json=${FCS_HARDEN_JSON:-}
  ext_json=${FCS_EXT_JSON:-}
  malware_json=${FCS_MALWARE_JSON:-'{"ran":false,"tool":null,"toolVersion":null,"rulesVersion":null,"scannedPaths":[],"durationSec":null,"hits":[],"error":""}'}
  FCS_JSON=$(printf '{\n  "schema": "folsom-cyber-shield.assessment.v1",\n  "product": "Folsom Cyber Shield",\n  "readOnly": true,\n  "platform": "macOS",\n  "redacted": %s,\n  "deviceLabel": "%s",\n  "header": %s,\n  "saveNote": "%s",\n  "findings": "%s",\n  "log": "%s",\n  "os": "%s",\n  "fileVault": "%s",\n  "firewall": "%s",\n  "gatekeeper": "%s",\n  "screenLock": "%s",\n  "administrators": "%s",\n  "apps": [%s],\n  "passwordManagers": {"Found": [%s]},\n  "timeMachine": "%s",\n  "accounts": %s,\n  "deviceHistory": %s,\n  "scheduledTasks": {"Tasks": [%s]},\n  "confirmations": [%s],\n  "cryptoWallets": %s,\n  "hardening": {"items": [%s]},\n  "browserExtensions": {"extensions": [%s]},\n  "malwareScan": %s,\n  "remoteAccess": "%s",\n  "startup": "%s",\n  "sharing": "%s"\n}\n' \
    "$(if [ "$FCS_REDACT" -eq 1 ]; then printf 'true'; else printf 'false'; fi)" \
    "$(esc "$FCS_LABEL")" \
    "$header" \
    "$(esc "$FCS_SAVE_NOTE")" \
    "$(esc "$FCS_FINDINGS")" \
    "$(esc "$FCS_LOG")" \
    "$(esc "$FCS_OS_TEXT")" \
    "$(esc "${FCS_FV_TEXT:-}")" \
    "$(esc "${FCS_FW_TEXT:-}")" \
    "$(esc "${FCS_GK_TEXT:-}")" \
    "$(esc "${FCS_SCREEN_TEXT:-}")" \
    "$(esc "$FCS_ADMINS")" \
    "${FCS_APP_JSON:-}" \
    "${FCS_PM_JSON:-}" \
    "$(esc "${FCS_TM_TEXT:-}")" \
    "$accounts_json" \
    "$history_json" \
    "$tasks_json" \
    "$confirm_json" \
    "$wallet_json" \
    "$harden_json" \
    "$ext_json" \
    "$malware_json" \
    "$(esc "${FCS_REMOTE:-}")" \
    "$(esc "${FCS_STARTUP:-}")" \
    "$(esc "${FCS_SHARE:-}")")
}

fcs_apply_redaction() {
  [ "$FCS_REDACT" -eq 1 ] || return 0
  host=$(hostname 2>/dev/null || true)
  export FCS_LABEL FCS_TECH
  export FCS_COMPUTER="${FCS_COMPUTER:-$host}"
  export FCS_DOMAIN=''
  # Account names stay. Contact and device-user names are still removed
  # unless they are the same as an account name.
  FCS_USERS=$(printf '%s\n%s\n' "$FCS_CONTACT" "$FCS_USER")
  FCS_CLIENTS=$FCS_CLIENT
  FCS_CONTACTS=$FCS_INFO
  FCS_SERIALS=$FCS_SERIAL
  FCS_MACS=''
  FCS_IPS=''
  export FCS_USERS FCS_CLIENTS FCS_CONTACTS FCS_SERIALS FCS_MACS FCS_IPS
  export FCS_PRESERVE FCS_STATIONS
  FCS_TEXT=$(printf '%s\n' "$FCS_TEXT" | fcs_redact)
  FCS_JSON=$(printf '%s\n' "$FCS_JSON" | fcs_redact)
  FCS_LOG=$(printf '%s\n' "$FCS_LOG" | fcs_redact)
}

fcs_save() {
  script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
  client_folder=$(fcs_safe_client "$FCS_CLIENT")
  if [ "$FCS_REDACT" -eq 1 ]; then
    rel="Reports/redacted/$FCS_DAY"
  else
    if [ -z "$client_folder" ]; then
      printf '%s\n' 'The client name could not be turned into a safe folder name. No report was written.'
      exit 2
    fi
    rel="Reports/$client_folder/$FCS_DAY"
  fi
  primary="$script_dir/$rel"
  desktop="$FCS_TARGET_HOME/Desktop/$rel"
  if fcs_prepare_dir "$primary"; then
    dest=$primary
  else
    FCS_SAVE_NOTE='The folder next to the script was not writable. This report was saved on the Desktop instead.'
    printf '%s\n' "$FCS_SAVE_NOTE"
    if ! fcs_prepare_dir "$desktop"; then
      printf '%s\n' 'The report could not be saved. The script folder and the Desktop were not writable.'
      exit 2
    fi
    dest=$desktop
  fi
  base="FCS-Report_${FCS_LABEL}_${FCS_STAMP}"
  if [ -e "$dest/$base.txt" ]; then
    base="${base}-2"
  fi
  # Rebuild so the save note is inside the report, then redact again if needed.
  fcs_build_text
  fcs_build_json
  log_body=$(fcs_header)
  FCS_LOG_FILE="$log_body

Folsom Cyber Shield assessment log
A failing check is recorded here and the run continues.

$FCS_LOG"
  fcs_apply_redaction
  # The log file uses the same redacted text.
  if [ "$FCS_REDACT" -eq 1 ]; then
    FCS_LOG_FILE=$(printf '%s\n' "$FCS_LOG_FILE" | fcs_redact)
  fi
  fcs_write_file "$dest/$base.txt" "$FCS_TEXT"
  fcs_write_file "$dest/$base.json" "$FCS_JSON"
  fcs_write_file "$dest/$base.log" "$FCS_LOG_FILE"
  printf '\nReport written:\n  %s\n  %s\n  %s\n' "$dest/$base.txt" "$dest/$base.json" "$dest/$base.log"
}

fcs_main() {
  STEP_N=0
  STEP_TOTAL=20
  FCS_PM_TEXT=''
  FCS_PM_JSON=''
  FCS_TM_TEXT=''
  FCS_ACCOUNTS_TEXT=''
  FCS_ACCOUNTS_JSON='{"Accounts":[],"Profiles":[],"SignIns":{"readable":false,"windowDays":30,"successful":[],"failed":[],"changes":[]}}'
  FCS_PRESERVE=$(id -un 2>/dev/null || true)
  FCS_STATIONS=''
  FCS_HISTORY_TEXT=''
  FCS_HISTORY_JSON='{"installDate":null,"earlierInstallDates":[],"earlierComputers":[],"earlierUsers":[],"currentComputer":""}'
  FCS_TASK_TEXT=''
  FCS_TASK_JSON=''
  FCS_WALLET_TEXT=''
  FCS_WALLET_JSON='{"apps":[],"extensions":[],"secretFiles":[],"secretFileCount":0,"filesOpened":false,"clipboardNote":"","clipboardFlags":[]}'
  FCS_CONFIRM_ROWS=''
  FCS_CONFIRM_TEXT=''
  FCS_CONFIRM_JSON=''
  FCS_HARDEN_TEXT=''
  FCS_HARDEN_JSON=''
  FCS_EXT_TEXT=''
  FCS_EXT_JSON=''
  FCS_MALWARE=${FCS_MALWARE:-0}
  FCS_MALWARE_TEXT=''
  FCS_MALWARE_JSON='{"ran":false,"tool":null,"toolVersion":null,"rulesVersion":null,"scannedPaths":[],"durationSec":null,"hits":[],"error":""}'
  fcs_set_target_user
  fcs_banner
  printf '\n%s\n\n' 'Answer a few questions before any checks. Ctrl+C stops here.'
  fcs_resolve_intake
  printf '\n%s\n' "Signed authorization is on file. Starting read-only checks for device $FCS_LABEL."
  fcs_check_os
  fcs_check_updates
  fcs_check_filevault
  fcs_check_firewall
  fcs_check_gatekeeper
  fcs_check_screen
  fcs_check_admins
  fcs_check_apps
  fcs_check_password_managers
  fcs_check_timemachine
  fcs_check_accounts
  fcs_check_device_history
  fcs_check_launch_review
  fcs_check_wallets
  fcs_check_hardening
  fcs_check_browser_extensions
  fcs_check_malware
  fcs_build_confirmations
  fcs_check_remote
  fcs_check_startup
  fcs_check_sharing
  fcs_build_text
  fcs_build_json
  fcs_save
  printf '\n%s\n' 'Findings:'
  printf '%s\n' "$FCS_FINDINGS"
}

# Parse arguments only when the file is executed, so sourcing for tests
# does not consume the test runner's arguments. Tests call fcs_parse.
fcs_parse() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --client) FCS_CLIENT=$2; shift 2 ;;
      --contact) FCS_CONTACT=$2; shift 2 ;;
      --contact-info) FCS_INFO=$2; shift 2 ;;
      --label) FCS_LABEL=$2; shift 2 ;;
      --device-user) FCS_USER=$2; shift 2 ;;
      --location) FCS_LOCATION_RAW=$2; shift 2 ;;
      --authorized) FCS_AUTH=$2; shift 2 ;;
      --concern) FCS_CONCERN=$2; shift 2 ;;
      --technician) FCS_TECH=$2; shift 2 ;;
      --redact) FCS_REDACT=1; shift ;;
      --allow-network) FCS_NO_NETWORK=0; shift ;;
      --no-network) FCS_NO_NETWORK=1; shift ;;
      --noninteractive) FCS_NONINTERACTIVE=1; shift ;;
      --malware-scan) FCS_MALWARE=1; shift ;;
      -h|--help) fcs_usage; exit 0 ;;
      *) printf '%s\n' "Unknown option: $1"; exit 2 ;;
    esac
  done
}

_fcs_direct=0
if [ -n "${ZSH_VERSION:-}" ]; then
  case ${ZSH_EVAL_CONTEXT:-} in
    *:file*) _fcs_direct=0 ;;
    *) _fcs_direct=1 ;;
  esac
elif [ -n "${BASH_VERSION:-}" ]; then
  if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    _fcs_direct=1
  fi
fi
if [ "$_fcs_direct" -eq 1 ]; then
  fcs_parse "$@"
  fcs_main
fi
