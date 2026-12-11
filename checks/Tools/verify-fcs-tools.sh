#!/bin/bash
# Compares files already in this folder with SHA256SUMS. Does not download.
set -u
root=$(CDPATH= cd "$(dirname "$0")" && pwd)
sums="$root/SHA256SUMS"
if [ ! -f "$sums" ]; then
  printf '%s\n' 'Tools/SHA256SUMS is missing. Copy the scanner onto the USB stick, write its SHA256 into SHA256SUMS, and run this again.'
  exit 2
fi
failed=0
while IFS= read -r line; do
  case "$line" in
    ''|\#*) continue ;;
  esac
  expect=$(printf '%s' "$line" | awk '{ print tolower($1) }')
  rel=$(printf '%s' "$line" | awk '{ $1=""; sub(/^ +/, ""); print }')
  path="$root/$rel"
  if [ ! -f "$path" ]; then
    printf '%s\n' "MISSING $rel"
    failed=1
    continue
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$path" | awk '{ print tolower($1) }')
  else
    got=$(shasum -a 256 "$path" | awk '{ print tolower($1) }')
  fi
  if [ "$got" = "$expect" ]; then
    printf '%s\n' "OK $rel"
  else
    printf '%s\n' "HASH MISMATCH $rel"
    failed=1
  fi
done < "$sums"
if [ "$failed" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'All listed tool hashes match.'
exit 0
