#!/bin/sh
#
# p256-certscan.sh: report which TLS servers have an ECDSA P-256 key in
# their certificate chain (leaf, intermediates or root).
#
# Usage:
#   p256-certscan.sh [-p256only] [tlsprobe flags] target ...
#   p256-certscan.sh [-p256only] [tlsprobe flags] -f targets.txt
#
#   -p256only  print only the lines with p256 "yes" (after the header),
#              whether the chain was verified or sent
#
# -p256only is the script's own option; it may appear anywhere in the
# arguments, and everything else goes to tlsprobe. Any tlsprobe flags and
# targets can be given. The script adds
# "-json -groups x25519" before them, because it needs only the
# certificate chain and the group probes can't be turned off: probing just
# one group keeps them to a minimum. A later -groups overrides this.
# -csv and -nochain don't work here (-nochain skips the handshake, so
# every address comes out with chain "none").
#
# Needs tlsprobe and jq. Set TLSPROBE to the tlsprobe binary if it isn't
# on PATH, e.g. TLSPROBE=./tlsprobe-linux-amd64.
#
# Output: tab-separated, one line per (target, address), in input order,
# after a header line:
#
#   target  port  address  chain  p256  p256_depths  p256_subjects  detail
#
#   chain          which chain was examined:
#                  verified  the chain verified, leaf to root
#                  sent      the chain didn't verify (detail says why), so
#                            the certificates the server sent were examined
#                  none      no handshake: name resolution, connection or
#                            handshake failure (detail says why)
#   p256           yes  a certificate in the chain has a P-256 key
#                  no   none has. For chain "sent" this means only that no
#                       certificate the server sent has one: servers
#                       usually don't send the root, so it is unknown.
#                  -    there was no chain (chain "none")
#   p256_depths    for p256 "yes", the chain positions of the P-256
#                  certificates, comma separated, 0 being the leaf (e.g.
#                  "0" or "0,1"). In a verified chain the highest position
#                  is the root. In a sent chain the positions are the order
#                  the server sent them in, usually but not always leaf
#                  first, then each issuer.
#   p256_subjects  for p256 "yes", the subjects of those certificates,
#                  separated by " | "
#   detail         for chain "sent", the verification error; for "none",
#                  the failure; empty otherwise
#
# Exit status: tlsprobe's (0 when the run completed, whatever the
# results; 2 for usage errors; 130 if interrupted), or jq's if tlsprobe
# succeeded and jq failed.
#
# To count Ed25519 keys as well, set KEYS='^(ECDSA-P256|Ed25519)$'.
#
# Filtering examples (fields: 4 chain, 5 p256):
#   every P-256 finding (as -p256only):  awk -F'\t' '$5 == "yes"'
#   verified ones only:                  awk -F'\t' '$4 == "verified" && $5 == "yes"'

KEYS=${KEYS:-'^ECDSA-P256$'}

# Take out the script's own option; pass the rest to tlsprobe in order.
only=false
for arg do
	shift
	case $arg in
	-p256only | --p256only) only=true ;;
	*) set -- "$@" "$arg" ;;
	esac
done

TLSPROBE=${TLSPROBE:-tlsprobe}

command -v jq >/dev/null 2>&1 || { echo "p256-certscan.sh: jq not found" >&2; exit 2; }

status=$(mktemp "${TMPDIR:-/tmp}/p256-certscan.XXXXXX") || exit 2
trap 'rm -f "$status"' EXIT

printf 'target\tport\taddress\tchain\tp256\tp256_depths\tp256_subjects\tdetail\n'

# POSIX sh has no pipefail, so tlsprobe's exit status goes through a file.
{ "$TLSPROBE" -json -groups x25519 "$@"; echo $? >"$status"; } |
jq -r --arg keys "$KEYS" --argjson only "$only" '
  .handshake as $h
  | (if .error then ["none", [], .error]
     elif $h == null then ["none", [], "no handshake"]
     elif $h.error then ["none", [], $h.error]
     elif ($h.verified_chain // []) != [] then ["verified", $h.verified_chain, ""]
     else ["sent", ($h.sent_chain // []), ($h.verify_error // "")] end)
    as [$chain, $certs, $detail]
  | [$certs | to_entries[] | select(.value.key | test($keys))] as $hits
  | select(($only | not) or ($hits | length) > 0)
  | [.target, .port, (.address // ""), $chain,
     (if $chain == "none" then "-" elif ($hits | length) > 0 then "yes" else "no" end),
     ($hits | map(.key | tostring) | join(",")),
     ($hits | map(.value.subject) | join(" | ")),
     $detail]
  | @tsv'
jqstatus=$?

st=$(cat "$status")
[ "${st:-1}" -ne 0 ] && exit "$st"
exit "$jqstatus"
