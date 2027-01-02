#!/usr/bin/env bash
# Copyright © 2023 OpenIM SDK. All rights reserved.
# Licensed under the GNU Affero General Public License, version 3.
#
# Runs the end-to-end encryption live harness against a real deployment whose
# E2EE endpoints, device directory and token binding are exercised as they are.
#
# The run provisions two accounts through the server API, enrolls one device per
# account on an unbound token, has each device prove its signing key to obtain a
# device bound token, and then runs the real encrypted flows:
#
#   1. Signal single chat in both directions;
#   2. MLS group chat with the sender creating the group and adding the peer
#      device;
#   3. a fresh login that must restore both recorded policies without enabling
#      encryption again.
#
# Nothing here prints a token, a proof, a key, a ciphertext or a message body:
# the harness reports only account identifiers, device identifiers, SHA-256
# digests and lengths.
#
# # Environment
#
#	E2EE_LIVE_API            http://host:port of the deployment API
#	E2EE_LIVE_WS             ws://host:port of the message gateway
#	E2EE_LIVE_TENANT         tenant of the deployment
#	E2EE_LIVE_CLIENT_BIN     compiled e2eelive test binary
#	E2EE_LIVE_WORKDIR        writable working directory of this run
#	OPENIM_SHARE_SECRET      the share secret configured on the server
#	E2EE_LIVE_STORE_KEY_FILE file holding the base64 key of the live store
#	OPENIM_ADMIN_USER        administrator account, default imAdmin
#	E2EE_LIVE_SUITE          cipher suite, default signal/pqxdh-triple-ratchet/v1
#	E2EE_LIVE_PLATFORM       platform identifier, default 1
#	E2EE_LIVE_KEYPACKAGES    key packages to publish, default 20

set -euo pipefail
umask 077

: "${E2EE_LIVE_API:?E2EE_LIVE_API is required}"
: "${E2EE_LIVE_WS:?E2EE_LIVE_WS is required}"
: "${E2EE_LIVE_TENANT:?E2EE_LIVE_TENANT is required}"
: "${E2EE_LIVE_CLIENT_BIN:?E2EE_LIVE_CLIENT_BIN is required}"
: "${E2EE_LIVE_WORKDIR:?E2EE_LIVE_WORKDIR is required}"
: "${OPENIM_SHARE_SECRET:?OPENIM_SHARE_SECRET is required}"
: "${E2EE_LIVE_STORE_KEY_FILE:?E2EE_LIVE_STORE_KEY_FILE is required}"

API="$E2EE_LIVE_API"
WS="$E2EE_LIVE_WS"
TENANT="$E2EE_LIVE_TENANT"
CLIENT="$E2EE_LIVE_CLIENT_BIN"
SUITE="${E2EE_LIVE_SUITE:-signal/pqxdh-triple-ratchet/v1}"
PLATFORM="${E2EE_LIVE_PLATFORM:-1}"
KEYPACKAGES="${E2EE_LIVE_KEYPACKAGES:-20}"
STORE_KEY="$E2EE_LIVE_STORE_KEY_FILE"
# The name the harness reports when the session really wrote into the live
# store. A session that used anything else did not exercise this gate.
LIVE_STORE_NAME="e2ee-live-aes256gcm"
ADMIN_USER="${OPENIM_ADMIN_USER:-imAdmin}"

ALICE="live_alice"
BOB="live_bob"
GROUP_NAME="e2ee-live-group"

STATE="$E2EE_LIVE_WORKDIR/state"
LOGS="$E2EE_LIVE_WORKDIR/logs"
DATA="$E2EE_LIVE_WORKDIR/data"
mkdir -p "$STATE" "$LOGS" "$DATA"

BASE_ENV=(
	"PATH=$PATH"
	"HOME=${HOME:-/root}"
	"TMPDIR=${TMPDIR:-/tmp}"
	"E2EE_LIVE_API=$API"
	"E2EE_LIVE_WS=$WS"
	"E2EE_LIVE_TENANT=$TENANT"
	"E2EE_LIVE_SUITE=$SUITE"
	"E2EE_LIVE_PLATFORM=$PLATFORM"
	"E2EE_LIVE_KEYPACKAGES=$KEYPACKAGES"
	"E2EE_LIVE_STORE_KEY_FILE=$STORE_KEY"
)

log() {
	printf 'e2ee-live: %s\n' "$*"
}

fail() {
	printf 'e2ee-live: ERROR: %s\n' "$*" >&2
	exit 1
}

# require_live_store refuses a session that did not write into the live store
# of this run, so a run that silently fell back to something else cannot pass.
require_live_store() {
	local state="$1" who="$2"
	grep -q "^LIVE ready .* storage=$LIVE_STORE_NAME " "$state" \
		|| fail "the session of $who did not use the live test store"
}

sha256_hex() {
	printf '%s' "$1" | sha256sum | awk '{ print $1 }'
}

# post_api PATH TOKEN BODY_FILE RESPONSE_FILE posts one JSON request and
# requires errCode 0. The response body is left in RESPONSE_FILE for the
# caller to read; it is never printed, because it carries tokens.
post_api() {
	local path="$1" token="$2" body="$3" resp="$4"
	local -a headers=(-H 'Content-Type: application/json' -H "operationID: $(openssl rand -hex 16)")
	if [ -n "$token" ]; then
		headers+=(-H "token: $token")
	fi
	curl --silent --show-error --max-time 60 --retry 3 --retry-delay 2 --retry-connrefused \
		-X POST "${headers[@]}" --data-binary "@$body" "$API$path" -o "$resp"
	local code msg
	code="$(jq -r '.errCode // empty' "$resp")"
	if [ "$code" != "0" ]; then
		msg="$(jq -r '.errMsg // "no error message"' "$resp")"
		printf 'e2ee-live: API %s failed: errCode=%s errMsg=%s\n' "$path" "${code:-missing}" "$msg" >&2
		return 1
	fi
}

wait_for_ready() {
	local pid="$1" logfile="$2" label="$3"
	local deadline=$((SECONDS + 120))
	while (( SECONDS < deadline )); do
		if grep -q '^LIVE ready ' "$logfile" 2>/dev/null; then
			return 0
		fi
		if ! kill -0 "$pid" 2>/dev/null; then
			printf 'e2ee-live: %s exited before it reported ready\n' "$label" >&2
			cat "$logfile" >&2 || true
			wait "$pid" 2>/dev/null || true
			return 1
		fi
		sleep 1
	done
	printf 'e2ee-live: timed out waiting for %s to report ready\n' "$label" >&2
	cat "$logfile" >&2 || true
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	return 1
}

issue_admin_token() {
	local body="$STATE/admin-token.json" resp="$STATE/admin-token-resp.json"
	jq -n --arg secret "$OPENIM_SHARE_SECRET" --arg user "$ADMIN_USER" \
		'{secret: $secret, userID: $user}' > "$body"
	post_api /auth/get_admin_token '' "$body" "$resp" || fail 'get_admin_token failed'
	ADMIN_TOKEN="$(jq -r '.data.token // empty' "$resp")"
	[ -n "$ADMIN_TOKEN" ] || fail 'the admin token is empty'
}

register_accounts() {
	local body="$STATE/register.json" resp="$STATE/register-resp.json"
	jq -n --arg alice "$ALICE" --arg bob "$BOB" \
		'{users: [{userID: $alice, nickname: $alice}, {userID: $bob, nickname: $bob}]}' > "$body"
	if ! post_api /user/user_register "$ADMIN_TOKEN" "$body" "$resp"; then
		# A rerun against the same deployment finds the accounts already
		# present. Token issuance below is what proves both accounts exist.
		log 'account registration did not succeed; continuing with token issuance'
	fi
}

issue_unbound_token() {
	local user="$1"
	local body="$STATE/${user}-unbound-token.json" resp="$STATE/${user}-unbound-token-resp.json"
	jq -n --arg user "$user" --argjson platform "$PLATFORM" \
		'{userID: $user, platformID: $platform}' > "$body"
	post_api /auth/get_user_token "$ADMIN_TOKEN" "$body" "$resp" \
		|| fail "issuing the login token of $user failed"
	local token
	token="$(jq -r '.data.token // empty' "$resp")"
	[ -n "$token" ] || fail "the login token of $user is empty"
	printf '%s' "$token" > "$STATE/${user}-unbound.token"
	chmod 600 "$STATE/${user}-unbound.token"
}

enroll_user() {
	local user="$1" token="$2"
	local data="$DATA/$user" state="$STATE/${user}-enroll.state" logfile="$LOGS/${user}-enroll.log"
	mkdir -p "$data"
	: > "$state"
	log "enrolling the device of $user on its unbound token"
	if ! env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$user" \
		E2EE_LIVE_TOKEN="$token" \
		E2EE_LIVE_DATADIR="$data" \
		E2EE_LIVE_SETUP=enroll \
		E2EE_LIVE_DEVICE_NAME="live-harness-$user" \
		E2EE_LIVE_STATE="$state" \
		E2EE_LIVE_CHALLENGE_DIR="$STATE" \
		E2EE_LIVE_WAIT_MS=1000 \
		"$CLIENT" -test.v -test.run '^TestLiveClient$' -test.timeout 180s >"$logfile" 2>&1; then
		cat "$logfile" >&2 || true
		fail "device enrollment failed for $user"
	fi
	cat "$logfile"
	if ! grep -Eq '^LIVE enroll (registered|existing) device=[^ ]+ state=TRUSTED' "$state"; then
		fail "the device of $user is not TRUSTED; this run expects the first device of a new account to be trusted at registration"
	fi
	if ! grep -q '^LIVE enroll published device=' "$state"; then
		fail "the device of $user did not publish its directory entry and key packages"
	fi
	require_live_store "$state" "$user"
}

device_of() {
	local state="$STATE/${1}-enroll.state"
	local device
	device="$(sed -n 's/^LIVE enroll .*device=\([0-9a-fA-F-]*\).*/\1/p' "$state" | head -n 1)"
	[ -n "$device" ] || fail "no device identifier was reported during enrollment of $1"
	printf '%s' "$device"
}

bind_token() {
	local user="$1" device="$2"
	local data="$DATA/$user" proof="$STATE/${user}-proof.json" logfile="$LOGS/${user}-proof.log"
	log "producing the token binding proof of $user device=$device"
	if ! env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$user" \
		E2EE_LIVE_DATADIR="$data" \
		E2EE_LIVE_BIND_DEVICE_ID="$device" \
		E2EE_LIVE_PROOF_OUT="$proof" \
		"$CLIENT" -test.v -test.run '^TestLiveDeviceProof$' -test.timeout 120s >"$logfile" 2>&1; then
		cat "$logfile" >&2 || true
		fail "the token binding proof failed for $user"
	fi
	cat "$logfile"
	[ -s "$proof" ] || fail "the token binding proof of $user is empty"
	local resp="$STATE/${user}-bound-token-resp.json"
	post_api /auth/get_user_token "$ADMIN_TOKEN" "$proof" "$resp" \
		|| fail "issuing the device bound token of $user failed"
	local token
	token="$(jq -r '.data.token // empty' "$resp")"
	[ -n "$token" ] || fail "the device bound token of $user is empty"
	printf '{}\n' > "$proof"
	printf '%s' "$token" > "$STATE/${user}-bound.token"
	chmod 600 "$STATE/${user}-bound.token"
	log "device bound token issued for $user device=$device"
}

read_token() {
	cat "$STATE/${1}-bound.token"
}

run_signal() {
	local alice_token="$1" bob_token="$2"
	local msg1='signal-msg-1' msg2='signal-msg-2'
	local reply1='signal-reply-1' reply2='signal-reply-2'
	local msg_digests reply_digests
	msg_digests="$(sha256_hex "$msg1"),$(sha256_hex "$msg2")"
	reply_digests="$(sha256_hex "$reply1"),$(sha256_hex "$reply2")"

	local bob_state="$STATE/${BOB}-signal.state" bob_log="$LOGS/${BOB}-signal.log"
	: > "$bob_state"
	log "starting the Signal receiver $BOB"
	env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$BOB" \
		E2EE_LIVE_TOKEN="$bob_token" \
		E2EE_LIVE_DATADIR="$DATA/$BOB" \
		E2EE_LIVE_SETUP=reuse \
		E2EE_LIVE_DEVICE_NAME="live-harness-$BOB" \
		E2EE_LIVE_STATE="$bob_state" \
		E2EE_LIVE_PEER="$ALICE" \
		E2EE_LIVE_SENDS='' \
		E2EE_LIVE_REPLIES="$reply1|$reply2" \
		E2EE_LIVE_EXPECT=0 \
		E2EE_LIVE_EXPECT_DIGESTS="$msg_digests" \
		E2EE_LIVE_WAIT_MS=90000 \
		E2EE_LIVE_PRE_SEND_MS=0 \
		"$CLIENT" -test.v -test.run '^TestLiveClient$' -test.timeout 600s >"$bob_log" 2>&1 &
	local bob_pid=$!
	if ! wait_for_ready "$bob_pid" "$bob_log" "$BOB Signal receiver"; then
		fail "the Signal receiver did not become ready"
	fi
	require_live_store "$bob_state" "$BOB"

	local alice_state="$STATE/${ALICE}-signal.state" alice_log="$LOGS/${ALICE}-signal.log"
	: > "$alice_state"
	log "starting the Signal sender $ALICE"
	if ! env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$ALICE" \
		E2EE_LIVE_TOKEN="$alice_token" \
		E2EE_LIVE_DATADIR="$DATA/$ALICE" \
		E2EE_LIVE_SETUP=reuse \
		E2EE_LIVE_DEVICE_NAME="live-harness-$ALICE" \
		E2EE_LIVE_STATE="$alice_state" \
		E2EE_LIVE_PEER="$BOB" \
		E2EE_LIVE_SENDS="$msg1|$msg2" \
		E2EE_LIVE_REPLIES='' \
		E2EE_LIVE_EXPECT=0 \
		E2EE_LIVE_EXPECT_DIGESTS="$reply_digests" \
		E2EE_LIVE_WAIT_MS=90000 \
		E2EE_LIVE_PRE_SEND_MS=2000 \
		"$CLIENT" -test.v -test.run '^TestLiveClient$' -test.timeout 600s >"$alice_log" 2>&1; then
		cat "$alice_log" >&2 || true
		kill "$bob_pid" 2>/dev/null || true
		wait "$bob_pid" 2>/dev/null || true
		fail 'the Signal sender failed'
	fi
	cat "$alice_log"
	require_live_store "$alice_state" "$ALICE"
	if ! wait "$bob_pid"; then
		cat "$bob_log" >&2 || true
		fail 'the Signal receiver failed'
	fi
	cat "$bob_log"
	[ "$(grep -c '^LIVE recv ' "$alice_log" || true)" -ge 2 ] || fail 'the Signal sender did not report the two replies'
	[ "$(grep -c '^LIVE recv ' "$bob_log" || true)" -ge 2 ] || fail 'the Signal receiver did not report the two messages'
	log 'Signal single chat passed'
}

run_group() {
	local alice_token="$1" bob_token="$2" bob_device="$3"
	local msg1='group-msg-1' msg2='group-msg-2'
	local msg_digests
	msg_digests="$(sha256_hex "$msg1"),$(sha256_hex "$msg2")"

	local body="$STATE/group-create.json" resp="$STATE/group-create-resp.json"
	jq -n --arg owner "$ALICE" --arg member "$BOB" --arg name "$GROUP_NAME" \
		'{ownerUserID: $owner, memberUserIDs: [$member], groupInfo: {groupName: $name, groupType: 2, needVerification: 0, lookMemberInfo: 1, applyMemberFriend: 0}}' > "$body"
	post_api /group/create_group "$alice_token" "$body" "$resp" || fail 'creating the group failed'
	local group_id
	group_id="$(jq -r '.data.groupInfo.groupID // empty' "$resp")"
	[ -n "$group_id" ] || fail 'the group creation response names no group id'
	log "created group $group_id"

	local bob_state="$STATE/${BOB}-group.state" bob_log="$LOGS/${BOB}-group.log"
	: > "$bob_state"
	log "starting the MLS group receiver $BOB"
	env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$BOB" \
		E2EE_LIVE_TOKEN="$bob_token" \
		E2EE_LIVE_DATADIR="$DATA/$BOB" \
		E2EE_LIVE_SETUP=reuse \
		E2EE_LIVE_DEVICE_NAME="live-harness-$BOB" \
		E2EE_LIVE_STATE="$bob_state" \
		E2EE_LIVE_PEER="$ALICE" \
		E2EE_LIVE_EXPECT=0 \
		E2EE_LIVE_EXPECT_DIGESTS="$msg_digests" \
		E2EE_LIVE_WAIT_MS=120000 \
		E2EE_LIVE_GROUP_ID="$group_id" \
		E2EE_LIVE_GROUP_CREATE=false \
		E2EE_LIVE_GROUP_ADD='' \
		E2EE_LIVE_GROUP_REMOVE='' \
		E2EE_LIVE_GROUP_SESSION_TYPE=3 \
		"$CLIENT" -test.v -test.run '^TestLiveGroupClient$' -test.timeout 600s >"$bob_log" 2>&1 &
	local bob_pid=$!
	if ! wait_for_ready "$bob_pid" "$bob_log" "$BOB MLS group receiver"; then
		fail 'the MLS group receiver did not become ready'
	fi
	require_live_store "$bob_state" "$BOB"

	local alice_state="$STATE/${ALICE}-group.state" alice_log="$LOGS/${ALICE}-group.log"
	: > "$alice_state"
	log "starting the MLS group sender $ALICE"
	if ! env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$ALICE" \
		E2EE_LIVE_TOKEN="$alice_token" \
		E2EE_LIVE_DATADIR="$DATA/$ALICE" \
		E2EE_LIVE_SETUP=reuse \
		E2EE_LIVE_DEVICE_NAME="live-harness-$ALICE" \
		E2EE_LIVE_STATE="$alice_state" \
		E2EE_LIVE_PEER="$BOB" \
		E2EE_LIVE_SENDS="$msg1|$msg2" \
		E2EE_LIVE_EXPECT=0 \
		E2EE_LIVE_WAIT_MS=60000 \
		E2EE_LIVE_PRE_SEND_MS=2000 \
		E2EE_LIVE_GROUP_ID="$group_id" \
		E2EE_LIVE_GROUP_CREATE=true \
		E2EE_LIVE_GROUP_ADD="${BOB}:${bob_device}" \
		E2EE_LIVE_GROUP_REMOVE='' \
		E2EE_LIVE_GROUP_SESSION_TYPE=3 \
		"$CLIENT" -test.v -test.run '^TestLiveGroupClient$' -test.timeout 600s >"$alice_log" 2>&1; then
		cat "$alice_log" >&2 || true
		kill "$bob_pid" 2>/dev/null || true
		wait "$bob_pid" 2>/dev/null || true
		fail 'the MLS group sender failed'
	fi
	cat "$alice_log"
	require_live_store "$alice_state" "$ALICE"
	if ! wait "$bob_pid"; then
		cat "$bob_log" >&2 || true
		fail 'the MLS group receiver failed'
	fi
	cat "$bob_log"
	grep -q '^LIVE member added ' "$alice_log" || fail 'the group sender did not report adding the peer device'
	[ "$(grep -c '^LIVE recv ' "$bob_log" || true)" -ge 2 ] || fail 'the group receiver did not report the two messages'
	log 'MLS group chat passed'
}

restore_one() {
	local user="$1" token="$2"
	local state="$STATE/${user}-restore.state" logfile="$LOGS/${user}-restore.log"
	: > "$state"
	log "checking the policy restore of $user"
	if ! env -i "${BASE_ENV[@]}" \
		E2EE_LIVE_USER="$user" \
		E2EE_LIVE_TOKEN="$token" \
		E2EE_LIVE_DATADIR="$DATA/$user" \
		E2EE_LIVE_SETUP=reuse \
		E2EE_LIVE_DEVICE_NAME="live-harness-$user" \
		E2EE_LIVE_STATE="$state" \
		E2EE_LIVE_WAIT_MS=5000 \
		"$CLIENT" -test.v -test.run '^TestLivePolicyRestore$' -test.timeout 180s >"$logfile" 2>&1; then
		cat "$logfile" >&2 || true
		fail "the policy restore failed for $user"
	fi
	cat "$logfile"
	grep -q '^LIVE restored ' "$state" || fail "no policy restore evidence for $user"
}

issue_admin_token
register_accounts

issue_unbound_token "$ALICE"
issue_unbound_token "$BOB"
UNBOUND_ALICE="$(cat "$STATE/${ALICE}-unbound.token")"
UNBOUND_BOB="$(cat "$STATE/${BOB}-unbound.token")"

enroll_user "$ALICE" "$UNBOUND_ALICE"
DEVICE_ALICE="$(device_of "$ALICE")"
enroll_user "$BOB" "$UNBOUND_BOB"
DEVICE_BOB="$(device_of "$BOB")"

bind_token "$ALICE" "$DEVICE_ALICE"
bind_token "$BOB" "$DEVICE_BOB"

BOUND_ALICE="$(read_token "$ALICE")"
BOUND_BOB="$(read_token "$BOB")"

run_signal "$BOUND_ALICE" "$BOUND_BOB"
run_group "$BOUND_ALICE" "$BOUND_BOB" "$DEVICE_BOB"
restore_one "$ALICE" "$BOUND_ALICE"
restore_one "$BOB" "$BOUND_BOB"

log 'all live scenarios passed'
