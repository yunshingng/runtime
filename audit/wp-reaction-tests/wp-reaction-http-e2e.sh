#!/usr/bin/env bash
# Real HTTP end-to-end proof against the WordPress Core local Docker environment.
# Runs only against the disposable WordPress test site created by npm run env:install.
set -Eeuo pipefail

BASE_URL="http://localhost:${LOCAL_PORT:-8889}"
AUTHOR_LOGIN="wp_reaction_author_${GITHUB_RUN_ID:-$$}"
EDITOR_LOGIN="wp_reaction_editor_${GITHUB_RUN_ID:-$$}"
AUTHOR_PASSWORD="AuthorPass-${GITHUB_RUN_ID:-12345}-OnlyTest"
EDITOR_PASSWORD="EditorPass-${GITHUB_RUN_ID:-12345}-OnlyTest"
AUTHOR_EMAIL="${AUTHOR_LOGIN}@example.org"
EDITOR_EMAIL="${EDITOR_LOGIN}@example.org"
TMP_DIR="$(mktemp -d)"
COOKIE_JAR="$TMP_DIR/cookies.txt"
trap 'rm -rf "$TMP_DIR"' EXIT

wpcli() {
  npm --silent run env:cli -- "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

for binary in curl jq python3; do
  command -v "$binary" >/dev/null 2>&1 || fail "Missing required command: $binary"
done

printf '[1/8] Creating Author and Editor test accounts...\n'
AUTHOR_ID="$(wpcli user create "$AUTHOR_LOGIN" "$AUTHOR_EMAIL" --role=author --user_pass="$AUTHOR_PASSWORD" --porcelain)"
EDITOR_ID="$(wpcli user create "$EDITOR_LOGIN" "$EDITOR_EMAIL" --role=editor --user_pass="$EDITOR_PASSWORD" --porcelain)"
[[ "$AUTHOR_ID" =~ ^[0-9]+$ ]] || fail "Unexpected Author ID: $AUTHOR_ID"
[[ "$EDITOR_ID" =~ ^[0-9]+$ ]] || fail "Unexpected Editor ID: $EDITOR_ID"

printf '[2/8] Creating Author-owned published post, Editor-owned Note and reaction...\n'
POST_ID="$(wpcli post create --post_type=post --post_title='Reaction authorization E2E' --post_status=publish --post_author="$AUTHOR_ID" --porcelain)"
NOTE_ID="$(wpcli comment create --comment_post_ID="$POST_ID" --comment_type=note --comment_parent=0 --comment_approved=0 --user_id="$EDITOR_ID" --comment_content='Editor-owned root Note' --porcelain)"
REACTION_ID="$(wpcli comment create --comment_post_ID="$POST_ID" --comment_type=reaction --comment_parent="$NOTE_ID" --comment_approved=1 --user_id="$EDITOR_ID" --comment_content=2764 --porcelain)"
for value in "$POST_ID" "$NOTE_ID" "$REACTION_ID"; do
  [[ "$value" =~ ^[0-9]+$ ]] || fail "Unexpected fixture ID: $value"
done

printf '[3/8] Logging in as the post Author over HTTP...\n'
curl -sS -o "$TMP_DIR/login-form.html" -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL/wp-login.php"
LOGIN_CODE="$(curl -sS -L -o "$TMP_DIR/login.html" -c "$COOKIE_JAR" -b "$COOKIE_JAR" -w '%{http_code}' \
  --data-urlencode "log=$AUTHOR_LOGIN" \
  --data-urlencode "pwd=$AUTHOR_PASSWORD" \
  --data-urlencode 'wp-submit=Log In' \
  --data-urlencode "redirect_to=$BASE_URL/wp-admin/" \
  --data-urlencode 'testcookie=1' \
  "$BASE_URL/wp-login.php")"
[[ "$LOGIN_CODE" == '200' ]] || fail "Author login ended with HTTP $LOGIN_CODE"
grep -q 'wordpress_logged_in_' "$COOKIE_JAR" || fail 'Login cookie was not issued'

printf '[4/8] Obtaining REST nonce and discovering another user reaction...\n'
REST_NONCE="$(curl -sS --fail --show-error -b "$COOKIE_JAR" "$BASE_URL/wp-admin/admin-ajax.php?action=rest-nonce")"
[[ -n "$REST_NONCE" && "$REST_NONCE" != '0' ]] || fail 'Could not obtain REST nonce'
LIST_CODE="$(curl -sS -o "$TMP_DIR/reactions.json" -w '%{http_code}' -b "$COOKIE_JAR" \
  -H "X-WP-Nonce: $REST_NONCE" \
  "$BASE_URL/wp-json/wp/v2/comments?post=$POST_ID&type=reaction&status=approve&context=edit")"
if [[ "$LIST_CODE" != '200' ]]; then
  cat "$TMP_DIR/reactions.json" >&2
  fail "REST reaction enumeration returned HTTP $LIST_CODE"
fi
FOUND_ID=$(jq -r --argjson id "$REACTION_ID" '.[] | select(.id == $id) | .id' "$TMP_DIR/reactions.json" | head -n1)
[[ "$FOUND_ID" == "$REACTION_ID" ]] || fail "Author could not enumerate reaction $REACTION_ID"

printf '[5/8] Confirming REST DELETE is rejected (expected HTTP 403)...\n'
REST_DELETE_CODE="$(curl -sS -o "$TMP_DIR/rest-delete.json" -w '%{http_code}' -X DELETE -b "$COOKIE_JAR" \
  -H "X-WP-Nonce: $REST_NONCE" \
  "$BASE_URL/wp-json/wp/v2/comments/$REACTION_ID?force=true")"
if [[ "$REST_DELETE_CODE" != '403' ]]; then
  cat "$TMP_DIR/rest-delete.json" >&2
  fail "REST DELETE expected 403, got $REST_DELETE_CODE"
fi
PRE_TRASH="$(wpcli comment get "$REACTION_ID" --field=comment_approved)"
[[ "$PRE_TRASH" == '1' ]] || fail "REST denial changed the reaction; expected approved=1, got $PRE_TRASH"

printf '[6/8] Fetching the legacy wp-admin trash confirmation page and its nonce...\n'
CONFIRM_CODE="$(curl -sS -o "$TMP_DIR/confirm.html" -w '%{http_code}' -b "$COOKIE_JAR" \
  "$BASE_URL/wp-admin/comment.php?action=trash&c=$REACTION_ID")"
[[ "$CONFIRM_CODE" == '200' ]] || fail "Legacy trash confirmation returned HTTP $CONFIRM_CODE"
LEGACY_NONCE="$(python3 - "$TMP_DIR/confirm.html" "$REACTION_ID" <<'PY'
from html.parser import HTMLParser
import sys

path, expected_id = sys.argv[1], sys.argv[2]

class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_trash_form = False
        self.fields = {}
        self.candidate = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.in_trash_form = attrs.get('method', '').lower() == 'get'
            self.candidate = {}
        elif tag == 'input' and self.in_trash_form:
            name = attrs.get('name')
            if name:
                self.candidate[name] = attrs.get('value', '')

    def handle_endtag(self, tag):
        if tag == 'form' and self.in_trash_form:
            if (self.candidate.get('action') == 'trashcomment'
                    and self.candidate.get('c') == expected_id
                    and self.candidate.get('_wpnonce')):
                self.fields = self.candidate
            self.in_trash_form = False

parser = FormParser()
with open(path, encoding='utf-8', errors='replace') as f:
    parser.feed(f.read())
if not parser.fields:
    raise SystemExit('could not locate trashcomment form/nonce')
print(parser.fields['_wpnonce'])
PY
)" || fail 'Could not extract legacy trash nonce'
[[ -n "$LEGACY_NONCE" ]] || fail 'Legacy trash nonce is empty'

printf '[7/8] Submitting the real comment.php trash form over HTTP...\n'
TRASH_CODE="$(curl -sS -o "$TMP_DIR/trash-response.html" -w '%{http_code}' -b "$COOKIE_JAR" --get \
  --data-urlencode 'action=trashcomment' \
  --data-urlencode "c=$REACTION_ID" \
  --data-urlencode "_wpnonce=$LEGACY_NONCE" \
  --data-urlencode 'noredir=1' \
  "$BASE_URL/wp-admin/comment.php")"
[[ "$TRASH_CODE" == '302' || "$TRASH_CODE" == '200' ]] || fail "Legacy trash submission returned HTTP $TRASH_CODE"

printf '[8/8] Verifying database state and Note preservation...\n'
AFTER_STATUS="$(wpcli comment get "$REACTION_ID" --field=comment_approved)"
NOTE_AFTER="$(wpcli comment get "$NOTE_ID" --field=comment_ID)"
NOTE_STATUS="$(wpcli comment get "$NOTE_ID" --field=comment_approved)"
[[ "$AFTER_STATUS" == 'trash' ]] || fail "Expected reaction comment_approved=trash, got $AFTER_STATUS"
[[ "$NOTE_AFTER" == "$NOTE_ID" ]] || fail 'Parent Note was unexpectedly removed'
[[ "$NOTE_STATUS" == '0' ]] || fail "Parent Note status changed unexpectedly: $NOTE_STATUS"

cat <<EOF
RESULT=LEGACY_COMMENT_PHP_HTTP_E2E_CONFIRMED
wordpress_branch=7.2
php=8.4
mariadb=11.8
author_user_id=$AUTHOR_ID
editor_user_id=$EDITOR_ID
post_id=$POST_ID
note_id=$NOTE_ID
reaction_id=$REACTION_ID
reaction_author_user_id=$EDITOR_ID
rest_delete_http=$REST_DELETE_CODE
legacy_confirmation_http=$CONFIRM_CODE
legacy_trash_submission_http=$TRASH_CODE
reaction_status_before=$PRE_TRASH
reaction_status_after=$AFTER_STATUS
parent_note_status_after=$NOTE_STATUS
EOF
