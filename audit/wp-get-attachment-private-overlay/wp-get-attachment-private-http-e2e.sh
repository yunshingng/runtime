#!/usr/bin/env bash
# Real HTTP PoC: an Author with upload_files fetches an Editor-owned private
# attachment's metadata from admin-ajax.php?action=get-attachment.
set -Eeuo pipefail

BASE_URL="http://localhost:${LOCAL_PORT:-8889}"
SUFFIX="${GITHUB_RUN_ID:-$$}"
AUTHOR_LOGIN="wp_private_media_author_${SUFFIX}"
EDITOR_LOGIN="wp_private_media_editor_${SUFFIX}"
AUTHOR_PASSWORD="AuthorPass-${SUFFIX}-OnlyTest"
EDITOR_PASSWORD="EditorPass-${SUFFIX}-OnlyTest"
AUTHOR_EMAIL="${AUTHOR_LOGIN}@example.org"
EDITOR_EMAIL="${EDITOR_LOGIN}@example.org"
TMP_DIR="$(mktemp -d)"
COOKIE_JAR="$TMP_DIR/cookies.txt"
trap 'rm -rf "$TMP_DIR"' EXIT

wpcli() {
  npm --silent run env:cli -- "$@" --path=/var/www/src
}
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
for binary in curl jq; do
  command -v "$binary" >/dev/null 2>&1 || fail "Missing required command: $binary"
done

echo "[1/5] Create Author and Editor accounts..."
AUTHOR_ID="$(wpcli user create "$AUTHOR_LOGIN" "$AUTHOR_EMAIL" --role=author --user_pass="$AUTHOR_PASSWORD" --porcelain)"
EDITOR_ID="$(wpcli user create "$EDITOR_LOGIN" "$EDITOR_EMAIL" --role=editor --user_pass="$EDITOR_PASSWORD" --porcelain)"
[[ "$AUTHOR_ID" =~ ^[0-9]+$ && "$EDITOR_ID" =~ ^[0-9]+$ ]] || fail "Unexpected user IDs."

echo "[2/5] Create an Editor-owned private attachment..."
PHP_CODE="$(cat <<'PHP'
$uploads = wp_upload_dir();
$relative = 'wp-private-attachment-__SUFFIX__.txt';
$file = trailingslashit( $uploads['basedir'] ) . $relative;
wp_mkdir_p( dirname( $file ) );
file_put_contents( $file, 'PRIVATE FILE CONTENT __SUFFIX__' );
$id = wp_insert_attachment(
    array(
        'post_mime_type' => 'text/plain',
        'post_title'     => 'PRIVATE EDITOR ATTACHMENT __SUFFIX__',
        'post_content'   => 'PRIVATE DESCRIPTION __SUFFIX__',
        'post_excerpt'   => 'PRIVATE CAPTION __SUFFIX__',
        'post_status'    => 'private',
        'post_author'    => __EDITOR_ID__,
    ),
    $file,
    0,
    true
);
if ( is_wp_error( $id ) ) {
    fwrite( STDERR, $id->get_error_message() );
    exit( 1 );
}
update_post_meta( $id, '_wp_attached_file', $relative );
echo $id;
PHP
)"
PHP_CODE="${PHP_CODE//__SUFFIX__/$SUFFIX}"
PHP_CODE="${PHP_CODE//__EDITOR_ID__/$EDITOR_ID}"
ATTACHMENT_ID="$(wpcli eval "$PHP_CODE")"
[[ "$ATTACHMENT_ID" =~ ^[0-9]+$ ]] || fail "Could not create private attachment: $ATTACHMENT_ID"

CAN_UPLOAD="$(wpcli eval "wp_set_current_user($AUTHOR_ID); echo current_user_can('upload_files') ? '1' : '0';")"
CAN_READ="$(wpcli eval "wp_set_current_user($AUTHOR_ID); echo current_user_can('read_post', $ATTACHMENT_ID) ? '1' : '0';")"
CAN_EDIT="$(wpcli eval "wp_set_current_user($AUTHOR_ID); echo current_user_can('edit_post', $ATTACHMENT_ID) ? '1' : '0';")"
[[ "$CAN_UPLOAD" == "1" ]] || fail "Author lacks upload_files; test precondition not met."
[[ "$CAN_READ" == "0" && "$CAN_EDIT" == "0" ]] || fail "Author unexpectedly has permission to read/edit private attachment."

echo "[3/5] Log in as Author over HTTP..."
curl -sS -o "$TMP_DIR/login-form.html" -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL/wp-login.php"
LOGIN_CODE="$(curl -sS -L -o "$TMP_DIR/login.html" -w '%{http_code}' -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
  --data-urlencode "log=$AUTHOR_LOGIN" \
  --data-urlencode "pwd=$AUTHOR_PASSWORD" \
  --data-urlencode 'wp-submit=Log In' \
  --data-urlencode "redirect_to=$BASE_URL/wp-admin/" \
  --data-urlencode 'testcookie=1' \
  "$BASE_URL/wp-login.php")"
[[ "$LOGIN_CODE" == "200" ]] || fail "Author login failed with HTTP $LOGIN_CODE."
grep -q 'wordpress_logged_in_' "$COOKIE_JAR" || fail "Author login cookie was not set."

echo "[4/5] Request private attachment through the AJAX handler (no nonce is required by Core)..."
HTTP_CODE="$(curl -sS -o "$TMP_DIR/attachment.json" -w '%{http_code}' -b "$COOKIE_JAR" \
  --data-urlencode 'action=get-attachment' \
  --data-urlencode "id=$ATTACHMENT_ID" \
  "$BASE_URL/wp-admin/admin-ajax.php")"
[[ "$HTTP_CODE" == "200" ]] || { cat "$TMP_DIR/attachment.json"; fail "get-attachment returned HTTP $HTTP_CODE."; }
jq -e '.success == true' "$TMP_DIR/attachment.json" >/dev/null || { cat "$TMP_DIR/attachment.json"; fail "AJAX handler denied request."; }
jq -e --arg title "PRIVATE EDITOR ATTACHMENT ${SUFFIX}" '.data.title == $title' "$TMP_DIR/attachment.json" >/dev/null || fail "Private title missing."
jq -e --arg description "PRIVATE DESCRIPTION ${SUFFIX}" '.data.description == $description' "$TMP_DIR/attachment.json" >/dev/null || fail "Private description missing."
jq -e --arg caption "PRIVATE CAPTION ${SUFFIX}" '.data.caption == $caption' "$TMP_DIR/attachment.json" >/dev/null || fail "Private caption missing."
jq -e '.data.status == "private"' "$TMP_DIR/attachment.json" >/dev/null || fail "Private status missing."

echo "[5/5] Confirmed: user cannot read/edit attachment via Core capabilities, but AJAX returns its metadata."
cat <<EOF
RESULT=WP_AJAX_GET_ATTACHMENT_PRIVATE_METADATA_DISCLOSURE_CONFIRMED
wordpress_branch=7.2
php=8.4
mariadb=11.8
author_user_id=$AUTHOR_ID
editor_user_id=$EDITOR_ID
private_attachment_id=$ATTACHMENT_ID
author_can_upload_files=$CAN_UPLOAD
author_can_read_attachment=$CAN_READ
author_can_edit_attachment=$CAN_EDIT
ajax_http=$HTTP_CODE
private_attachment_title_returned=yes
private_attachment_description_returned=yes
private_attachment_caption_returned=yes
EOF
