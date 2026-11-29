<?php
/**
 * Dynamic authorization regression test for deleting another user's reaction.
 *
 * This is executed inside WordPress Core's real PHPUnit bootstrap and invokes
 * the actual REST and wp_ajax_delete_comment() handlers.
 *
 * @group ajax
 * @covers ::wp_ajax_delete_comment
 */
require_once ABSPATH . 'wp-admin/includes/ajax-actions.php';

class Tests_Ajax_wpAjaxDeleteReactionAuthorization extends WP_Ajax_UnitTestCase {

	public function test_author_can_trash_another_users_reaction_via_ajax(): void {
		$this->assertGreaterThan( 0, EMPTY_TRASH_DAYS, 'Comment Trash must be enabled.' );

		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		$editor_id = self::factory()->user->create( array( 'role' => 'editor' ) );
		$post_id   = self::factory()->post->create(
			array(
				'post_author' => $author_id,
				'post_status' => 'publish',
			)
		);

		$note_id = self::factory()->comment->create(
			array(
				'comment_post_ID'  => $post_id,
				'comment_type'     => 'note',
				'comment_parent'   => 0,
				'comment_approved' => 0,
				'user_id'          => $editor_id,
				'comment_content'  => 'Editor-owned root Note',
			)
		);

		$reaction_id = self::factory()->comment->create(
			array(
				'comment_post_ID'  => $post_id,
				'comment_type'     => 'reaction',
				'comment_parent'   => $note_id,
				'comment_approved' => 1,
				'user_id'          => $editor_id,
				'comment_content'  => '2764',
			)
		);

		wp_set_current_user( $author_id );
		$this->assertFalse( current_user_can( 'moderate_comments' ) );
		$this->assertTrue( current_user_can( 'edit_post', $post_id ) );
		$this->assertTrue( current_user_can( 'edit_comment', $reaction_id ) );

		// Confirm the Author can discover the other user's reaction in edit context.
		$list_request = new WP_REST_Request( 'GET', '/wp/v2/comments' );
		$list_request->set_param( 'post', $post_id );
		$list_request->set_param( 'type', 'reaction' );
		$list_request->set_param( 'status', 'approve' );
		$list_request->set_param( 'context', 'edit' );
		$list_response = rest_get_server()->dispatch( $list_request );
		$this->assertSame( 200, $list_response->get_status() );
		$list_ids = wp_list_pluck( $list_response->get_data(), 'id' );
		$this->assertContains( $reaction_id, $list_ids );

		// REST correctly denies the same deletion and leaves the row approved.
		$rest_request = new WP_REST_Request( 'DELETE', '/wp/v2/comments/' . $reaction_id );
		$rest_request->set_param( 'force', true );
		$rest_response = rest_get_server()->dispatch( $rest_request );
		$this->assertSame( 403, $rest_response->get_status() );
		$this->assertSame( '1', get_comment( $reaction_id )->comment_approved );

		// This nonce is the action nonce emitted by the legacy comment trash form.
		$nonce = wp_create_nonce( 'delete-comment_' . $reaction_id );

		// Call the real Core AJAX delete handler, not a mock or copied permission check.
		$_POST = wp_slash(
			array(
				'id'          => (string) $reaction_id,
				'_ajax_nonce' => $nonce,
				'trash'       => '1',
				'_total'      => '1',
				'_per_page'   => '100',
				'_page'       => '1',
				'_url'        => admin_url( 'edit-comments.php' ),
			)
		);
		$this->get_ajax_response( 'delete-comment' );

		$after = get_comment( $reaction_id );
		$this->assertInstanceOf( WP_Comment::class, $after );
		$this->assertSame( 'reaction', $after->comment_type );
		$this->assertSame( (string) $editor_id, $after->user_id );
		$this->assertSame( 'trash', $after->comment_approved );
		$this->assertSame( '0', get_comment( $note_id )->comment_approved, 'The parent Note should remain intact.' );
	}

	public function test_parent_note_deletion_is_a_control_case(): void {
		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		$editor_id = self::factory()->user->create( array( 'role' => 'editor' ) );
		$post_id   = self::factory()->post->create(
			array(
				'post_author' => $author_id,
				'post_status' => 'publish',
			)
		);
		$note_id = self::factory()->comment->create(
			array(
				'comment_post_ID'  => $post_id,
				'comment_type'     => 'note',
				'comment_approved' => 0,
				'user_id'          => $editor_id,
				'comment_content'  => 'Editor-owned root Note',
			)
		);
		$reaction_id = self::factory()->comment->create(
			array(
				'comment_post_ID'  => $post_id,
				'comment_type'     => 'reaction',
				'comment_parent'   => $note_id,
				'comment_approved' => 1,
				'user_id'          => $editor_id,
				'comment_content'  => '2764',
			)
		);

		wp_set_current_user( $author_id );
		$request = new WP_REST_Request( 'DELETE', '/wp/v2/comments/' . $note_id );
		$request->set_param( 'force', true );
		$response = rest_get_server()->dispatch( $request );

		$this->assertSame( 200, $response->get_status() );
		$this->assertNull( get_comment( $note_id ) );
		$this->assertNull( get_comment( $reaction_id ), 'Deleting the parent Note cascades to its reaction.' );
	}
}
