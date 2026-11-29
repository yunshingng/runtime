<?php
/**
 * Dynamic authorization regression test for XML-RPC reaction deletion.
 *
 * @group xmlrpc
 * @covers wp_xmlrpc_server::wp_deleteComment
 */
class Tests_XMLRPC_wpDeleteReactionAuthorization extends WP_XMLRPC_UnitTestCase {

	public function test_post_author_can_delete_another_users_reaction_via_xmlrpc(): void {
		$this->assertGreaterThan( 0, EMPTY_TRASH_DAYS, 'Comment Trash must be enabled.' );

		$author_id = self::make_user_by_role( 'author' );
		$editor_id = self::make_user_by_role( 'editor' );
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
		$this->assertTrue( current_user_can( 'edit_comment', $reaction_id ) );

		// REST denies this caller and leaves the reaction approved.
		$rest_request = new WP_REST_Request( 'DELETE', '/wp/v2/comments/' . $reaction_id );
		$rest_request->set_param( 'force', true );
		$rest_response = rest_get_server()->dispatch( $rest_request );
		$this->assertSame( 403, $rest_response->get_status() );
		$this->assertSame( '1', get_comment( $reaction_id )->comment_approved );

		// The WP_XMLRPC_UnitTestCase fixture created login/password = author/author.
		$result = $this->myxmlrpcserver->wp_deleteComment(
			array(
				1,
				'author',
				'author',
				$reaction_id,
			)
		);

		$this->assertTrue( $result );
		$after = get_comment( $reaction_id );
		$this->assertInstanceOf( WP_Comment::class, $after );
		$this->assertSame( 'reaction', $after->comment_type );
		$this->assertSame( (string) $editor_id, $after->user_id );
		$this->assertSame( 'trash', $after->comment_approved );
		$this->assertNotNull( get_comment( $note_id ), 'Deleting the reaction should leave the parent Note intact.' );
	}
}
