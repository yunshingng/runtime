<?php
/**
 * Authorization regression test for the Media Library's find-posts AJAX endpoint.
 *
 * @group ajax
 * @covers ::wp_ajax_find_posts
 */
require_once ABSPATH . 'wp-admin/includes/ajax-actions.php';

class Tests_Admin_Includes_AjaxActions_findPostsAuthorization extends WP_Ajax_UnitTestCase {

	/**
	 * An Author can obtain the find-posts nonce on upload.php but cannot read or
	 * edit another author's non-public post. The AJAX handler nevertheless
	 * returns the post ID, title, permalink, and status label.
	 */
	public function test_author_can_discover_other_users_nonpublic_posts(): void {
		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		$editor_id = self::factory()->user->create( array( 'role' => 'editor' ) );

		$draft_id = self::factory()->post->create(
			array(
				'post_author' => $editor_id,
				'post_status' => 'draft',
				'post_title'  => 'WP-FINDPOSTS-PRIVATE-DRAFT-7F31A9',
			)
		);
		$private_id = self::factory()->post->create(
			array(
				'post_author' => $editor_id,
				'post_status' => 'private',
				'post_title'  => 'WP-FINDPOSTS-PRIVATE-POST-7F31A9',
			)
		);

		wp_set_current_user( $author_id );

		$this->assertTrue( current_user_can( 'upload_files' ), 'The Author role can access the Media Library.' );
		$this->assertFalse( current_user_can( 'edit_others_posts' ), 'The Author cannot edit other users’ posts.' );
		$this->assertFalse( current_user_can( 'read_post', $draft_id ), 'The Author cannot read the Editor’s draft.' );
		$this->assertFalse( current_user_can( 'edit_post', $draft_id ), 'The Author cannot edit the Editor’s draft.' );
		$this->assertFalse( current_user_can( 'read_post', $private_id ), 'The Author cannot read the Editor’s private post.' );
		$this->assertFalse( current_user_can( 'edit_post', $private_id ), 'The Author cannot edit the Editor’s private post.' );

		$_POST = array(
			'ps'          => 'WP-FINDPOSTS-PRIVATE-7F31A9',
			'_ajax_nonce' => wp_create_nonce( 'find-posts' ),
		);

		$response = json_decode( $this->get_ajax_response( 'find_posts' ), true );

		$this->assertIsArray( $response );
		$this->assertTrue( $response['success'], 'The AJAX request should succeed with a valid nonce.' );
		$this->assertStringContainsString( "found-{$draft_id}", $response['data'], 'The Editor’s draft ID is disclosed.' );
		$this->assertStringContainsString( 'WP-FINDPOSTS-PRIVATE-DRAFT-7F31A9', $response['data'], 'The Editor’s draft title is disclosed.' );
		$this->assertStringContainsString( "found-{$private_id}", $response['data'], 'The Editor’s private post ID is disclosed.' );
		$this->assertStringContainsString( 'WP-FINDPOSTS-PRIVATE-POST-7F31A9', $response['data'], 'The Editor’s private post title is disclosed.' );
	}
}
