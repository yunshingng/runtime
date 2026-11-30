<?php
/**
 * Tests whether upload_files alone permits reading a private attachment via AJAX.
 *
 * @group ajax
 * @covers ::wp_ajax_get_attachment
 */
require_once ABSPATH . 'wp-admin/includes/ajax-actions.php';

class Tests_wp_ajax_get_attachment_private_attachment extends WP_Ajax_UnitTestCase {

	public function set_up(): void {
		parent::set_up();
		add_action( 'wp_ajax_get-attachment', 'wp_ajax_get_attachment', 1 );
	}

	public function test_author_can_fetch_private_attachment_metadata_without_read_permission(): void {
		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		$editor_id = self::factory()->user->create( array( 'role' => 'editor' ) );

		$attachment_id = self::factory()->attachment->create_object(
			array(
				'file'           => 'private-editor-document.txt',
				'post_parent'    => 0,
				'post_mime_type' => 'text/plain',
				'post_title'     => 'PRIVATE EDITOR ATTACHMENT 4B91C7',
				'post_content'   => 'PRIVATE DESCRIPTION 4B91C7',
				'post_excerpt'   => 'PRIVATE CAPTION 4B91C7',
				'post_status'    => 'private',
				'post_author'    => $editor_id,
			)
		);

		$file = get_attached_file( $attachment_id );
		wp_mkdir_p( dirname( $file ) );
		file_put_contents( $file, 'PRIVATE FILE CONTENT 4B91C7' );

		wp_set_current_user( $author_id );

		$this->assertTrue( current_user_can( 'upload_files' ) );
		$this->assertFalse( current_user_can( 'read_post', $attachment_id ) );
		$this->assertFalse( current_user_can( 'edit_post', $attachment_id ) );

		$_POST    = array( 'id' => $attachment_id );
		$_REQUEST = $_POST;

		try {
			$this->_handleAjax( 'get-attachment' );
		} catch ( WPAjaxDieStopException $e ) {
		} catch ( WPAjaxDieContinueException $e ) {
		}

		$response = json_decode( $this->_last_response, true );

		$this->assertTrue( $response['success'], 'AJAX succeeds based only on upload_files.' );
		$this->assertSame( $attachment_id, $response['data']['id'] );
		$this->assertSame( 'PRIVATE EDITOR ATTACHMENT 4B91C7', $response['data']['title'] );
		$this->assertSame( 'PRIVATE DESCRIPTION 4B91C7', $response['data']['description'] );
		$this->assertSame( 'PRIVATE CAPTION 4B91C7', $response['data']['caption'] );
		$this->assertSame( 'private', $response['data']['status'] );
	}
}
