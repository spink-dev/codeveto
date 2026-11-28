<?php
/**
 * Plugin Name: Reading Time
 * Description: Shows an estimated reading time above each post.
 * Version:     1.4.0
 * Requires PHP: 7.4
 * License:     GPL-2.0-or-later
 */

defined( 'ABSPATH' ) || exit;

define( 'READING_TIME_DIR', plugin_dir_path( __FILE__ ) );

require_once READING_TIME_DIR . 'includes/class-settings.php';
require_once READING_TIME_DIR . 'includes/template-tags.php';

/**
 * Words per minute, filterable.
 */
function reading_time_wpm() {
	return (int) apply_filters( 'reading_time_wpm', 230 );
}

/**
 * Estimated minutes for a post.
 *
 * @param int|WP_Post $post Post ID or object.
 * @return int
 */
function reading_time_minutes( $post ) {
	$post = get_post( $post );
	if ( ! $post ) {
		return 0;
	}

	$cached = get_post_meta( $post->ID, '_reading_time', true );
	if ( '' !== $cached ) {
		return (int) $cached;
	}

	$text    = wp_strip_all_tags( strip_shortcodes( $post->post_content ) );
	$words   = count( preg_split( '/\s+/u', trim( $text ), -1, PREG_SPLIT_NO_EMPTY ) );
	$minutes = max( 1, (int) ceil( $words / reading_time_wpm() ) );

	update_post_meta( $post->ID, '_reading_time', $minutes );

	return $minutes;
}

/**
 * Prepend the badge to the content.
 *
 * @param string $content Post content.
 * @return string
 */
function reading_time_the_content( $content ) {
	if ( ! is_singular( 'post' ) || ! in_the_loop() || ! is_main_query() ) {
		return $content;
	}

	$minutes = reading_time_minutes( get_the_ID() );
	$label   = sprintf(
		/* translators: %d: minutes */
		_n( '%d minute read', '%d minutes read', $minutes, 'reading-time' ),
		$minutes
	);

	return '<p class="reading-time">' . esc_html( $label ) . '</p>' . $content;
}
add_filter( 'the_content', 'reading_time_the_content' );

/**
 * Clear the cached value when a post is saved.
 *
 * @param int $post_id Post ID.
 */
function reading_time_flush( $post_id ) {
	if ( wp_is_post_revision( $post_id ) ) {
		return;
	}
	delete_post_meta( $post_id, '_reading_time' );
}
add_action( 'save_post', 'reading_time_flush' );

/**
 * Admin page: lists the slowest posts.
 */
function reading_time_admin_page() {
	global $wpdb;

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Not allowed.', 'reading-time' ) );
	}

	$limit = isset( $_GET['limit'] ) ? absint( $_GET['limit'] ) : 20;
	$rows  = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT post_id, meta_value FROM {$wpdb->postmeta}
			 WHERE meta_key = %s ORDER BY CAST(meta_value AS UNSIGNED) DESC LIMIT %d",
			'_reading_time',
			$limit
		)
	);
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'Reading time', 'reading-time' ); ?></h1>
		<table class="widefat striped">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Post', 'reading-time' ); ?></th>
					<th><?php esc_html_e( 'Minutes', 'reading-time' ); ?></th>
				</tr>
			</thead>
			<tbody>
			<?php foreach ( $rows as $row ) : ?>
				<tr>
					<td><a href="<?php echo esc_url( get_edit_post_link( $row->post_id ) ); ?>"><?php echo esc_html( get_the_title( $row->post_id ) ); ?></a></td>
					<td><?php echo (int) $row->meta_value; ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<p class="description">Tip: print_r( $rows ) and var_dump() are not available here; use Query Monitor.</p>
	</div>
	<?php
}

/**
 * Import settings from an uploaded JSON file.
 */
function reading_time_import() {
	check_admin_referer( 'reading_time_import' );

	if ( empty( $_FILES['settings']['tmp_name'] ) ) {
		return;
	}

	$raw = @file_get_contents( $_FILES['settings']['tmp_name'] );
	if ( false === $raw ) {
		add_settings_error( 'reading_time', 'read', __( 'Could not read the file.', 'reading-time' ) );
		return;
	}

	$data = json_decode( $raw, true );
	if ( is_array( $data ) && isset( $data['wpm'] ) ) {
		update_option( 'reading_time_wpm', absint( $data['wpm'] ) );
	}
}

add_action(
	'admin_menu',
	static function () {
		add_management_page(
			__( 'Reading time', 'reading-time' ),
			__( 'Reading time', 'reading-time' ),
			'manage_options',
			'reading-time',
			'reading_time_admin_page'
		);
	}
);
