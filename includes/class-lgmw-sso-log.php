<?php
defined( 'ABSPATH' ) || exit;

/**
 * Small per-site event log: time, event, user ID, short detail.
 * No names, no e-mail addresses, no tokens. Kept 90 days / 300 entries.
 */
class LGMW_SSO_Log {

	const OPTION = 'lgmw_sso_log';
	const MAX    = 300;
	const DAYS   = 90;

	public static function add( $event, $user_id = 0, $detail = '' ) {
		$log   = self::all();
		$log[] = array(
			't' => time(),
			'e' => substr( sanitize_key( $event ), 0, 40 ),
			'u' => (int) $user_id,
			'd' => substr( sanitize_text_field( (string) $detail ), 0, 120 ),
		);
		$cut = time() - self::DAYS * DAY_IN_SECONDS;
		$log = array_values( array_filter( $log, function ( $row ) use ( $cut ) {
			return $row['t'] >= $cut;
		} ) );
		if ( count( $log ) > self::MAX ) {
			$log = array_slice( $log, -self::MAX );
		}
		update_option( self::OPTION, $log, false );
	}

	public static function all() {
		$log = get_option( self::OPTION, array() );
		return is_array( $log ) ? $log : array();
	}

	public static function label( $event ) {
		$labels = array(
			'login'          => __( 'Signed in', 'lgmw-sso-for-microsoft-entra' ),
			'linked'         => __( 'Account linked', 'lgmw-sso-for-microsoft-entra' ),
			'linked_email'   => __( 'Account linked by e-mail (transition)', 'lgmw-sso-for-microsoft-entra' ),
			'unlinked'       => __( 'Link removed', 'lgmw-sso-for-microsoft-entra' ),
			'created'        => __( 'Account created', 'lgmw-sso-for-microsoft-entra' ),
			'added_to_site'  => __( 'Added to site', 'lgmw-sso-for-microsoft-entra' ),
			'role'           => __( 'Role changed', 'lgmw-sso-for-microsoft-entra' ),
			'denied'         => __( 'Sign-in refused', 'lgmw-sso-for-microsoft-entra' ),
			'error'          => __( 'Error', 'lgmw-sso-for-microsoft-entra' ),
			'settings'       => __( 'Settings changed', 'lgmw-sso-for-microsoft-entra' ),
		);
		return $labels[ $event ] ?? $event;
	}
}
