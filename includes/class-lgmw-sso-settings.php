<?php
defined( 'ABSPATH' ) || exit;

/**
 * App registration (tenant, client, secret) and per-site options.
 *
 * Network-activated on multisite: the app registration lives in a site option and
 * is shared by all sites. Everything else (enabled, groups, roles) is per site.
 */
class LGMW_SSO_Settings {

	const APP    = 'lgmw_sso_app';
	const SECRET = 'lgmw_sso_secret';
	const SITE   = 'lgmw_sso_site';

	public static function network_mode() {
		if ( ! is_multisite() ) {
			return false;
		}
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return is_plugin_active_for_network( plugin_basename( LGMW_SSO_FILE ) );
	}

	public static function app_defaults() {
		return array(
			'tenant_id'      => '',
			'client_id'      => '',
			'button_text'    => '',
			'select_account' => true,
			'secret_expires' => '', // Y-m-d as shown in Entra, only used for the reminder
		);
	}

	/** Days until the secret expires (negative = expired), null if no date is known. */
	public static function secret_days_left() {
		$d = self::app()['secret_expires'];
		if ( ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $d ) || ! self::has_secret() ) {
			return null;
		}
		$today = new DateTimeImmutable( wp_date( 'Y-m-d' ) );
		return (int) $today->diff( new DateTimeImmutable( $d ) )->format( '%r%a' );
	}

	/** Is the app registration complete (IDs and secret)? */
	public static function app_complete() {
		$app = self::app();
		return self::is_guid( $app['tenant_id'] ) && self::is_guid( $app['client_id'] ) && '' !== self::secret();
	}

	/** Where the app registration is edited, or '' if the current user cannot edit it. */
	public static function app_page_url() {
		if ( self::network_mode() ) {
			return current_user_can( 'manage_network_options' ) ? self::network_page_url() : '';
		}
		return current_user_can( 'manage_options' ) ? self::page_url() : '';
	}

	/** Redirect URIs to register: all sites in network mode, else this site. */
	public static function all_redirect_uris() {
		if ( ! self::network_mode() ) {
			return array( self::redirect_uri() );
		}
		$out = array();
		foreach ( get_sites( array( 'number' => 200, 'deleted' => 0, 'archived' => 0 ) ) as $site ) {
			$out[] = get_site_url( $site->blog_id, 'wp-login.php?action=lgmw-sso', 'login' );
		}
		return $out;
	}

	public static function app() {
		$raw = self::network_mode() ? get_site_option( self::APP, array() ) : get_option( self::APP, array() );
		return array_merge( self::app_defaults(), is_array( $raw ) ? $raw : array() );
	}

	public static function save_app( array $app ) {
		$app = array_intersect_key( array_merge( self::app_defaults(), $app ), self::app_defaults() );
		if ( self::network_mode() ) {
			update_site_option( self::APP, $app );
		} else {
			update_option( self::APP, $app, false );
		}
	}

	public static function site_defaults() {
		return array(
			'enabled'         => false,
			'auto_create'     => false,
			'default_role'    => 'subscriber',
			'no_group'        => 'default', // default | deny
			'groups'          => array(),   // list of [ id, name, role ], order = priority
			'admin_by_group'  => false,
			'allow_guests'    => false,
			'block_password'  => false,
			'transition_until' => '',       // up to 0.1.x: Y-m-d, still honoured until it expires or the page is saved
			'link_email'      => false,     // link existing accounts by e-mail address without end date
			'link_email_admins' => false,   // ... administrators of this site too
			'protected'       => array(),   // user IDs never touched by role sync
		);
	}

	public static function site() {
		$raw = get_option( self::SITE, array() );
		$s   = array_merge( self::site_defaults(), is_array( $raw ) ? $raw : array() );
		if ( ! is_array( $s['groups'] ) ) {
			$s['groups'] = array();
		}
		if ( ! is_array( $s['protected'] ) ) {
			$s['protected'] = array();
		}
		return $s;
	}

	public static function save_site( array $s ) {
		$s = array_intersect_key( array_merge( self::site_defaults(), $s ), self::site_defaults() );
		update_option( self::SITE, $s, false );
	}

	/** Configured and switched on for the current site. */
	public static function ready() {
		return self::site()['enabled'] && self::app_complete();
	}

	/** Is linking existing accounts by e-mail address switched on (always, or until a date)? */
	public static function email_linking() {
		return (bool) self::site()['link_email'] || self::transition_active();
	}

	public static function transition_active() {
		$until = self::site()['transition_until'];
		if ( ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $until ) ) {
			return false;
		}
		return wp_date( 'Y-m-d' ) <= $until;
	}

	public static function is_guid( $v ) {
		return is_string( $v ) && (bool) preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $v );
	}

	public static function redirect_uri() {
		return site_url( 'wp-login.php?action=lgmw-sso', 'login' );
	}

	public static function page_url( array $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => 'lgmw-sso' ), $args ), admin_url( 'options-general.php' ) );
	}

	public static function network_page_url( array $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => 'lgmw-sso' ), $args ), network_admin_url( 'settings.php' ) );
	}

	public static function button_text() {
		$t = trim( (string) self::app()['button_text'] );
		return '' !== $t ? $t : __( 'Sign in with Microsoft', 'lgmw-sso-for-microsoft-entra' );
	}

	// ---- client secret -------------------------------------------------

	public static function secret_from_constant() {
		return defined( 'LGMW_SSO_CLIENT_SECRET' ) && is_string( LGMW_SSO_CLIENT_SECRET ) && '' !== LGMW_SSO_CLIENT_SECRET;
	}

	public static function secret() {
		if ( self::secret_from_constant() ) {
			return LGMW_SSO_CLIENT_SECRET;
		}
		$stored = self::network_mode() ? get_site_option( self::SECRET, '' ) : get_option( self::SECRET, '' );
		if ( ! is_string( $stored ) || '' === $stored ) {
			return '';
		}
		$plain = self::decrypt( $stored );
		return null === $plain ? '' : $plain;
	}

	/** True if something is stored but cannot be decrypted any more (salts changed). */
	public static function secret_unreadable() {
		if ( self::secret_from_constant() ) {
			return false;
		}
		$stored = self::network_mode() ? get_site_option( self::SECRET, '' ) : get_option( self::SECRET, '' );
		return is_string( $stored ) && '' !== $stored && null === self::decrypt( $stored );
	}

	public static function has_secret() {
		return self::secret_from_constant() || ( self::network_mode() ? '' !== get_site_option( self::SECRET, '' ) : '' !== get_option( self::SECRET, '' ) );
	}

	public static function store_secret( $plain ) {
		$value = '' === $plain ? '' : self::encrypt( $plain );
		if ( self::network_mode() ) {
			if ( '' === $value ) {
				delete_site_option( self::SECRET );
			} else {
				update_site_option( self::SECRET, $value );
			}
			return;
		}
		if ( '' === $value ) {
			delete_option( self::SECRET );
		} else {
			update_option( self::SECRET, $value, false );
		}
	}

	private static function key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|lgmw-sso-secret', true );
	}

	private static function encrypt( $plain ) {
		$iv  = random_bytes( 12 );
		$tag = '';
		$ct  = openssl_encrypt( $plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag );
		if ( false === $ct ) {
			return '';
		}
		return 'v1:' . base64_encode( $iv . $tag . $ct ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	private static function decrypt( $stored ) {
		if ( 0 !== strpos( $stored, 'v1:' ) ) {
			return null;
		}
		$bin = base64_decode( substr( $stored, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $bin || strlen( $bin ) < 29 ) {
			return null;
		}
		$plain = openssl_decrypt( substr( $bin, 28 ), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr( $bin, 0, 12 ), substr( $bin, 12, 16 ) );
		return false === $plain ? null : $plain;
	}
}
