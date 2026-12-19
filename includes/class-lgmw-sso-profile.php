<?php
defined( 'ABSPATH' ) || exit;

/**
 * Link / unlink on the profile screen.
 * Linking is only possible for your own account and needs a fresh Microsoft sign-in.
 */
class LGMW_SSO_Profile {

	const TD = 'lgmw-sso-for-microsoft-entra';

	public static function init() {
		add_action( 'show_user_profile', array( __CLASS__, 'section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'section' ) );
		add_action( 'admin_post_lgmw_sso_link', array( __CLASS__, 'link' ) );
		add_action( 'admin_post_lgmw_sso_unlink', array( __CLASS__, 'unlink' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		add_filter( 'manage_users_columns', array( __CLASS__, 'column' ) );
		add_filter( 'manage_users_custom_column', array( __CLASS__, 'column_value' ), 10, 3 );
	}

	private static function can_manage( $user_id ) {
		return get_current_user_id() === (int) $user_id || ( current_user_can( 'manage_options' ) && current_user_can( 'edit_user', $user_id ) );
	}

	public static function section( $user ) {
		if ( ! self::can_manage( $user->ID ) ) {
			return;
		}
		$own    = get_current_user_id() === (int) $user->ID;
		$linked = LGMW_SSO_Accounts::is_linked( $user->ID );
		$info   = get_user_meta( $user->ID, LGMW_SSO_Accounts::META_INFO, true );
		if ( ! $linked && ! LGMW_SSO_Settings::ready() ) {
			return; // Nothing to do here while sign-in is off; avoids a section without a button.
		}

		echo '<h2>' . esc_html__( 'Microsoft Entra ID', self::TD ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Microsoft account', self::TD ) . '</th><td>';
		if ( $linked ) {
			echo '<p>' . esc_html__( 'Linked.', self::TD );
			if ( is_array( $info ) && ! empty( $info['t'] ) ) {
				/* translators: %s: date */
				echo ' ' . esc_html( sprintf( __( 'Since %s.', self::TD ), wp_date( get_option( 'date_format' ), (int) $info['t'] ) ) );
			}
			echo '</p>';
			if ( $own ) {
				echo '<p class="description">' . esc_html__( 'You can sign in with the "Sign in with Microsoft" button on the login page.', self::TD ) . '</p>';
			}
			$url = wp_nonce_url( add_query_arg( array( 'action' => 'lgmw_sso_unlink', 'user' => $user->ID ), admin_url( 'admin-post.php' ) ), 'lgmw_sso_unlink_' . $user->ID );
			echo '<p><a class="button" href="' . esc_url( $url ) . '">' . esc_html__( 'Remove link', self::TD ) . '</a></p>';
		} else {
			echo '<p>' . esc_html__( 'Not linked.', self::TD ) . '</p>';
			if ( $own && LGMW_SSO_Settings::ready() ) {
				$url = wp_nonce_url( add_query_arg( 'action', 'lgmw_sso_link', admin_url( 'admin-post.php' ) ), 'lgmw_sso_link' );
				echo '<p><a class="button" href="' . esc_url( $url ) . '">' . esc_html__( 'Link with Microsoft', self::TD ) . '</a></p>';
				echo '<p class="description">' . esc_html__( 'You will be sent to Microsoft briefly. Sign in there with your work account; afterwards you can use the "Sign in with Microsoft" button on the login page.', self::TD ) . '</p>';
			} elseif ( ! $own ) {
				echo '<p class="description">' . esc_html__( 'Only the person can link their own account: in their profile, or automatically on first sign-in while the transition is on.', self::TD ) . '</p>';
			}
		}
		echo '</td></tr></table>';
	}

	public static function link() {
		check_admin_referer( 'lgmw_sso_link' );
		if ( ! is_user_logged_in() || ! LGMW_SSO_Settings::ready() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', self::TD ), 403 );
		}
		LGMW_SSO_Login::begin( 'link' );
	}

	public static function unlink() {
		$user_id = isset( $_GET['user'] ) ? absint( $_GET['user'] ) : 0;
		check_admin_referer( 'lgmw_sso_unlink_' . $user_id );
		if ( ! $user_id || ! self::can_manage( $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', self::TD ), 403 );
		}
		LGMW_SSO_Accounts::unlink( $user_id );
		LGMW_SSO_Log::add( 'unlinked', $user_id, 'by ' . get_current_user_id() );
		$back = get_current_user_id() === $user_id ? admin_url( 'profile.php' ) : add_query_arg( 'user_id', $user_id, admin_url( 'user-edit.php' ) );
		wp_safe_redirect( add_query_arg( 'lgmw-sso', 'unlinked', $back ) );
		exit;
	}

	public static function notice() {
		$what = isset( $_GET['lgmw-sso'] ) ? sanitize_key( wp_unslash( $_GET['lgmw-sso'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( 'linked' === $what ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Your account is now linked with Microsoft.', self::TD ) . '</p></div>';
		} elseif ( 'unlinked' === $what ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'The link with Microsoft was removed.', self::TD ) . '</p></div>';
		}
	}

	public static function column( $cols ) {
		if ( current_user_can( 'manage_options' ) ) {
			$cols['lgmw_sso'] = esc_html__( 'Microsoft', self::TD );
		}
		return $cols;
	}

	public static function column_value( $out, $col, $user_id ) {
		if ( 'lgmw_sso' !== $col ) {
			return $out;
		}
		return LGMW_SSO_Accounts::is_linked( $user_id )
			? '<span class="dashicons dashicons-yes" aria-hidden="true"></span><span class="screen-reader-text">' . esc_html__( 'Linked', self::TD ) . '</span>'
			: '–';
	}
}
