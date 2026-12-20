<?php
defined( 'ABSPATH' ) || exit;

/**
 * wp-login.php integration: button, start, callback, password lock.
 *
 * Start:    wp-login.php?action=lgmw-sso-start
 * Callback: wp-login.php?action=lgmw-sso   (this is the redirect URI in Entra)
 */
class LGMW_SSO_Login {

	const COOKIE    = 'lgmw_sso_state';
	const STATE_TTL = 600;

	/** @var string Error code to show on the login screen. */
	private static $error = '';

	public static function init() {
		add_action( 'login_form_lgmw-sso-start', array( __CLASS__, 'start' ) );
		add_action( 'login_form_lgmw-sso', array( __CLASS__, 'callback' ) );
		add_filter( 'login_message', array( __CLASS__, 'button' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'styles' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'show_error' ) );

		add_filter( 'authenticate', array( __CLASS__, 'block_password' ), 40, 3 );
		add_filter( 'allow_password_reset', array( __CLASS__, 'allow_reset' ), 10, 2 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'allow_app_passwords' ), 10, 2 );
	}

	// ---- login screen --------------------------------------------------

	public static function button( $message ) {
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $action, array( 'login', 'lgmw-sso', 'lgmw-sso-start' ), true ) || ! LGMW_SSO_Settings::ready() ) {
			return $message;
		}
		$args = array( 'action' => 'lgmw-sso-start' );
		if ( ! empty( $_REQUEST['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$args['redirect_to'] = wp_validate_redirect( esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		$url = add_query_arg( array_map( 'rawurlencode', array_filter( $args ) ), wp_login_url() );

		$html  = '<div class="lgmw-sso">';
		$html .= '<a class="button button-large lgmw-sso-button" href="' . esc_url( $url ) . '">';
		$html .= '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 21 21"><rect x="1" y="1" width="9" height="9" fill="#f25022"/><rect x="11" y="1" width="9" height="9" fill="#7fba00"/><rect x="1" y="11" width="9" height="9" fill="#00a4ef"/><rect x="11" y="11" width="9" height="9" fill="#ffb900"/></svg>';
		$html .= '<span>' . esc_html( LGMW_SSO_Settings::button_text() ) . '</span></a>';
		$html .= '<p class="lgmw-sso-or"><span>' . esc_html__( 'or with password', 'lgmw-sso-for-microsoft-entra' ) . '</span></p>';
		$html .= '</div>';
		return $html . $message;
	}

	public static function styles() {
		if ( ! LGMW_SSO_Settings::ready() ) {
			return;
		}
		$css = '.lgmw-sso{margin:0 0 16px}'
			. '.lgmw-sso-button{display:flex!important;align-items:center;justify-content:center;gap:10px;width:100%;box-sizing:border-box}'
			. '.lgmw-sso-or{position:relative;text-align:center;margin:16px 0 0;color:#50575e;font-size:13px}'
			. '.lgmw-sso-or:before{content:"";position:absolute;left:0;right:0;top:50%;border-top:1px solid #dcdcde}'
			. '.lgmw-sso-or span{position:relative;background:#f0f0f1;padding:0 8px}';
		wp_add_inline_style( 'login', $css );
	}

	public static function show_error( $errors ) {
		if ( '' !== self::$error ) {
			$errors->add( 'lgmw_sso', esc_html( self::message( self::$error ) ) );
		}
		return $errors;
	}

	public static function message( $code ) {
		switch ( $code ) {
			case 'not_ready':
				return __( 'Sign-in with Microsoft is not set up on this site.', 'lgmw-sso-for-microsoft-entra' );
			case 'state':
			case 'expired':
				return __( 'The sign-in took too long or was started in another window. Please try again.', 'lgmw-sso-for-microsoft-entra' );
			case 'cancelled':
				return __( 'The sign-in with Microsoft was cancelled.', 'lgmw-sso-for-microsoft-entra' );
			case 'consent':
				return __( 'Microsoft asks for an administrator to approve this app first. Please contact your administrator.', 'lgmw-sso-for-microsoft-entra' );
			case 'throttled':
				return __( 'Too many failed attempts. Please wait a few minutes.', 'lgmw-sso-for-microsoft-entra' );
			case 'unreachable':
				return __( 'Microsoft could not be reached. Please try again later.', 'lgmw-sso-for-microsoft-entra' );
			case 'not_registered':
				return __( 'Your Microsoft account is not linked to an account on this site. Please contact your administrator.', 'lgmw-sso-for-microsoft-entra' );
			case 'email_exists':
				return __( 'There is already an account with your e-mail address. Sign in once with your password and link it to Microsoft in your profile.', 'lgmw-sso-for-microsoft-entra' );
			case 'no_group':
				return __( 'Your Microsoft account has no access to this site.', 'lgmw-sso-for-microsoft-entra' );
			case 'no_site_access':
				return __( 'Your account has no access to this site.', 'lgmw-sso-for-microsoft-entra' );
			case 'groups_failed':
				return __( 'Your group memberships could not be checked. Please try again later.', 'lgmw-sso-for-microsoft-entra' );
			case 'password_blocked':
				return __( 'Please sign in with Microsoft.', 'lgmw-sso-for-microsoft-entra' );
			case 'already_linked':
				return __( 'This Microsoft account is already linked to another user.', 'lgmw-sso-for-microsoft-entra' );
			case 'guest':
				return __( 'Guest accounts from other organizations cannot sign in here.', 'lgmw-sso-for-microsoft-entra' );
			default:
				return __( 'Sign-in with Microsoft failed.', 'lgmw-sso-for-microsoft-entra' );
		}
	}

	// ---- start ---------------------------------------------------------

	public static function start() {
		if ( ! LGMW_SSO_Settings::ready() ) {
			self::$error = 'not_ready';
			return;
		}
		$redirect = '';
		if ( ! empty( $_GET['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect = wp_validate_redirect( esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		self::begin( 'login', array( 'redirect' => $redirect ) );
	}

	/**
	 * Send the browser to Microsoft. $mode: login | link | groups.
	 */
	public static function begin( $mode, array $data = array() ) {
		$state    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$nonce    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$verifier = LGMW_SSO_Client::b64url( random_bytes( 48 ) );
		$scope    = 'groups' === $mode ? LGMW_SSO_Client::SCOPE_GROUPS : LGMW_SSO_Client::SCOPE_LOGIN;

		set_transient( self::state_key( $state ), array_merge( $data, array(
			'mode'     => $mode,
			'nonce'    => $nonce,
			'verifier' => $verifier,
			'scope'    => $scope,
			'user'     => get_current_user_id(),
		) ), self::STATE_TTL );

		setcookie( self::COOKIE, $state, array(
			'expires'  => time() + self::STATE_TTL,
			'path'     => SITECOOKIEPATH,
			'domain'   => COOKIE_DOMAIN,
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		) );

		nocache_headers();
		wp_redirect( LGMW_SSO_Client::authorize_url( $state, $nonce, $verifier, $scope ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- fixed Microsoft host
		exit;
	}

	private static function state_key( $state ) {
		return 'lgmw_sso_s_' . substr( hash( 'sha256', $state ), 0, 40 );
	}

	private static function clear_cookie() {
		setcookie( self::COOKIE, '', array(
			'expires'  => time() - YEAR_IN_SECONDS,
			'path'     => SITECOOKIEPATH,
			'domain'   => COOKIE_DOMAIN,
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		) );
	}

	// ---- callback ------------------------------------------------------

	public static function callback() {
		nocache_headers();

		if ( ! LGMW_SSO_Settings::app_complete() ) {
			self::clear_cookie();
			self::$error = 'not_ready';
			return;
		}
		if ( self::throttled() ) {
			self::$error = 'throttled';
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- state + cookie take the nonce's role here.
		$state  = isset( $_GET['state'] ) && is_string( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
		$cookie = isset( $_COOKIE[ self::COOKIE ] ) && is_string( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '';
		self::clear_cookie();

		// Without a valid state nobody started this sign-in here. Counted for the
		// throttle, but not logged, so anonymous requests cannot flood the log.
		if ( '' === $state || '' === $cookie || ! hash_equals( $cookie, $state ) ) {
			return self::fail( 'state', '', 0, false );
		}
		$data = get_transient( self::state_key( $state ) );
		delete_transient( self::state_key( $state ) );
		if ( ! is_array( $data ) || empty( $data['mode'] ) ) {
			return self::fail( 'expired', '', 0, false );
		}

		if ( isset( $_GET['error'] ) ) {
			$err = sanitize_key( wp_unslash( $_GET['error'] ) );
			if ( 'access_denied' === $err ) {
				self::$error = 'cancelled';
				return;
			}
			return self::fail( in_array( $err, array( 'consent_required', 'interaction_required' ), true ) ? 'consent' : 'failed', 'ms:' . $err );
		}
		$code = isset( $_GET['code'] ) && is_string( $_GET['code'] ) ? sanitize_text_field( wp_unslash( $_GET['code'] ) ) : '';
		// phpcs:enable
		if ( '' === $code || strlen( $code ) > 4096 || ( 'groups' !== $data['mode'] && ! LGMW_SSO_Settings::ready() ) ) {
			return self::fail( 'failed', 'no_code' );
		}

		$tokens = LGMW_SSO_Client::redeem_code( $code, $data['verifier'], $data['scope'] );
		if ( is_wp_error( $tokens ) ) {
			return self::fail( 'unreachable' === $tokens->get_error_message() ? 'unreachable' : 'failed', 'token:' . $tokens->get_error_message() );
		}
		$app    = LGMW_SSO_Settings::app();
		$claims = LGMW_SSO_JWT::verify_id_token( $tokens['id_token'], $app['tenant_id'], $app['client_id'], $data['nonce'] );
		if ( is_wp_error( $claims ) ) {
			return self::fail( 'unreachable' === $claims->get_error_message() ? 'unreachable' : 'failed', 'id_token:' . $claims->get_error_message() );
		}
		$access = isset( $tokens['access_token'] ) && is_string( $tokens['access_token'] ) ? $tokens['access_token'] : '';

		switch ( $data['mode'] ) {
			case 'link':
				return self::finish_link( $claims, $data );
			case 'groups':
				return self::finish_groups( $access, $data );
			default:
				return self::finish_login( $claims, $access, $data );
		}
	}

	private static function finish_login( array $claims, $access, array $data ) {
		$oid  = strtolower( $claims['oid'] );
		$tid  = strtolower( $claims['tid'] );
		$site = LGMW_SSO_Settings::site();

		if ( LGMW_SSO_Accounts::is_guest( $claims ) && ! $site['allow_guests'] ) {
			return self::fail( 'guest', 'guest' );
		}

		$hits = null;
		if ( $site['groups'] ) {
			if ( '' === $access ) {
				return self::fail( 'groups_failed', 'no_access_token' );
			}
			$hits = LGMW_SSO_Client::member_of( $access, array_column( $site['groups'], 0 ) );
			if ( is_wp_error( $hits ) ) {
				return self::fail( 'groups_failed', 'graph:' . $hits->get_error_message() );
			}
		}
		$role = LGMW_SSO_Accounts::role_from_groups( $hits );

		$user_id = LGMW_SSO_Accounts::find_linked( $oid, $tid );
		if ( $user_id < 0 ) {
			return self::fail( 'failed', 'duplicate_link' );
		}

		$by_email = false;
		if ( ! $user_id ) {
			$user_id  = LGMW_SSO_Accounts::match_by_email( $claims );
			$by_email = (bool) $user_id;
		}

		if ( ! $user_id ) {
			if ( ! $site['auto_create'] ) {
				return self::fail( 'not_registered', 'unknown_user' );
			}
			if ( null === $role ) {
				return self::fail( 'no_group', 'new_user' );
			}
			$new = LGMW_SSO_Accounts::create( $claims, '' === $role ? LGMW_SSO_Accounts::default_role() : $role );
			if ( is_wp_error( $new ) ) {
				return self::fail( 'email_exists' === $new->get_error_message() ? 'email_exists' : 'failed', 'create:' . $new->get_error_message() );
			}
			$user_id = $new;
			LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'created', LGMW_SSO_Accounts::upn( $claims ) );
			LGMW_SSO_Log::add( 'created', $user_id );
		} else {
			$blocked = self::refused( $user_id, $claims );
			if ( $blocked ) {
				return self::fail( 'no_site_access', $blocked, $user_id );
			}
			$ok = LGMW_SSO_Accounts::apply_role( $user_id, $role );
			if ( is_wp_error( $ok ) ) {
				return self::fail( $ok->get_error_message(), 'role', $user_id );
			}
			// Link by e-mail only once the account has passed every check above.
			if ( $by_email ) {
				LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'email', LGMW_SSO_Accounts::upn( $claims ) );
				LGMW_SSO_Log::add( 'linked_email', $user_id );
				self::mail_linked( $user_id );
			}
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return self::fail( 'failed', 'no_user' );
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, false, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook
		LGMW_SSO_Log::add( 'login', $user->ID );

		$requested = (string) ( $data['redirect'] ?? '' );
		$to        = '' !== $requested ? $requested : admin_url();
		$to        = apply_filters( 'login_redirect', $to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook
		if ( ( empty( $to ) || admin_url() === $to ) && ! $user->has_cap( 'edit_posts' ) ) {
			$to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
		}
		wp_safe_redirect( $to );
		exit;
	}

	private static function finish_link( array $claims, array $data ) {
		$user_id = get_current_user_id();
		if ( ! $user_id || (int) $data['user'] !== $user_id ) {
			return self::fail( 'state', 'link_user_mismatch' );
		}
		if ( LGMW_SSO_Accounts::is_guest( $claims ) && ! LGMW_SSO_Settings::site()['allow_guests'] ) {
			return self::fail( 'guest', 'link_guest', $user_id );
		}
		$oid   = strtolower( $claims['oid'] );
		$tid   = strtolower( $claims['tid'] );
		$other = LGMW_SSO_Accounts::find_linked( $oid, $tid );
		if ( 0 !== $other && $other !== $user_id ) {
			return self::fail( 'already_linked', 'link_taken', $user_id );
		}
		LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'self', LGMW_SSO_Accounts::upn( $claims ) );
		LGMW_SSO_Log::add( 'linked', $user_id );
		self::mail_linked( $user_id );
		wp_safe_redirect( add_query_arg( 'lgmw-sso', 'linked', admin_url( 'profile.php' ) ) );
		exit;
	}

	private static function finish_groups( $access, array $data ) {
		$user_id = get_current_user_id();
		if ( ! $user_id || (int) $data['user'] !== $user_id || ! current_user_can( 'manage_options' ) ) {
			return self::fail( 'state', 'groups_user_mismatch' );
		}
		$found = '' === $access ? new WP_Error( 'lgmw_sso_graph', 'no_access_token' ) : LGMW_SSO_Client::search_groups( $access, (string) ( $data['term'] ?? '' ) );
		set_transient( 'lgmw_sso_found_' . $user_id, is_wp_error( $found ) ? array( 'error' => $found->get_error_message() ) : array( 'groups' => $found ), 15 * MINUTE_IN_SECONDS );
		wp_safe_redirect( add_query_arg( 'lgmw-sso-found', '1', LGMW_SSO_Settings::page_url() ) );
		exit;
	}

	/**
	 * Checks core runs in the authenticate filter, which a sign-in through
	 * Microsoft never passes: accounts marked as spam on a network, and
	 * anything another plugin refuses via lgmw_sso_allow_login.
	 *
	 * @return string '' if the user may sign in, else a short reason for the log.
	 */
	private static function refused( $user_id, array $claims ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return 'no_user';
		}
		if ( is_wp_error( wp_authenticate_spam_check( $user ) ) ) {
			return 'spam';
		}
		/**
		 * Lets other plugins refuse a sign-in with Microsoft.
		 *
		 * @param true|WP_Error $allow  Return a WP_Error to refuse.
		 * @param WP_User       $user
		 * @param array         $claims Verified ID token claims.
		 */
		$allow = apply_filters( 'lgmw_sso_allow_login', true, $user, $claims );
		return true === $allow ? '' : 'filter';
	}

	/** Tells the person that their account was linked, so a link they did not make does not go unnoticed. */
	private static function mail_linked( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return;
		}
		$switched = switch_to_user_locale( $user_id );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$upn      = LGMW_SSO_Accounts::linked_upn( $user_id );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your account was linked with Microsoft', 'lgmw-sso-for-microsoft-entra' ), $site );
		$body    = implode( "\n\n", array(
			/* translators: %s: name of the person */
			sprintf( __( 'Hello %s,', 'lgmw-sso-for-microsoft-entra' ), $user->display_name ),
			/* translators: 1: site name, 2: Microsoft user name */
			sprintf( __( 'your account on %1$s is now linked with the Microsoft account %2$s. From now on you can sign in with the "Sign in with Microsoft" button.', 'lgmw-sso-for-microsoft-entra' ), $site, '' !== $upn ? $upn : '-' ),
			__( 'If you did not do this, please tell the administrator of the site right away.', 'lgmw-sso-for-microsoft-entra' ),
			home_url( '/' ),
		) );
		wp_mail( $user->user_email, $subject, $body );
		if ( $switched ) {
			restore_previous_locale();
		}
	}

	private static function fail( $code, $detail = '', $user_id = 0, $log = true ) {
		self::$error = $code;
		self::count_failure();
		if ( ! $log ) {
			return;
		}
		LGMW_SSO_Log::add( in_array( $code, array( 'not_registered', 'no_group', 'no_site_access', 'email_exists', 'already_linked' ), true ) ? 'denied' : 'error', $user_id, $code . ( '' !== $detail ? ' (' . $detail . ')' : '' ) );
	}

	// ---- throttle --------------------------------------------------------

	const FAIL_LIMIT  = 20;
	const FAIL_WINDOW = 900;

	/**
	 * REMOTE_ADDR only. Behind a proxy or CDN that is the proxy's address; the
	 * filter lgmw_sso_client_ip can return the real one where the proxy is trusted.
	 */
	public static function client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$ip = (string) apply_filters( 'lgmw_sso_client_ip', $ip );
		return false === filter_var( $ip, FILTER_VALIDATE_IP ) ? '' : $ip;
	}

	private static function ip_key() {
		return 'lgmw_sso_f_' . substr( hash_hmac( 'sha256', self::client_ip(), wp_salt( 'nonce' ) ), 0, 32 );
	}

	private static function throttled() {
		$v = get_site_transient( self::ip_key() );
		return is_array( $v ) && (int) $v['until'] > time() && (int) $v['n'] >= self::FAIL_LIMIT;
	}

	/** Fixed window: the lock ends 15 minutes after the first failure, further requests do not extend it. */
	private static function count_failure() {
		$k = self::ip_key();
		$v = get_site_transient( $k );
		if ( ! is_array( $v ) || (int) $v['until'] <= time() ) {
			$v = array( 'n' => 0, 'until' => time() + self::FAIL_WINDOW );
		}
		$v['n'] = (int) $v['n'] + 1;
		set_site_transient( $k, $v, max( 1, (int) $v['until'] - time() ) );
	}

	// ---- password lock ---------------------------------------------------

	/** Linked non-admin accounts sign in with Microsoft only, if the site wants that. */
	public static function password_locked( $user_id ) {
		if ( ! $user_id || ! LGMW_SSO_Settings::ready() || ! LGMW_SSO_Settings::site()['block_password'] ) {
			return false;
		}
		if ( ! LGMW_SSO_Accounts::is_linked( $user_id ) || LGMW_SSO_Accounts::is_admin_user( $user_id ) ) {
			return false;
		}
		return ! in_array( (int) $user_id, array_map( 'intval', LGMW_SSO_Settings::site()['protected'] ), true );
	}

	/**
	 * Runs after the core password check. For a locked account the answer is the
	 * same whether the password was right or wrong, so the login form cannot be
	 * used to test passwords of these accounts.
	 */
	public static function block_password( $user, $username, $password ) {
		if ( '' === (string) $password ) {
			return $user;
		}
		$id = 0;
		if ( $user instanceof WP_User ) {
			$id = $user->ID;
		} elseif ( is_string( $username ) && '' !== $username ) {
			$found = get_user_by( 'login', $username );
			if ( ! $found && is_email( $username ) ) {
				$found = get_user_by( 'email', $username );
			}
			$id = $found ? $found->ID : 0;
		}
		if ( $id && self::password_locked( $id ) ) {
			return new WP_Error( 'lgmw_sso_password_blocked', esc_html( self::message( 'password_blocked' ) ) );
		}
		return $user;
	}

	public static function allow_reset( $allow, $user_id ) {
		return self::password_locked( $user_id ) ? false : $allow;
	}

	public static function allow_app_passwords( $available, $user ) {
		return ( $user instanceof WP_User && self::password_locked( $user->ID ) ) ? false : $available;
	}
}
