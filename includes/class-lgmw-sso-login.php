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
		add_filter( 'wp_login_errors', array( __CLASS__, 'same_answer' ), 5 );
		add_action( 'lost_password', array( __CLASS__, 'same_answer_reset' ) );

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
		if ( ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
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
			case 'email_conflict':
				return __( 'Your Microsoft user name and your e-mail address belong to different accounts on this site. Please contact your administrator.', 'lgmw-sso-for-microsoft-entra' );
			case 'no_group':
				return __( 'Your Microsoft account has no access to this site.', 'lgmw-sso-for-microsoft-entra' );
			case 'no_site_access':
				return __( 'Your account has no access to this site.', 'lgmw-sso-for-microsoft-entra' );
			case 'groups_failed':
				return __( 'Your group memberships could not be checked. Please try again later.', 'lgmw-sso-for-microsoft-entra' );
			case 'password_blocked':
				return __( 'The sign-in did not work. If your account is linked with Microsoft, please use "Sign in with Microsoft".', 'lgmw-sso-for-microsoft-entra' );
			case 'reset':
				return __( 'If there is an account with these details, an e-mail with a link has been sent. Accounts that have to sign in with Microsoft get no e-mail.', 'lgmw-sso-for-microsoft-entra' );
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
		if ( ! empty( $_GET['redirect_to'] ) && is_string( $_GET['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect = wp_validate_redirect( esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		self::begin( 'login', array( 'redirect' => $redirect ) );
	}

	/**
	 * Send the browser to Microsoft. $mode: login | link | groups.
	 *
	 * What the callback needs travels in an encrypted cookie. Nothing is written
	 * to the database, so clicking the button cannot fill it.
	 */
	public static function begin( $mode, array $data = array() ) {
		$state    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$nonce    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$verifier = LGMW_SSO_Client::b64url( random_bytes( 48 ) );
		$scope    = 'groups' === $mode ? LGMW_SSO_Client::SCOPE_GROUPS : LGMW_SSO_Client::SCOPE_LOGIN;

		if ( isset( $data['redirect'] ) && strlen( $data['redirect'] ) > 1500 ) {
			$data['redirect'] = ''; // Browsers drop cookies over 4 KB.
		}
		$cookie = LGMW_SSO_Settings::seal( array_merge( $data, array(
			'state'    => $state,
			'mode'     => $mode,
			'nonce'    => $nonce,
			'verifier' => $verifier,
			'scope'    => $scope,
			'user'     => get_current_user_id(),
			'blog'     => get_current_blog_id(),
			'until'    => time() + self::STATE_TTL,
		) ) );

		$_COOKIE[ self::COOKIE ] = $cookie;
		setcookie( self::COOKIE, $cookie, array(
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

	private static function clear_cookie() {
		unset( $_COOKIE[ self::COOKIE ] );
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

		// Without a valid state nobody started this sign-in here. Neither logged
		// nor counted: such requests can come from anywhere and cost nothing.
		$data = '' === $cookie || strlen( $cookie ) > 4096 ? null : LGMW_SSO_Settings::unseal( $cookie );
		if ( '' === $state || ! $data || ! hash_equals( (string) $data['state'], $state ) || get_current_blog_id() !== (int) $data['blog'] ) {
			self::$error = 'state';
			return;
		}
		if ( (int) $data['until'] < time() ) {
			self::$error = 'expired';
			return;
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
			return self::fail_microsoft( 'token', $tokens->get_error_message() );
		}
		$app    = LGMW_SSO_Settings::app();
		$claims = LGMW_SSO_JWT::verify_id_token( $tokens['id_token'], $app['tenant_id'], $app['client_id'], $data['nonce'] );
		if ( is_wp_error( $claims ) ) {
			return self::fail_microsoft( 'id_token', $claims->get_error_message() );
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
		$matched = false;
		$role    = LGMW_SSO_Accounts::role_from_groups( $hits, $matched );

		$user_id = LGMW_SSO_Accounts::find_linked( $oid, $tid );
		if ( $user_id < 0 ) {
			return self::fail( 'failed', 'duplicate_link' );
		}

		$by_email = false;
		if ( ! $user_id ) {
			$found = LGMW_SSO_Accounts::match_by_email( $claims, $role );
			if ( is_wp_error( $found ) ) {
				return self::fail( 'email_conflict', $found->get_error_message() );
			}
			$user_id  = $found;
			$by_email = (bool) $user_id;
		}

		if ( ! $user_id ) {
			if ( ! $site['auto_create'] || ! LGMW_SSO_Accounts::creation_allowed() ) {
				$why = LGMW_SSO_Accounts::skipped();
				if ( '' === $why ) {
					$why = $site['auto_create'] ? 'network_no_new_users' : 'unknown_user';
				}
				return self::fail( 'not_registered', $why );
			}
			if ( null === $role ) {
				return self::fail( 'no_group', 'new_user' );
			}
			// Ask before creating anything; the account does not exist yet, so the user has the ID 0.
			$blocked = self::refused( new WP_User(), $claims );
			if ( $blocked ) {
				return self::fail( 'no_site_access', 'new_user:' . $blocked );
			}
			$new = LGMW_SSO_Accounts::create( $claims, '' === $role ? LGMW_SSO_Accounts::default_role() : $role );
			if ( is_wp_error( $new ) ) {
				$taken = 'email_exists' === $new->get_error_message();
				return self::fail( $taken ? 'email_exists' : 'failed', 'create:' . $new->get_error_message() . ( $taken ? ':' . (int) $new->get_error_data() : '' ) );
			}
			$user_id = $new;
			LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'created', LGMW_SSO_Accounts::upn( $claims ) );
			LGMW_SSO_Log::add( 'created', $user_id );
		}

		$user    = get_userdata( $user_id );
		$blocked = $user ? self::refused( $user, $claims ) : 'no_user';
		if ( $blocked ) {
			return self::fail( 'no_site_access', $blocked, $user_id );
		}

		if ( $by_email ) {
			// Administrators keep their role without a group, but are not linked without one.
			if ( null === $role ) {
				return self::fail( 'no_group', 'link', $user_id );
			}
			// Before the role changes: nobody else may be in this account any more.
			LGMW_SSO_Accounts::reset_access( $user_id );
		}
		if ( empty( $new ) ) {
			$ok = LGMW_SSO_Accounts::apply_role( $user_id, $role, $matched );
			if ( is_wp_error( $ok ) ) {
				return self::fail( $ok->get_error_message(), 'role', $user_id );
			}
		}
		if ( $by_email ) {
			LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'email', LGMW_SSO_Accounts::upn( $claims ) );
			LGMW_SSO_Log::add( 'linked_email', $user_id );
			self::mail_linked( $user_id, true );
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return self::fail( 'failed', 'no_user' );
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, false, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook
		LGMW_SSO_Log::add( 'login', $user->ID );
		LGMW_SSO_Settings::remember_redirect_uri();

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
		LGMW_SSO_Settings::remember_redirect_uri();
		if ( self::password_locked( $user_id ) ) {
			// From now on only Microsoft counts: end sessions started with the password.
			wp_destroy_other_sessions();
		}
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
	private static function refused( WP_User $user, array $claims ) {
		if ( $user->ID && is_wp_error( wp_authenticate_spam_check( $user ) ) ) {
			return 'spam';
		}
		/**
		 * Lets other plugins refuse a sign-in with Microsoft.
		 *
		 * For a new account it runs twice: before the account is created, with an
		 * empty user (ID 0), and again with the new user before they are signed in.
		 *
		 * @param true|WP_Error $allow  Return a WP_Error to refuse.
		 * @param WP_User       $user
		 * @param array         $claims Verified ID token claims.
		 */
		$allow = apply_filters( 'lgmw_sso_allow_login', true, $user, $claims );
		return true === $allow ? '' : 'filter';
	}

	/**
	 * Tells the person that their account was linked, so a link they did not make
	 * does not go unnoticed. An administrator account linked by e-mail address is
	 * also reported to the site's administration address.
	 */
	private static function mail_linked( $user_id, $by_email = false ) {
		if ( $by_email && LGMW_SSO_Accounts::is_admin_user( $user_id ) ) {
			self::mail_admin_linked( $user_id );
		}
		$user = get_userdata( $user_id );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return;
		}
		$switched = switch_to_user_locale( $user_id );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$upn      = LGMW_SSO_Accounts::linked_upn( $user_id );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your account was linked with Microsoft', 'lgmw-sso-for-microsoft-entra' ), $site );
		$lines   = array(
			/* translators: %s: name of the person */
			sprintf( __( 'Hello %s,', 'lgmw-sso-for-microsoft-entra' ), $user->display_name ),
			/* translators: 1: site name, 2: Microsoft user name */
			sprintf( __( 'your account on %1$s is now linked with the Microsoft account %2$s. From now on you can sign in with the "Sign in with Microsoft" button.', 'lgmw-sso-for-microsoft-entra' ), $site, '' !== $upn ? $upn : '-' ),
		);
		if ( $by_email ) {
			$lines[] = self::password_locked( $user_id )
				? __( 'Your previous WordPress password no longer works.', 'lgmw-sso-for-microsoft-entra' )
				: __( 'Your previous WordPress password no longer works. If you want to keep using a password as well, set a new one with "Lost your password?" on the login page.', 'lgmw-sso-for-microsoft-entra' );
		}
		$lines[] = __( 'If you did not do this, please tell the administrator of the site right away.', 'lgmw-sso-for-microsoft-entra' );
		$lines[] = home_url( '/' );
		wp_mail( $user->user_email, $subject, implode( "\n\n", $lines ) );
		if ( $switched ) {
			restore_previous_locale();
		}
	}

	private static function mail_admin_linked( $user_id ) {
		$user = get_userdata( $user_id );
		$to   = (string) get_option( 'admin_email' );
		if ( ! $user || ! is_email( $to ) || 0 === strcasecmp( $to, $user->user_email ) ) {
			return;
		}
		$switched = switch_to_locale( get_locale() );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$upn      = LGMW_SSO_Accounts::linked_upn( $user_id );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Administrator account linked with Microsoft', 'lgmw-sso-for-microsoft-entra' ), $site );
		$body    = implode( "\n\n", array(
			/* translators: 1: WordPress user name, 2: site name, 3: Microsoft user name */
			sprintf( __( 'The account "%1$s" with administrator rights on %2$s was linked with the Microsoft account %3$s, because the e-mail address is the same.', 'lgmw-sso-for-microsoft-entra' ), $user->user_login, $site, '' !== $upn ? $upn : '-' ),
			__( 'If this is not right, remove the link in the profile of this user and change the settings of Microsoft sign-in.', 'lgmw-sso-for-microsoft-entra' ),
			LGMW_SSO_Settings::page_url(),
		) );
		wp_mail( $to, $subject, $body );
		if ( $switched ) {
			restore_previous_locale();
		}
	}

	private static function fail( $code, $detail = '', $user_id = 0 ) {
		self::$error = $code;
		LGMW_SSO_Log::add( in_array( $code, array( 'not_registered', 'no_group', 'no_site_access', 'email_exists', 'email_conflict', 'already_linked' ), true ) ? 'denied' : 'error', $user_id, $code . ( '' !== $detail ? ' (' . $detail . ')' : '' ) );
	}

	/** The code or the ID token was not accepted. Counts for the throttle, unless Microsoft is the one with a problem. */
	private static function fail_microsoft( $step, $reason ) {
		$outage = 'unreachable' === $reason || 0 === strpos( $reason, 'http_5' );
		if ( ! $outage ) {
			self::count_failure();
		}
		self::fail( $outage ? 'unreachable' : 'failed', $step . ':' . $reason );
	}

	// ---- throttle --------------------------------------------------------
	// Only failures that cost a request to Microsoft count. A refusal after a valid
	// sign-in (no account, no group ...) does not: colleagues often share one address.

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

	/** An IPv6 connection owns a whole /64 network, so that part is what counts. */
	private static function ip_key() {
		$ip  = self::client_ip();
		$bin = '' === $ip ? '' : (string) inet_pton( $ip );
		if ( 16 === strlen( $bin ) ) {
			$ip = str_repeat( "\0", 10 ) . "\xff\xff" === substr( $bin, 0, 12 ) ? inet_ntop( substr( $bin, 12 ) ) : bin2hex( substr( $bin, 0, 8 ) );
		}
		return 'lgmw_sso_f_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'nonce' ) ), 0, 32 );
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

	/**
	 * Linked non-admin accounts sign in with Microsoft only, if the site wants that.
	 * Password and session are shared by the whole network, so there the lock of
	 * one site the person belongs to counts on every site.
	 */
	public static function password_locked( $user_id ) {
		if ( ! $user_id || ! LGMW_SSO_Accounts::is_linked( $user_id ) ) {
			return false;
		}
		if ( self::locked_here( $user_id ) ) {
			return true;
		}
		if ( ! LGMW_SSO_Settings::network_mode() || is_super_admin( $user_id ) ) {
			return false;
		}
		foreach ( array_keys( get_blogs_of_user( $user_id ) ) as $blog ) {
			if ( get_current_blog_id() === (int) $blog ) {
				continue;
			}
			switch_to_blog( $blog );
			try {
				$locked = self::locked_here( $user_id );
			} finally {
				restore_current_blog();
			}
			if ( $locked ) {
				return true;
			}
		}
		return false;
	}

	private static function locked_here( $user_id ) {
		$site = LGMW_SSO_Settings::site();
		return $site['block_password'] && LGMW_SSO_Settings::ready()
			&& ! in_array( (int) $user_id, array_map( 'intval', $site['protected'] ), true )
			&& ! LGMW_SSO_Accounts::is_admin_user( $user_id );
	}

	/** Can there be locked accounts on this login page? */
	private static function lock_in_use() {
		return LGMW_SSO_Settings::network_mode() ? LGMW_SSO_Settings::app_complete() : ( LGMW_SSO_Settings::site()['block_password'] && LGMW_SSO_Settings::ready() );
	}

	/**
	 * Same text on the login page for unknown, wrong and locked, so it does not
	 * tell which names belong to linked accounts. Error codes elsewhere stay.
	 */
	public static function same_answer( $errors ) {
		if ( ! is_wp_error( $errors ) || ! self::lock_in_use() ) {
			return $errors;
		}
		foreach ( array(
			'password_blocked' => array( 'lgmw_sso_password_blocked', 'invalid_username', 'invalid_email', 'incorrect_password' ),
			'reset'            => array( 'no_password_reset', 'invalidcombo', 'confirm' ),
		) as $text => $codes ) {
			$hit = array_intersect( $errors->get_error_codes(), $codes );
			foreach ( $hit as $code ) {
				$errors->remove( $code );
			}
			if ( $hit ) {
				$errors->add( 'lgmw_sso_' . $text, esc_html( self::message( $text ) ), 'reset' === $text ? 'message' : '' );
			}
		}
		return $errors;
	}

	/** "Lost your password?" for a locked account ends like for any other account. */
	public static function same_answer_reset( $errors ) {
		if ( ! is_wp_error( $errors ) || ! in_array( 'no_password_reset', $errors->get_error_codes(), true ) || ! self::lock_in_use() ) {
			return;
		}
		if ( 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
			return;
		}
		$to = ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? sanitize_url( wp_unslash( $_REQUEST['redirect_to'] ) ) : 'wp-login.php?checkemail=confirm'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		wp_safe_redirect( $to );
		exit;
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
