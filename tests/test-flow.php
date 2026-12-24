<?php
// Functional test against a real WordPress, Microsoft is faked via pre_http_request.
// Run: wp eval-file tests/test-flow.php  (plugin active). Everything runs inside a
// DB transaction that is rolled back at the end.

if ( ! class_exists( 'LGMW_SSO_Login' ) ) {
	echo "plugin not loaded\n";
	return;
}

global $wpdb;
$wpdb->query( 'SET autocommit = 0' );
$wpdb->query( 'START TRANSACTION' );
ob_start();

$GLOBALS['t_ok']   = 0;
$GLOBALS['t_fail'] = array();
function t( $name, $cond ) {
	if ( $cond ) {
		$GLOBALS['t_ok']++;
	} else {
		$GLOBALS['t_fail'][] = $name;
	}
}

class T_Redirect extends Exception {}
add_filter( 'wp_redirect', function ( $loc ) {
	throw new T_Redirect( $loc );
}, 9999 );

// ---- fake Microsoft ----------------------------------------------------------
$tenant = '11111111-2222-3333-4444-555555555555';
$client = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

function t_keypair() {
	$key  = openssl_pkey_new( array( 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ) );
	$csr  = openssl_csr_new( array( 'commonName' => 'test' ), $key, array( 'digest_alg' => 'sha256' ) );
	$cert = openssl_csr_sign( $csr, null, $key, 1, array( 'digest_alg' => 'sha256' ) );
	openssl_x509_export( $cert, $pem );
	$der = base64_encode( base64_decode( preg_replace( '/-----[^-]+-----|\s/', '', $pem ) ) );
	return array( $key, $der );
}
list( $key1, $der1 ) = t_keypair();
list( $key2, $der2 ) = t_keypair(); // not published
$GLOBALS["tenant"] = $tenant;
$GLOBALS["client"] = $client;
$GLOBALS["key2"]   = $key2;

$GLOBALS['fake'] = array(
	'jwks'       => array( 'keys' => array( array( 'kty' => 'RSA', 'use' => 'sig', 'kid' => 'k1', 'x5c' => array( $der1 ) ) ) ),
	'jwks_calls' => 0,
	'claims'     => array(),
	'sign_key'   => $key1,
	'kid'        => 'k1',
	'groups'     => array(),
	'graph_fail' => false,
	'token_fail' => false,
	'last_token_body' => array(),
);

function t_jwt( array $claims, $key, $kid, $alg = 'RS256' ) {
	$h = LGMW_SSO_Client::b64url( wp_json_encode( array( 'alg' => $alg, 'kid' => $kid, 'typ' => 'JWT' ) ) );
	$p = LGMW_SSO_Client::b64url( wp_json_encode( $claims ) );
	openssl_sign( "$h.$p", $sig, $key, OPENSSL_ALGO_SHA256 );
	return "$h.$p." . LGMW_SSO_Client::b64url( $sig );
}

add_filter( 'pre_http_request', function ( $pre, $args, $url ) {
	$f = &$GLOBALS['fake'];
	$resp = function ( $code, $body ) {
		return array( 'headers' => array(), 'body' => wp_json_encode( $body ), 'response' => array( 'code' => $code, 'message' => '' ), 'cookies' => array(), 'filename' => null );
	};
	if ( false !== strpos( $url, '/discovery/v2.0/keys' ) ) {
		$f['jwks_calls']++;
		return $resp( 200, $f['jwks'] );
	}
	if ( false !== strpos( $url, '/oauth2/v2.0/token' ) ) {
		$f['last_token_body'] = $args['body'];
		if ( $f['token_fail'] ) {
			return $resp( 400, array( 'error' => 'invalid_grant', 'error_description' => 'secret stuff' ) );
		}
		return $resp( 200, array( 'id_token' => t_jwt( $f['claims'], $f['sign_key'], $f['kid'] ), 'access_token' => 'AT' ) );
	}
	if ( false !== strpos( $url, 'me/checkMemberGroups' ) ) {
		if ( $f['graph_fail'] ) {
			return $resp( 503, array() );
		}
		$ask = json_decode( $args['body'], true )['groupIds'];
		return $resp( 200, array( 'value' => array_values( array_intersect( $ask, $f['groups'] ) ) ) );
	}
	if ( false !== strpos( $url, 'graph.microsoft.com/v1.0/groups' ) ) {
		return $resp( 200, array( 'value' => array( array( 'id' => '99999999-0000-0000-0000-000000000001', 'displayName' => 'WP-Redaktion' ) ) ) );
	}
	return new WP_Error( 'blocked', 'unexpected request ' . $url );
}, 10, 3 );

// ---- configuration -------------------------------------------------------------
LGMW_SSO_Settings::save_app( array( 'tenant_id' => $tenant, 'client_id' => $client, 'button_text' => '', 'select_account' => true, 'create_users' => true ) );
LGMW_SSO_Settings::store_secret( 'test-secret-Ab~1' );
$site = LGMW_SSO_Settings::site_defaults();
$site['enabled'] = true;
LGMW_SSO_Settings::save_site( $site );

t( 'secret roundtrip', LGMW_SSO_Settings::secret() === 'test-secret-Ab~1' );
$raw = LGMW_SSO_Settings::network_mode() ? get_site_option( 'lgmw_sso_secret' ) : get_option( 'lgmw_sso_secret' );
t( 'secret not plain', false === strpos( $raw, 'test-secret' ) && 0 === strpos( $raw, 'v1:' ) );
if ( ! LGMW_SSO_Settings::network_mode() ) {
	t( 'secret no autoload', 'off' === $wpdb->get_var( "SELECT autoload FROM {$wpdb->options} WHERE option_name = 'lgmw_sso_secret'" ) || 'no' === $wpdb->get_var( "SELECT autoload FROM {$wpdb->options} WHERE option_name = 'lgmw_sso_secret'" ) );
}
t( 'ready', LGMW_SSO_Settings::ready() );

function t_base_claims( $oid, $upn, $nonce ) {
	$tenant = $GLOBALS["tenant"];
	$client = $GLOBALS["client"];
	return array(
		'iss'   => "https://login.microsoftonline.com/$tenant/v2.0",
		'aud'   => $client,
		'tid'   => $tenant,
		'oid'   => $oid,
		'sub'   => 'x',
		'iat'   => time(),
		'nbf'   => time(),
		'exp'   => time() + 3600,
		'nonce' => $nonce,
		'name'  => 'Erika Mustermann',
		'preferred_username' => $upn,
		'ver'   => '2.0',
	);
}

// ---- JWT checks ----------------------------------------------------------------
$n = 'nonce-1';
$good = t_base_claims( '00000000-0000-0000-0000-0000000000a1', 'a@example.com', $n );
t( 'jwt ok', is_array( LGMW_SSO_JWT::verify_id_token( t_jwt( $good, $key1, 'k1' ), $tenant, $client, $n ) ) );
t( 'jwt wrong key', is_wp_error( LGMW_SSO_JWT::verify_id_token( t_jwt( $good, $key2, 'k1' ), $tenant, $client, $n ) ) );
$parts = explode( '.', t_jwt( $good, $key1, 'k1' ) );
$evil  = $good; $evil['oid'] = '00000000-0000-0000-0000-0000000000ff';
t( 'jwt tampered payload', is_wp_error( LGMW_SSO_JWT::verify_id_token( $parts[0] . '.' . LGMW_SSO_Client::b64url( wp_json_encode( $evil ) ) . '.' . $parts[2], $tenant, $client, $n ) ) );
$none = LGMW_SSO_Client::b64url( '{"alg":"none","kid":"k1"}' ) . '.' . $parts[1] . '.';
t( 'jwt alg none', is_wp_error( LGMW_SSO_JWT::verify_id_token( $none, $tenant, $client, $n ) ) );
$hs = LGMW_SSO_Client::b64url( '{"alg":"HS256","kid":"k1"}' ) . '.' . $parts[1] . '.' . LGMW_SSO_Client::b64url( hash_hmac( 'sha256', 'x', $der1, true ) );
t( 'jwt alg HS256', is_wp_error( LGMW_SSO_JWT::verify_id_token( $hs, $tenant, $client, $n ) ) );
foreach ( array(
	'iss'   => array( 'iss', 'https://login.microsoftonline.com/common/v2.0' ),
	'tid'   => array( 'tid', '99999999-2222-3333-4444-555555555555' ),
	'aud'   => array( 'aud', '00000000-bbbb-cccc-dddd-eeeeeeeeeeee' ),
	'exp'   => array( 'exp', time() - 600 ),
	'nbf'   => array( 'nbf', time() + 600 ),
	'iat'   => array( 'iat', time() + 600 ),
	'nonce' => array( 'nonce', 'other' ),
	'oid'   => array( 'oid', 'not-a-guid' ),
) as $label => $mod ) {
	$c = $good;
	$c[ $mod[0] ] = $mod[1];
	$r = LGMW_SSO_JWT::verify_id_token( t_jwt( $c, $key1, 'k1' ), $tenant, $client, $n );
	t( "jwt bad $label", is_wp_error( $r ) && $r->get_error_message() === $label );
}
$c = $good; unset( $c['nonce'] );
t( 'jwt missing nonce', is_wp_error( LGMW_SSO_JWT::verify_id_token( t_jwt( $c, $key1, 'k1' ), $tenant, $client, $n ) ) );
$c = $good; $c['exp'] = time() - 200;
t( 'jwt exp within leeway', is_array( LGMW_SSO_JWT::verify_id_token( t_jwt( $c, $key1, 'k1' ), $tenant, $client, $n ) ) );
t( 'jwt malformed', is_wp_error( LGMW_SSO_JWT::verify_id_token( 'abc.def', $tenant, $client, $n ) ) );
$calls = $GLOBALS['fake']['jwks_calls'];
LGMW_SSO_JWT::verify_id_token( t_jwt( $good, $key1, 'unknown' ), $tenant, $client, $n );
LGMW_SSO_JWT::verify_id_token( t_jwt( $good, $key1, 'unknown' ), $tenant, $client, $n );
t( 'unknown kid refetch limited', $GLOBALS['fake']['jwks_calls'] - $calls <= 1 );

// ---- full flow helper ----------------------------------------------------------
function t_error() {
	$p = new ReflectionProperty( 'LGMW_SSO_Login', 'error' );
	if ( PHP_VERSION_ID < 80100 ) {
		$p->setAccessible( true );
	}
	$v = $p->getValue();
	$p->setValue( null, '' );
	return $v;
}

/** Runs start + callback. Returns [ 'redirect' => url|null, 'error' => code ]. */
function t_flow( $oid, $upn, $mode = 'login', array $data = array(), ?callable $tweak = null ) {
	try {
		LGMW_SSO_Login::begin( $mode, $data );
	} catch ( T_Redirect $e ) {
		$auth = $e->getMessage();
	}
	parse_str( (string) wp_parse_url( $auth, PHP_URL_QUERY ), $q );
	$GLOBALS['t_last_auth'] = $q;
	$GLOBALS['fake']['claims'] = t_base_claims( $oid, $upn, $q['nonce'] );
	$GLOBALS['t_cookie'] = $_COOKIE[ LGMW_SSO_Login::COOKIE ]; // begin() puts it there, like a browser would
	$_GET = array( 'action' => 'lgmw-sso', 'state' => $q['state'], 'code' => 'code-123' );
	if ( $tweak ) {
		$tweak();
	}
	$redirect = null;
	try {
		LGMW_SSO_Login::callback();
	} catch ( T_Redirect $e ) {
		$redirect = $e->getMessage();
	}
	return array( 'redirect' => $redirect, 'error' => t_error(), 'state' => $q['state'] );
}

function t_user( $login, $email, $role ) {
	$id = wp_insert_user( array( 'user_login' => $login, 'user_email' => $email, 'user_pass' => wp_generate_password( 24 ), 'role' => $role ) );
	if ( is_multisite() && ! is_wp_error( $id ) ) {
		add_user_to_blog( get_current_blog_id(), $id, $role );
	}
	return $id;
}
function t_site( array $changes ) {
	LGMW_SSO_Settings::save_site( array_merge( LGMW_SSO_Settings::site(), $changes ) );
}

wp_set_current_user( 0 );
$u_sub   = t_user( 'lgmw-sso-test-sub', 'lgmw-sso-test-sub@example.com', 'subscriber' );
$u_admin = t_user( 'lgmw-sso-test-adm', 'lgmw-sso-test-adm@example.com', 'administrator' );
$u_ed    = t_user( 'lgmw-sso-test-ed', 'lgmw-sso-test-ed@example.com', 'editor' );
$oid_sub = '00000000-0000-0000-0000-000000000001';
$oid_adm = '00000000-0000-0000-0000-000000000002';
$oid_new = '00000000-0000-0000-0000-000000000003';
$oid_ed  = '00000000-0000-0000-0000-000000000004';

// authorize URL
$r = t_flow( $oid_sub, 'lgmw-sso-test-sub@example.com' );
$q = $GLOBALS['t_last_auth'];
t( 'auth pkce S256', 'S256' === $q['code_challenge_method'] && strlen( $q['code_challenge'] ) === 43 );
t( 'auth redirect uri', $q['redirect_uri'] === LGMW_SSO_Settings::redirect_uri() );
t( 'auth scope', $q['scope'] === LGMW_SSO_Client::SCOPE_LOGIN );
t( 'token request has verifier+secret', ! empty( $GLOBALS['fake']['last_token_body']['code_verifier'] ) && 'test-secret-Ab~1' === $GLOBALS['fake']['last_token_body']['client_secret'] );

// 1. unknown, nothing allowed
t( 'unknown refused', null === $r['redirect'] && 'not_registered' === $r['error'] );

// 2. transition links subscriber by UPN
t_site( array( 'transition_until' => wp_date( 'Y-m-d', time() + DAY_IN_SECONDS ) ) );
$r = t_flow( $oid_sub, 'LGMW-SSO-TEST-SUB@example.com' );
t( 'transition login', null !== $r['redirect'] && get_current_user_id() === $u_sub );
t( 'transition linked', $oid_sub === get_user_meta( $u_sub, 'lgmw_sso_oid', true ) );
wp_set_current_user( 0 );

// 3. second login via oid even with different UPN
$r = t_flow( $oid_sub, 'renamed@example.com' );
t( 'login by oid', null !== $r['redirect'] && get_current_user_id() === $u_sub );
wp_set_current_user( 0 );

// 4. admin never matched by e-mail
$r = t_flow( $oid_adm, 'lgmw-sso-test-adm@example.com' );
t( 'admin not matched by email', 'not_registered' === $r['error'] && '' === get_user_meta( $u_admin, 'lgmw_sso_oid', true ) );

// 4b. guest UPN never matched
$r = t_flow( '00000000-0000-0000-0000-000000000009', 'lgmw-sso-test-ed_example.com#EXT#@tenant.onmicrosoft.com' );
t( 'guest not matched', 'guest' === $r['error'] );

// 4c. transition expired
t_site( array( 'transition_until' => wp_date( 'Y-m-d', time() - DAY_IN_SECONDS ) ) );
$r = t_flow( $oid_ed, 'lgmw-sso-test-ed@example.com' );
t( 'transition expired', 'not_registered' === $r['error'] );

// 5. auto-create
t_site( array( 'auto_create' => true, 'default_role' => 'author' ) );
$r = t_flow( $oid_new, 'lgmw-sso-test-new@example.com' );
$new = get_user_by( 'email', 'lgmw-sso-test-new@example.com' );
t( 'created', $new && null !== $r['redirect'] && in_array( 'author', $new->roles, true ) && 'Erika Mustermann' === $new->display_name );
t( 'created linked', $new && $oid_new === get_user_meta( $new->ID, 'lgmw_sso_oid', true ) );
wp_set_current_user( 0 );
$r = t_flow( $oid_ed, 'lgmw-sso-test-ed@example.com' );
t( 'create refuses existing email', 'email_exists' === $r['error'] );

// 6. groups
$g1 = '99999999-0000-0000-0000-0000000000e1';
$g2 = '99999999-0000-0000-0000-0000000000e2';
$ga = '99999999-0000-0000-0000-0000000000ad';
t_site( array( 'auto_create' => false, 'groups' => array( array( $ga, 'Admins', 'administrator' ), array( $g1, 'Redaktion', 'editor' ), array( $g2, 'Autoren', 'author' ) ), 'no_group' => 'deny' ) );
$GLOBALS['fake']['groups'] = array( $g2 );
$r = t_flow( $oid_sub, 'x@example.com' );
t( 'group author', null !== $r['redirect'] && in_array( 'author', get_userdata( $u_sub )->roles, true ) );
wp_set_current_user( 0 );
$GLOBALS['fake']['groups'] = array( $g1, $g2 );
t_flow( $oid_sub, 'x@example.com' );
t( 'group priority editor', in_array( 'editor', get_userdata( $u_sub )->roles, true ) );
wp_set_current_user( 0 );
$GLOBALS['fake']['groups'] = array( $ga );
t_flow( $oid_sub, 'x@example.com' );
t( 'admin group ignored without switch', ! in_array( 'administrator', get_userdata( $u_sub )->roles, true ) );
wp_set_current_user( 0 );
$GLOBALS['fake']['groups'] = array();
$r = t_flow( $oid_sub, 'x@example.com' );
t( 'no group deny', 'no_group' === $r['error'] && 0 === get_current_user_id() );
t_site( array( 'no_group' => 'default', 'default_role' => 'subscriber' ) );
t_flow( $oid_sub, 'x@example.com' );
t( 'no group default role', in_array( 'subscriber', get_userdata( $u_sub )->roles, true ) );
wp_set_current_user( 0 );
$GLOBALS['fake']['graph_fail'] = true;
$r = t_flow( $oid_sub, 'x@example.com' );
t( 'graph failure refuses', 'groups_failed' === $r['error'] && 0 === get_current_user_id() );
$GLOBALS['fake']['graph_fail'] = false;

// 7. linked admin untouched without admin_by_group
LGMW_SSO_Accounts::link( $u_admin, $oid_adm, $tenant, 'test' );
$GLOBALS['fake']['groups'] = array( $g2 );
t_flow( $oid_adm, 'x@example.com' );
t( 'admin role untouched', in_array( 'administrator', get_userdata( $u_admin )->roles, true ) );
wp_set_current_user( 0 );

// 7b. admin_by_group on: group grants admin, losing it demotes
t_site( array( 'admin_by_group' => true ) );
LGMW_SSO_Accounts::link( $u_ed, $oid_ed, $tenant, 'test' );
$GLOBALS['fake']['groups'] = array( $ga );
t_flow( $oid_ed, 'x@example.com' );
t( 'admin by group', in_array( 'administrator', get_userdata( $u_ed )->roles, true ) );
wp_set_current_user( 0 );
$GLOBALS['fake']['groups'] = array( $g2 );
t_flow( $oid_ed, 'x@example.com' );
t( 'admin removed by group', in_array( 'author', get_userdata( $u_ed )->roles, true ) );
wp_set_current_user( 0 );

// 8. protected
t_site( array( 'protected' => array( $u_admin ) ) );
t_flow( $oid_adm, 'x@example.com' );
t( 'protected untouched', in_array( 'administrator', get_userdata( $u_admin )->roles, true ) );
wp_set_current_user( 0 );
t_site( array( 'groups' => array(), 'admin_by_group' => false, 'protected' => array() ) );

// 9. replay, cookie mismatch, cancel, token error
$r = t_flow( $oid_sub, 'x@example.com' );
wp_set_current_user( 0 );
$_GET = array( 'action' => 'lgmw-sso', 'state' => $r['state'], 'code' => 'code-123' );
try { LGMW_SSO_Login::callback(); $red = null; } catch ( T_Redirect $e ) { $red = $e->getMessage(); }
t( 'replay refused, cookie is gone', null === $red && 'state' === t_error() );
$sealed = LGMW_SSO_Settings::unseal( $GLOBALS['t_cookie'] );
t( 'cookie holds the state, not readable', is_array( $sealed ) && $sealed['state'] === $r['state'] && false === strpos( $GLOBALS['t_cookie'], $r['state'] ) );
t( 'cookie changed by hand is worthless', null === LGMW_SSO_Settings::unseal( substr( $GLOBALS['t_cookie'], 0, -4 ) . 'AAAA' ) );
foreach ( array( 'expired' => array( 'until' => time() - 1 ), 'state' => array( 'blog' => 999999 ) ) as $want => $change ) {
	$r = t_flow( $oid_sub, 'x@example.com', 'login', array(), function () use ( $change ) {
		$_COOKIE[ LGMW_SSO_Login::COOKIE ] = LGMW_SSO_Settings::seal( array_merge( LGMW_SSO_Settings::unseal( $_COOKIE[ LGMW_SSO_Login::COOKIE ] ), $change ) );
	} );
	t( 'cookie check: ' . key( $change ), null === $r['redirect'] && $want === $r['error'] );
}
$r = t_flow( $oid_sub, 'x@example.com', 'login', array( 'redirect' => admin_url( '?' . str_repeat( 'a', 3000 ) ) ) );
t( 'cookie stays under 4 KB', strlen( $GLOBALS['t_cookie'] ) < 3500 && null !== $r['redirect'] );
wp_set_current_user( 0 );
$r = t_flow( $oid_sub, 'x@example.com', 'login', array(), function () { $_COOKIE[ LGMW_SSO_Login::COOKIE ] = 'other'; } );
t( 'cookie mismatch', null === $r['redirect'] && 'state' === $r['error'] );
$r = t_flow( $oid_sub, 'x@example.com', 'login', array(), function () { unset( $_COOKIE[ LGMW_SSO_Login::COOKIE ] ); } );
t( 'cookie missing', 'state' === $r['error'] );
$r = t_flow( $oid_sub, 'x@example.com', 'login', array(), function () { $_GET['error'] = 'access_denied'; unset( $_GET['code'] ); } );
t( 'cancelled', 'cancelled' === $r['error'] );
$GLOBALS['fake']['token_fail'] = true;
$r = t_flow( $oid_sub, 'x@example.com' );
t( 'token error', 'failed' === $r['error'] );
$GLOBALS['fake']['token_fail'] = false;
$all  = LGMW_SSO_Log::all();
$last = end( $all );
t( 'log without description', false === strpos( $last['d'], 'secret' ) );
$r = t_flow( $oid_sub, 'x@example.com', 'login', array(), function () { $GLOBALS['fake']['sign_key'] = $GLOBALS['key2']; } );
t( 'forged token refused', null === $r['redirect'] && 'failed' === $r['error'] );
$GLOBALS['fake']['sign_key'] = $key1;

// redirect_to stays on site
wp_set_current_user( 0 );
$r = t_flow( $oid_sub, 'x@example.com', 'login', array( 'redirect' => '' ) );
t( 'redirect local', 0 === strpos( $r['redirect'], admin_url() ) || 0 === strpos( $r['redirect'], home_url() ) );
wp_set_current_user( 0 );

// 10. password lock
t_site( array( 'block_password' => true ) );
$res = wp_authenticate_username_password( null, 'lgmw-sso-test-sub', 'wrong' );
t( 'wrong password still wrong', is_wp_error( $res ) );
wp_set_password( 'Pass-1234-xyz', $u_sub );
$res = LGMW_SSO_Login::block_password( get_userdata( $u_sub ), 'lgmw-sso-test-sub', 'Pass-1234-xyz' );
t( 'password blocked for linked', is_wp_error( $res ) && $res->get_error_code() === 'lgmw_sso_password_blocked' );
wp_set_password( 'Pass-1234-xyz', $u_admin );
$res = LGMW_SSO_Login::block_password( get_userdata( $u_admin ), 'lgmw-sso-test-adm', 'Pass-1234-xyz' );
t( 'password ok for admin', $res instanceof WP_User );
t( 'reset blocked', false === apply_filters( 'allow_password_reset', true, $u_sub ) );
t( 'app passwords blocked', false === apply_filters( 'wp_is_application_passwords_available_for_user', true, get_userdata( $u_sub ) ) );
t_site( array( 'block_password' => false ) );

// 11. link mode
$u_link = t_user( 'lgmw-sso-test-link', 'lgmw-sso-test-link@example.com', 'editor' );
wp_set_current_user( $u_link );
$r = t_flow( '00000000-0000-0000-0000-000000000005', 'whatever@example.com', 'link' );
t( 'link own', null !== $r['redirect'] && '00000000-0000-0000-0000-000000000005' === get_user_meta( $u_link, 'lgmw_sso_oid', true ) );
$r = t_flow( $oid_sub, 'whatever@example.com', 'link' );
t( 'link taken', 'already_linked' === $r['error'] );
wp_set_current_user( $u_link );
$r = t_flow( '00000000-0000-0000-0000-000000000006', 'x@example.com', 'link', array(), function () { wp_set_current_user( 0 ); } );
t( 'link needs same user', 'state' === $r['error'] );

// 12. groups search mode
wp_set_current_user( $u_admin );
$r = t_flow( $oid_adm, 'x@example.com', 'groups', array( 'term' => 'Redak' ) );
$found = get_transient( 'lgmw_sso_found_' . $u_admin );
t( 'group search', null !== $r['redirect'] && isset( $found['groups'][0][1] ) && 'WP-Redaktion' === $found['groups'][0][1] );
t( 'group search scope', LGMW_SSO_Client::SCOPE_GROUPS === $GLOBALS['t_last_auth']['scope'] );
wp_set_current_user( $u_link );
$r = t_flow( $oid_adm, 'x@example.com', 'groups', array( 'term' => 'x' ) );
t( 'group search needs admin', 'state' === $r['error'] );
wp_set_current_user( 0 );

// 13. multisite: other site
if ( is_multisite() ) {
	$other = (int) get_sites( array( 'number' => 1, 'site__not_in' => array( get_current_blog_id() ), 'fields' => 'ids' ) )[0];
	switch_to_blog( $other );
	try {
		delete_option( LGMW_SSO_Settings::SITE );
		$GLOBALS['t_ms_ready'] = LGMW_SSO_Settings::ready();
		if ( LGMW_SSO_Settings::network_mode() ) {
			LGMW_SSO_Settings::save_site( array_merge( LGMW_SSO_Settings::site_defaults(), array( 'enabled' => true ) ) );
			$r = t_flow( $oid_sub, 'x@example.com' );
			t( 'ms no access without role', 'no_site_access' === $r['error'] && ! is_user_member_of_blog( $u_sub, $other ) );
			LGMW_SSO_Settings::save_site( array_merge( LGMW_SSO_Settings::site(), array( 'groups' => array( array( $g2, 'Autoren', 'author' ) ) ) ) );
			$GLOBALS['fake']['groups'] = array( $g2 );
			$r = t_flow( $oid_sub, 'x@example.com' );
			t( 'ms added by group', null !== $r['redirect'] && is_user_member_of_blog( $u_sub, $other ) );
			$u = new WP_User( $u_sub, '', $other );
			t( 'ms role on other site', in_array( 'author', $u->roles, true ) );
			wp_set_current_user( 0 );
		}
	} finally {
		restore_current_blog();
	}
	t( 'ms site disabled by default', false === $GLOBALS['t_ms_ready'] );
}

// 14. throttle: only failures that cost a request to Microsoft
for ( $i = 0; $i < 25; $i++ ) {
	$_COOKIE[ LGMW_SSO_Login::COOKIE ] = 'a';
	$_GET = array( 'action' => 'lgmw-sso', 'state' => 'b' );
	LGMW_SSO_Login::callback();
	$last_err = t_error();
}
t( 'requests without a state are not counted', 'state' === $last_err );
t_site( array( 'auto_create' => false, 'link_email' => false ) );
for ( $i = 0; $i < 25; $i++ ) {
	$r = t_flow( '00000000-0000-0000-0000-0000000000ef', 'nobody@example.com' );
}
t( 'refusals after a valid sign-in are not counted', 'not_registered' === $r['error'] );
$GLOBALS['fake']['token_fail'] = true;
for ( $i = 0; $i < 21; $i++ ) {
	$r = t_flow( $oid_sub, 'x@example.com' );
}
$GLOBALS['fake']['token_fail'] = false;
t( 'throttled after refused codes', 'throttled' === $r['error'] );

// ---- 15. regression tests for the pentest of 0.1.0 (20.12.2026) ----------------
$m = new ReflectionMethod( 'LGMW_SSO_Login', 'ip_key' );
if ( PHP_VERSION_ID < 80100 ) {
	$m->setAccessible( true );
}
$throttle_key = $m->invoke( null );
delete_site_transient( $throttle_key );
$GLOBALS['t_mails'] = array();
add_filter( 'pre_wp_mail', function ( $r, $atts ) {
	$GLOBALS['t_mails'][] = $atts;
	return true;
}, 10, 2 );
wp_set_current_user( 0 );
t_site( array( 'transition_until' => wp_date( 'Y-m-d', time() + DAY_IN_SECONDS ), 'groups' => array(), 'no_group' => 'default', 'auto_create' => false ) );

// M1: transition never links someone who administers another site, nor a non-member.
if ( is_multisite() ) {
	$other = (int) get_sites( array( 'number' => 1, 'site__not_in' => array( get_current_blog_id() ), 'fields' => 'ids' ) )[0];
	$u_m1  = wp_insert_user( array( 'user_login' => 'lgmw-sso-test-m1', 'user_email' => 'lgmw-sso-test-m1@example.com', 'user_pass' => wp_generate_password( 24 ) ) );
	remove_user_from_blog( $u_m1, get_current_blog_id() );
	add_user_to_blog( $other, $u_m1, 'administrator' );
	$r = t_flow( '00000000-0000-0000-0000-0000000000f1', 'lgmw-sso-test-m1@example.com' );
	t( 'M1 non-member admin elsewhere not linked', null === $r['redirect'] && '' === get_user_meta( $u_m1, 'lgmw_sso_oid', true ) );
	add_user_to_blog( get_current_blog_id(), $u_m1, 'subscriber' );
	$r = t_flow( '00000000-0000-0000-0000-0000000000f1', 'lgmw-sso-test-m1@example.com' );
	t( 'M1 member but admin elsewhere not linked', null === $r['redirect'] && '' === get_user_meta( $u_m1, 'lgmw_sso_oid', true ) );
	t( 'M1 admin anywhere', LGMW_SSO_Accounts::is_admin_anywhere( $u_m1 ) );
	wp_set_current_user( 0 );
}
// M1: no link is kept when the role check refuses the person.
$u_m1b = t_user( 'lgmw-sso-test-m1b', 'lgmw-sso-test-m1b@example.com', 'subscriber' );
t_site( array( 'groups' => array( array( $g1, 'Redaktion', 'editor' ) ), 'no_group' => 'deny' ) );
$GLOBALS['fake']['groups'] = array();
$r = t_flow( '00000000-0000-0000-0000-0000000000b1', 'lgmw-sso-test-m1b@example.com' );
t( 'M1 refused, no link kept', 'no_group' === $r['error'] && '' === get_user_meta( $u_m1b, 'lgmw_sso_oid', true ) );
t_site( array( 'groups' => array(), 'no_group' => 'default' ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000b1', 'lgmw-sso-test-m1b@example.com' );
t( 'M1 transition still works', null !== $r['redirect'] && '00000000-0000-0000-0000-0000000000b1' === get_user_meta( $u_m1b, 'lgmw_sso_oid', true ) );
t( 'N5 upn stored', 'lgmw-sso-test-m1b@example.com' === LGMW_SSO_Accounts::linked_upn( $u_m1b ) );
t( 'N5 mail on transition link', 1 === count( $GLOBALS['t_mails'] ) && 'lgmw-sso-test-m1b@example.com' === $GLOBALS['t_mails'][0]['to'] );
wp_set_current_user( 0 );

// 0.2.0: "Link by e-mail address" without end date, email claim only with xms_edov.
t_site( array( 'link_email' => true, 'transition_until' => '', 'auto_create' => false, 'groups' => array(), 'no_group' => 'default' ) );
t( 'L link_email on', LGMW_SSO_Settings::email_linking() && ! LGMW_SSO_Settings::transition_active() );
$u_le1 = t_user( 'lgmw-sso-test-le1', 'lgmw-sso-test-le1@example.com', 'subscriber' );
$r = t_flow( '00000000-0000-0000-0000-0000000000a1', 'lgmw-sso-test-le1@example.com' );
t( 'L always links by UPN', null !== $r['redirect'] && '00000000-0000-0000-0000-0000000000a1' === get_user_meta( $u_le1, 'lgmw_sso_oid', true ) );
wp_set_current_user( 0 );
$u_le2 = t_user( 'lgmw-sso-test-le2', 'lgmw-sso-test-le2@example.com', 'subscriber' );
$mail_le2 = function () { $GLOBALS['fake']['claims']['email'] = 'LGMW-SSO-TEST-LE2@example.com'; };
$r = t_flow( '00000000-0000-0000-0000-0000000000a2', 'other-upn@example.com', 'login', array(), $mail_le2 );
t( 'L email claim ignored without xms_edov', 'not_registered' === $r['error'] && '' === get_user_meta( $u_le2, 'lgmw_sso_oid', true ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000a2', 'other-upn@example.com', 'login', array(), function () use ( $mail_le2 ) { $mail_le2(); $GLOBALS['fake']['claims']['xms_edov'] = false; } );
t( 'L email claim ignored with xms_edov false', 'not_registered' === $r['error'] && '' === get_user_meta( $u_le2, 'lgmw_sso_oid', true ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000a2', 'other-upn@example.com', 'login', array(), function () use ( $mail_le2 ) { $mail_le2(); $GLOBALS['fake']['claims']['xms_edov'] = 'false'; } );
t( 'L email claim ignored with xms_edov "false"', 'not_registered' === $r['error'] );
$r = t_flow( '00000000-0000-0000-0000-0000000000a2', 'other-upn@example.com', 'login', array(), function () use ( $mail_le2 ) { $mail_le2(); $GLOBALS['fake']['claims']['xms_edov'] = true; } );
t( 'L email claim used with xms_edov true', null !== $r['redirect'] && '00000000-0000-0000-0000-0000000000a2' === get_user_meta( $u_le2, 'lgmw_sso_oid', true ) );
t( 'L stored user name is the UPN', 'other-upn@example.com' === LGMW_SSO_Accounts::linked_upn( $u_le2 ) );
wp_set_current_user( 0 );
$u_le3 = t_user( 'lgmw-sso-test-le3', 'lgmw-sso-test-le3@example.com', 'administrator' );
$r = t_flow( '00000000-0000-0000-0000-0000000000a3', 'lgmw-sso-test-le3@example.com', 'login', array(), function () { $GLOBALS['fake']['claims']['email'] = 'lgmw-sso-test-le3@example.com'; $GLOBALS['fake']['claims']['xms_edov'] = true; } );
t( 'L admin never linked by e-mail', 'not_registered' === $r['error'] && '' === get_user_meta( $u_le3, 'lgmw_sso_oid', true ) );
$u_le4 = t_user( 'lgmw-sso-test-le4', 'lgmw-sso-test-le4@example.com', 'subscriber' );
$r = t_flow( '00000000-0000-0000-0000-0000000000a4', 'lgmw-sso-test-le4@example.com', 'login', array(), function () { $GLOBALS['fake']['claims']['idp'] = 'https://sts.windows.net/99999999-9999-9999-9999-999999999999/'; $GLOBALS['fake']['claims']['email'] = 'lgmw-sso-test-le4@example.com'; $GLOBALS['fake']['claims']['xms_edov'] = true; } );
t( 'L guest never linked by e-mail', 'guest' === $r['error'] && '' === get_user_meta( $u_le4, 'lgmw_sso_oid', true ) );
// 0.3.0: administrators only with the extra switch, never super admins or admins of other sites.
t_site( array( 'link_email_admins' => true ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000a3', 'lgmw-sso-test-le3@example.com' );
t( 'L admin linked with switch', null !== $r['redirect'] && '00000000-0000-0000-0000-0000000000a3' === get_user_meta( $u_le3, 'lgmw_sso_oid', true ) );
t( 'L admin keeps role', in_array( 'administrator', get_userdata( $u_le3 )->roles, true ) );
wp_set_current_user( 0 );
if ( is_multisite() ) {
	$other = (int) get_sites( array( 'number' => 1, 'site__not_in' => array( get_current_blog_id() ), 'fields' => 'ids' ) )[0];
	$u_le5 = t_user( 'lgmw-sso-test-le5', 'lgmw-sso-test-le5@example.com', 'subscriber' );
	add_user_to_blog( $other, $u_le5, 'administrator' );
	$r = t_flow( '00000000-0000-0000-0000-0000000000a5', 'lgmw-sso-test-le5@example.com' );
	t( 'L admin of another site never linked', null === $r['redirect'] && '' === get_user_meta( $u_le5, 'lgmw_sso_oid', true ) );
	$u_le6 = t_user( 'lgmw-sso-test-le6', 'lgmw-sso-test-le6@example.com', 'administrator' );
	grant_super_admin( $u_le6 );
	$r = t_flow( '00000000-0000-0000-0000-0000000000a6', 'lgmw-sso-test-le6@example.com' );
	t( 'L super admin never linked', null === $r['redirect'] && '' === get_user_meta( $u_le6, 'lgmw_sso_oid', true ) );
	revoke_super_admin( $u_le6 );
	wp_set_current_user( 0 );
}
t_site( array( 'link_email_admins' => false ) );
t_site( array( 'link_email' => false ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000a4', 'lgmw-sso-test-le4@example.com' );
t( 'L off: not linked', 'not_registered' === $r['error'] && '' === get_user_meta( $u_le4, 'lgmw_sso_oid', true ) );
t_site( array( 'auto_create' => true ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000a4', 'lgmw-sso-test-le4@example.com' );
t( 'L off + create: email_exists', 'email_exists' === $r['error'] && '' === get_user_meta( $u_le4, 'lgmw_sso_oid', true ) );
t( 'L message points to the profile', false !== stripos( LGMW_SSO_Login::message( 'email_exists' ), 'passw' ) && false === stripos( LGMW_SSO_Login::message( 'email_exists' ), 'admin' ) );
t_site( array( 'auto_create' => false, 'transition_until' => wp_date( 'Y-m-d', time() + DAY_IN_SECONDS ) ) );
t( 'L old transition date still counts', LGMW_SSO_Settings::email_linking() );
t_site( array( 'transition_until' => wp_date( 'Y-m-d', time() - DAY_IN_SECONDS ) ) );
t( 'L expired transition date off', ! LGMW_SSO_Settings::email_linking() );
t_site( array( 'transition_until' => '' ) );
wp_set_current_user( 0 );
// M2: locked account answers the same for right and wrong password.
t_site( array( 'block_password' => true ) );
wp_set_password( 'Pass-1234-xyz', $u_sub );
$wrong = wp_authenticate( 'lgmw-sso-test-sub', 'wrong-password' );
$right = wp_authenticate( 'lgmw-sso-test-sub', 'Pass-1234-xyz' );
t( 'M2 wrong password: blocked code', is_wp_error( $wrong ) && 'lgmw_sso_password_blocked' === $wrong->get_error_code() );
t( 'M2 right password: same code', is_wp_error( $right ) && 'lgmw_sso_password_blocked' === $right->get_error_code() );
$by_mail = wp_authenticate( 'lgmw-sso-test-sub@example.com', 'wrong-password' );
t( 'M2 by e-mail: same code', is_wp_error( $by_mail ) && 'lgmw_sso_password_blocked' === $by_mail->get_error_code() );
t_user( 'lgmw-sso-test-plain', 'lgmw-sso-test-plain@example.com', 'author' );
$other_user = wp_authenticate( 'lgmw-sso-test-plain', 'wrong-password' );
t( 'M2 unlinked unaffected', is_wp_error( $other_user ) && 'lgmw_sso_password_blocked' !== $other_user->get_error_code() );
t_site( array( 'block_password' => false ) );

// M3: spam accounts and the lgmw_sso_allow_login filter.
if ( is_multisite() ) {
	$wpdb->update( $wpdb->users, array( 'spam' => 1 ), array( 'ID' => $u_sub ) );
	clean_user_cache( $u_sub );
	$r = t_flow( $oid_sub, 'x@example.com' );
	t( 'M3 spam refused', null === $r['redirect'] && 'no_site_access' === $r['error'] && 0 === get_current_user_id() );
	$wpdb->update( $wpdb->users, array( 'spam' => 0 ), array( 'ID' => $u_sub ) );
	clean_user_cache( $u_sub );
}
$deny = function () {
	return new WP_Error( 'x', 'no' );
};
add_filter( 'lgmw_sso_allow_login', $deny );
$r = t_flow( $oid_sub, 'x@example.com' );
t( 'M3 filter refuses', null === $r['redirect'] && 'no_site_access' === $r['error'] );
remove_filter( 'lgmw_sso_allow_login', $deny );
wp_set_current_user( 0 );

// M4: guests recognised by idp / acct, refused unless allowed, never matched by e-mail.
$c = t_base_claims( 'x', 'a@example.com', 'n' );
t( 'M4 member is no guest', ! LGMW_SSO_Accounts::is_guest( $c ) );
t( 'M4 idp of own tenant is no guest', ! LGMW_SSO_Accounts::is_guest( array_merge( $c, array( 'idp' => 'https://sts.windows.net/' . $tenant . '/' ) ) ) );
t( 'M4 idp other tenant is guest', LGMW_SSO_Accounts::is_guest( array_merge( $c, array( 'idp' => 'https://sts.windows.net/99999999-9999-9999-9999-999999999999/' ) ) ) );
t( 'M4 idp live.com is guest', LGMW_SSO_Accounts::is_guest( array_merge( $c, array( 'idp' => 'live.com' ) ) ) );
t( 'M4 acct 1 is guest', LGMW_SSO_Accounts::is_guest( array_merge( $c, array( 'acct' => 1 ) ) ) );
$guest = function () {
	$GLOBALS['fake']['claims']['idp'] = 'https://sts.windows.net/99999999-9999-9999-9999-999999999999/';
};
$u_g = t_user( 'lgmw-sso-test-guest', 'lgmw-sso-test-guest@example.com', 'subscriber' );
$r   = t_flow( '00000000-0000-0000-0000-0000000000c1', 'lgmw-sso-test-guest@example.com', 'login', array(), $guest );
t( 'M4 guest refused', 'guest' === $r['error'] && '' === get_user_meta( $u_g, 'lgmw_sso_oid', true ) );
t_site( array( 'allow_guests' => true ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000c1', 'lgmw-sso-test-guest@example.com', 'login', array(), $guest );
t( 'M4 allowed guest still not matched by e-mail', 'not_registered' === $r['error'] && '' === get_user_meta( $u_g, 'lgmw_sso_oid', true ) );
LGMW_SSO_Accounts::link( $u_g, '00000000-0000-0000-0000-0000000000c1', $tenant, 'test' );
$r = t_flow( '00000000-0000-0000-0000-0000000000c1', 'x@example.com', 'login', array(), $guest );
t( 'M4 linked guest allowed when switched on', null !== $r['redirect'] );
wp_set_current_user( 0 );
t_site( array( 'allow_guests' => false ) );
$r = t_flow( '00000000-0000-0000-0000-0000000000c1', 'x@example.com', 'login', array(), $guest );
t( 'M4 linked guest refused when off', 'guest' === $r['error'] );
wp_set_current_user( $u_link );
$r = t_flow( '00000000-0000-0000-0000-0000000000c2', 'x@example.com', 'link', array(), $guest );
t( 'M4 guest cannot link', 'guest' === $r['error'] );
wp_set_current_user( 0 );

// M5: the last administrator of a site is never demoted.
t( 'M5 not last admin here', ! LGMW_SSO_Accounts::last_admin( $u_admin ) );
if ( ! class_exists( 'LGMW_SSO_Admin' ) ) {
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-admin.php';
}
wp_set_current_user( $u_admin );
t_site( array( 'protected' => array(), 'admin_by_group' => false ) );
$_REQUEST = $_POST = array( '_wpnonce' => wp_create_nonce( 'lgmw_sso_save_site' ), 'enabled' => '1', 'admin_by_group' => '1', 'default_role' => 'subscriber', 'no_group' => 'default' );
try { LGMW_SSO_Admin::save_site(); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
t( 'M5 saver protected when admin_by_group on', in_array( $u_admin, LGMW_SSO_Settings::site()['protected'], true ) && false !== strpos( $to, 'protected-self=1' ) );
$_REQUEST = $_POST = array();
t_site( array( 'protected' => array(), 'admin_by_group' => false ) );
wp_set_current_user( 0 );

// N4: custom admin-like roles count as administrator, other roles survive.
add_role( 'lgmw_sso_test_mgr', 'Test Manager', array( 'read' => true, 'manage_options' => true ) );
add_role( 'lgmw_sso_test_extra', 'Test Extra', array( 'read' => true ) );
t( 'N4 custom role with manage_options is admin role', LGMW_SSO_Accounts::is_admin_role( 'lgmw_sso_test_mgr' ) );
t_site( array( 'default_role' => 'lgmw_sso_test_mgr' ) );
t( 'N4 admin-like default role refused', 'subscriber' === LGMW_SSO_Accounts::default_role() );
t_site( array( 'default_role' => 'subscriber', 'groups' => array( array( $g1, 'Mgr', 'lgmw_sso_test_mgr' ), array( $g2, 'Autoren', 'author' ) ), 'no_group' => 'default' ) );
$GLOBALS['fake']['groups'] = array( $g1, $g2 );
$su = new WP_User( $u_sub );
$su->set_role( 'subscriber' );
$su->add_role( 'lgmw_sso_test_extra' );
t_flow( $oid_sub, 'x@example.com' );
$roles = get_userdata( $u_sub )->roles;
t( 'N4 admin-like group role skipped', ! in_array( 'lgmw_sso_test_mgr', $roles, true ) && in_array( 'author', $roles, true ) );
t( 'N4 extra role kept', in_array( 'lgmw_sso_test_extra', $roles, true ) && ! in_array( 'subscriber', $roles, true ) );
wp_set_current_user( 0 );
t_site( array( 'groups' => array() ) );

// N2: state errors are not logged.
delete_site_transient( $throttle_key );
$before = count( LGMW_SSO_Log::all() );
$_COOKIE[ LGMW_SSO_Login::COOKIE ] = 'a';
$_GET = array( 'action' => 'lgmw-sso', 'state' => 'b' );
LGMW_SSO_Login::callback();
t( 'N2 state error not logged', 'state' === t_error() && count( LGMW_SSO_Log::all() ) === $before );

// N1: fixed window, later failures do not extend the lock.
$GLOBALS['fake']['token_fail'] = true;
for ( $i = 0; $i < 25; $i++ ) {
	t_flow( $oid_sub, 'x@example.com' );
	if ( 0 === $i ) {
		$until = get_site_transient( $throttle_key )['until'];
	}
}
$GLOBALS['fake']['token_fail'] = false;
$v = get_site_transient( $throttle_key );
t( 'N1 fixed window', is_array( $v ) && $v['until'] === $until && $v['n'] >= 20 );
delete_site_transient( $throttle_key );

// N5: linking needs the current password.
if ( ! class_exists( 'LGMW_SSO_Profile' ) ) {
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-profile.php';
}
wp_set_password( 'Link-Pass-987', $u_link );
wp_set_current_user( $u_link );
LGMW_SSO_Accounts::unlink( $u_link );
$_REQUEST = $_POST = array( '_lgmw_sso_link' => wp_create_nonce( 'lgmw_sso_link' ), 'lgmw_sso_pass' => 'falsch' );
try { LGMW_SSO_Profile::link(); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
t( 'N5 wrong password refused', false !== strpos( $to, 'lgmw-sso=badpass' ) );
$_REQUEST = $_POST = array( '_lgmw_sso_link' => wp_create_nonce( 'lgmw_sso_link' ), 'lgmw_sso_pass' => 'Link-Pass-987' );
try { LGMW_SSO_Profile::link(); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
t( 'N5 right password goes to Microsoft', 0 === strpos( $to, 'https://login.microsoftonline.com/' ) );
$_REQUEST = $_POST = array();
$GLOBALS['t_mails'] = array();
$r = t_flow( '00000000-0000-0000-0000-0000000000d1', 'lgmw-sso-test-link@example.com', 'link' );
t( 'N5 self link mails', null !== $r['redirect'] && 1 === count( $GLOBALS['t_mails'] ) && 'lgmw-sso-test-link@example.com' === LGMW_SSO_Accounts::linked_upn( $u_link ) );
wp_set_current_user( 0 );

// ---- 16. 0.4.0 -------------------------------------------------------------------
$oid4 = function ( $n ) {
	return '00000000-0000-0000-0004-' . str_pad( (string) $n, 12, '0', STR_PAD_LEFT );
};
$session = function ( $id ) {
	return wp_generate_auth_cookie( $id, time() + DAY_IN_SECONDS, 'logged_in', WP_Session_Tokens::get_instance( $id )->create( time() + DAY_IN_SECONDS ) );
};
$fresh = function ( array $changes ) {
	LGMW_SSO_Settings::save_site( array_merge( LGMW_SSO_Settings::site_defaults(), array( 'enabled' => true ), $changes ) );
	wp_set_current_user( 0 );
};
$GLOBALS['fake']['groups'] = array();

// Linking by e-mail address ends every other access.
$fresh( array( 'link_email' => true ) );
$u = t_user( 'lgmw-sso-test-r1', 'lgmw-sso-test-r1@example.com', 'subscriber' );
wp_set_password( 'Old-Pass-123', $u );
$old = $session( $u );
WP_Application_Passwords::create_new_application_password( $u, array( 'name' => 't' ) );
$GLOBALS['t_mails'] = array();
$r = t_flow( $oid4( 1 ), 'lgmw-sso-test-r1@example.com' );
t( '04 linked and signed in', null !== $r['redirect'] && get_current_user_id() === $u );
t( '04 old password void', ! wp_check_password( 'Old-Pass-123', get_userdata( $u )->user_pass, $u ) );
t( '04 old session void', false === wp_validate_auth_cookie( $old, 'logged_in' ) );
t( '04 application passwords gone', array() === WP_Application_Passwords::get_user_application_passwords( $u ) );
t( '04 mail mentions the password', 1 === count( $GLOBALS['t_mails'] ) && false !== stripos( $GLOBALS['t_mails'][0]['message'], 'passwor' ) );
$new_session = $session( $u );
wp_set_current_user( 0 );
$r = t_flow( $oid4( 1 ), 'lgmw-sso-test-r1@example.com' );
t( '04 later sign-ins keep sessions', null !== $r['redirect'] && $u === wp_validate_auth_cookie( $new_session, 'logged_in' ) );

// Self-changed address.
$u = t_user( 'lgmw-sso-test-r2', 'lgmw-sso-test-r2@example.com', 'subscriber' );
wp_set_current_user( $u );
$req = new WP_REST_Request( 'POST', '/wp/v2/users/me' );
$req->set_param( 'email', 'lgmw-sso-test-r2b@example.com' );
// Other plugins may refuse this request. Without them the address really changes.
remove_all_filters( 'rest_request_before_callbacks' );
rest_do_request( $req );
clean_user_cache( $u );
t( '04 address changed over REST, noted', 'lgmw-sso-test-r2b@example.com' === get_userdata( $u )->user_email && 'own_email' === get_user_meta( $u, 'lgmw_sso_manual', true ) );
wp_set_current_user( 0 );
$r = t_flow( $oid4( 2 ), 'lgmw-sso-test-r2b@example.com' );
t( '04 self-changed address not linked', 'not_registered' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $u ) );
$u_boss = t_user( 'lgmw-sso-test-boss', 'lgmw-sso-test-boss@example.com', 'administrator' );
if ( is_multisite() ) {
	grant_super_admin( $u_boss );
}
wp_set_current_user( $u_boss );
wp_update_user( array( 'ID' => $u, 'user_email' => 'lgmw-sso-test-r2c@example.com' ) );
wp_set_current_user( 0 );
$r = t_flow( $oid4( 2 ), 'lgmw-sso-test-r2c@example.com' );
t( '04 address set by an administrator is linked', null !== $r['redirect'] && LGMW_SSO_Accounts::is_linked( $u ) );
wp_set_current_user( 0 );

// UPN and e-mail address of two accounts.
$ua = t_user( 'lgmw-sso-test-r3', 'lgmw-sso-test-r3@example.com', 'subscriber' );
$ub = t_user( 'lgmw-sso-test-r4', 'lgmw-sso-test-r4@example.com', 'subscriber' );
$r  = t_flow( $oid4( 3 ), 'lgmw-sso-test-r3@example.com', 'login', array(), function () { $GLOBALS['fake']['claims']['email'] = 'lgmw-sso-test-r4@example.com'; $GLOBALS['fake']['claims']['xms_edov'] = true; } );
t( '04 two accounts refused', 'email_conflict' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $ua ) && ! LGMW_SSO_Accounts::has_link( $ub ) );

// A group that makes someone an administrator needs the switch as well.
$rows = array( array( $ga, 'IT', 'administrator' ), array( $g1, 'Redaktion', 'editor' ) );
$fresh( array( 'link_email' => true, 'admin_by_group' => true, 'groups' => $rows ) );
$GLOBALS['fake']['groups'] = array( $ga );
$r = t_flow( $oid4( 3 ), 'lgmw-sso-test-r3@example.com' );
t( '04 admin group without switch not linked', 'not_registered' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $ua ) );
t_site( array( 'link_email_admins' => true ) );
$r = t_flow( $oid4( 3 ), 'lgmw-sso-test-r3@example.com' );
t( '04 admin group with switch linked', null !== $r['redirect'] && in_array( 'administrator', get_userdata( $ua )->roles, true ) );
$GLOBALS['fake']['groups'] = array();

// Administrators and protected accounts.
$ua = t_user( 'lgmw-sso-test-r5', 'lgmw-sso-test-r5@example.com', 'administrator' );
$ub = t_user( 'lgmw-sso-test-r6', 'lgmw-sso-test-r6@example.com', 'administrator' );
$fresh( array( 'link_email' => true, 'link_email_admins' => true, 'protected' => array( $ub ), 'groups' => array( array( $g1, 'Redaktion', 'editor' ) ), 'no_group' => 'deny' ) );
$r = t_flow( $oid4( 5 ), 'lgmw-sso-test-r5@example.com' );
t( '04 administrator without a group not linked', 'no_group' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $ua ) );
$GLOBALS['fake']['groups'] = array( $g1 );
$GLOBALS['t_mails']        = array();
$r = t_flow( $oid4( 5 ), 'lgmw-sso-test-r5@example.com' );
t( '04 administrator with a group linked, role kept', null !== $r['redirect'] && in_array( 'administrator', get_userdata( $ua )->roles, true ) );
t( '04 site address told about it', in_array( get_option( 'admin_email' ), array_column( $GLOBALS['t_mails'], 'to' ), true ) && 2 === count( $GLOBALS['t_mails'] ) );
wp_set_current_user( 0 );
$r = t_flow( $oid4( 6 ), 'lgmw-sso-test-r6@example.com' );
t( '04 protected account never linked', 'not_registered' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $ub ) );
LGMW_SSO_Accounts::unlink( $ua );
$r = t_flow( $oid4( 5 ), 'lgmw-sso-test-r5@example.com' );
t( '04 removed link does not come back', 'not_registered' === $r['error'] && ! LGMW_SSO_Accounts::has_link( $ua ) );
LGMW_SSO_Accounts::link( $ua, $oid4( 5 ), $tenant, 'self' );
t( '04 linking again clears the note', '' === get_user_meta( $ua, 'lgmw_sso_manual', true ) );
$GLOBALS['fake']['groups'] = array();

// Former tenant: not locked, but not taken over by e-mail either.
$ua = t_user( 'lgmw-sso-test-r7', 'lgmw-sso-test-r7@example.com', 'subscriber' );
LGMW_SSO_Accounts::link( $ua, $oid4( 7 ), '99999999-2222-3333-4444-555555555555', 'test' );
$fresh( array( 'link_email' => true, 'block_password' => true ) );
t( '04 link to a former tenant does not lock', ! LGMW_SSO_Accounts::is_linked( $ua ) && ! LGMW_SSO_Login::password_locked( $ua ) );
$r = t_flow( $oid4( 8 ), 'lgmw-sso-test-r7@example.com' );
t( '04 link to a former tenant not replaced by e-mail', 'not_registered' === $r['error'] && $oid4( 7 ) === get_user_meta( $ua, 'lgmw_sso_oid', true ) );

// Filter before anything is created.
$fresh( array( 'auto_create' => true ) );
$asked = array();
$deny  = function ( $allow, $user ) use ( &$asked ) {
	$asked[] = $user->ID;
	return new WP_Error( 'x', 'no' );
};
add_filter( 'lgmw_sso_allow_login', $deny, 10, 2 );
$r = t_flow( $oid4( 9 ), 'lgmw-sso-test-r9@example.com' );
remove_filter( 'lgmw_sso_allow_login', $deny, 10 );
t( '04 filter refuses new account', 'no_site_access' === $r['error'] && array( 0 ) === $asked && ! email_exists( 'lgmw-sso-test-r9@example.com' ) );

// Networks decide about new users.
if ( is_multisite() ) {
	$app   = LGMW_SSO_Settings::app();
	$setting = get_site_option( 'add_new_users' );
	update_site_option( 'add_new_users', 0 );
	LGMW_SSO_Settings::save_app( array_merge( $app, array( 'create_users' => false ) ) );
	$r = t_flow( $oid4( 9 ), 'lgmw-sso-test-r9@example.com' );
	t( '04 network does not allow new users', 'not_registered' === $r['error'] && ! email_exists( 'lgmw-sso-test-r9@example.com' ) );
	update_site_option( 'add_new_users', 1 );
	t( '04 network setting allows it', LGMW_SSO_Accounts::creation_allowed() );
	update_site_option( 'add_new_users', $setting );
	LGMW_SSO_Settings::save_app( $app );
}
$r = t_flow( $oid4( 9 ), 'lgmw-sso-test-r9@example.com' );
t( '04 new account created', null !== $r['redirect'] && email_exists( 'lgmw-sso-test-r9@example.com' ) );
$r = t_flow( $oid4( 10 ), 'lgmw-sso-test-r9@example.com' );
$d = array_column( LGMW_SSO_Log::all(), 'd' );
t( '04 log names the account that has the address', 'email_exists' === $r['error'] && false !== strpos( end( $d ), ':' . email_exists( 'lgmw-sso-test-r9@example.com' ) ) );
wp_set_current_user( 0 );

// Joining a site.
if ( is_multisite() ) {
	$u = t_user( 'lgmw-sso-test-j1', 'lgmw-sso-test-j1@example.com', 'subscriber' );
	LGMW_SSO_Accounts::link( $u, $oid4( 11 ), $tenant, 'test' );
	remove_user_from_blog( $u, get_current_blog_id() );
	clean_user_cache( $u );
	$fresh( array( 'groups' => array( array( $g1, 'Redaktion', 'editor' ) ), 'default_role' => 'author' ) );
	$r = t_flow( $oid4( 11 ), 'x@example.com' );
	t( '04 no group, no joining', 'no_site_access' === $r['error'] && ! is_user_member_of_blog( $u ) );
	$no = function () {
		return new WP_Error( 'x', 'no' );
	};
	$GLOBALS['fake']['groups'] = array( $g1 );
	add_filter( 'can_add_user_to_blog', $no );
	$r = t_flow( $oid4( 11 ), 'x@example.com' );
	remove_filter( 'can_add_user_to_blog', $no );
	t( '04 joining refused by another plugin', 'no_site_access' === $r['error'] && 0 === get_current_user_id() );
	$r = t_flow( $oid4( 11 ), 'x@example.com' );
	t( '04 group joins', null !== $r['redirect'] && in_array( 'editor', get_userdata( $u )->roles, true ) );
	$GLOBALS['fake']['groups'] = array();
}

// Password lock counts in the whole network.
$u = t_user( 'lgmw-sso-test-n1', 'lgmw-sso-test-n1@example.com', 'editor' );
LGMW_SSO_Accounts::link( $u, $oid4( 12 ), $tenant, 'test' );
$fresh( array( 'block_password' => true ) );
if ( LGMW_SSO_Settings::network_mode() ) {
	switch_to_blog( $other );
	try {
		$there = array( LGMW_SSO_Login::password_locked( $u ), apply_filters( 'allow_password_reset', true, $u ) );
	} finally {
		restore_current_blog();
	}
	t( '04 locked on other sites too', array( true, false ) === $there );
	t( '04 super admin not locked', ! LGMW_SSO_Login::password_locked( $u_boss ) );
}
t_site( array( 'protected' => array( $u ) ) );
t( '04 protected account not locked', ! LGMW_SSO_Login::password_locked( $u ) );
t_site( array( 'protected' => array() ) );

// Same answer for locked and unknown accounts.
$say = function ( $x ) {
	$x = apply_filters( 'wp_login_errors', $x, '' );
	return wp_strip_all_tags( implode( '|', $x->get_error_messages() ) );
};
$texts = array(
	$say( new WP_Error( 'lgmw_sso_password_blocked', 'a' ) ),
	$say( new WP_Error( 'invalid_username', 'b' ) ),
	$say( new WP_Error( 'incorrect_password', 'c' ) ),
	$say( new WP_Error( 'invalid_email', 'd' ) ),
);
t( '04 same text on the login page', 1 === count( array_unique( $texts ) ) && '' !== $texts[0] );
t( '04 other errors stay', 'e' === $say( new WP_Error( 'empty_password', 'e' ) ) );
t( '04 same text for reset', $say( retrieve_password( 'lgmw-sso-test-n1' ) ) === $say( retrieve_password( 'lgmw-sso-test-nobody' ) ) );
$page               = $GLOBALS['pagenow'] ?? null;
$GLOBALS['pagenow'] = 'wp-login.php';
try { LGMW_SSO_Login::same_answer_reset( new WP_Error( 'no_password_reset', 'x' ) ); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
t( '04 reset ends on the usual page', false !== strpos( $to, 'checkemail=confirm' ) );
$GLOBALS['pagenow'] = $page;

// A locked person cannot remove the link; an administrator can.
$post = function ( $id ) {
	$_GET  = array();
	$_POST = $_REQUEST = array( 'user' => $id, '_wpnonce' => wp_create_nonce( 'lgmw_sso_unlink_' . $id ) );
	try { LGMW_SSO_Profile::unlink(); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
	$_POST = $_REQUEST = array();
	return $to;
};
wp_set_current_user( $u );
t( '04 locked person keeps the link', false !== strpos( $post( $u ), 'lgmw-sso=locked' ) && LGMW_SSO_Accounts::is_linked( $u ) );
wp_set_current_user( $u_boss );
t( '04 administrator removes it', false !== strpos( $post( $u ), 'lgmw-sso=unlinked' ) && ! LGMW_SSO_Accounts::has_link( $u ) );

// Switching the lock on ends sessions of linked accounts.
LGMW_SSO_Accounts::link( $u, $oid4( 12 ), $tenant, 'test' );
$fresh( array() );
$s1 = $session( $u );
$s2 = $session( $u_boss );
wp_set_current_user( $u_boss );
$_REQUEST = $_POST = array( '_wpnonce' => wp_create_nonce( 'lgmw_sso_save_site' ), 'enabled' => '1', 'block_password' => '1', 'default_role' => 'subscriber', 'no_group' => 'default' );
try { LGMW_SSO_Admin::save_site(); } catch ( T_Redirect $e ) { unset( $e ); }
$_REQUEST = $_POST = array();
t( '04 lock ends sessions of locked accounts only', false === wp_validate_auth_cookie( $s1, 'logged_in' ) && $u_boss === wp_validate_auth_cookie( $s2, 'logged_in' ) );

// Pause after five wrong passwords when linking.
$fresh( array() );
$u = t_user( 'lgmw-sso-test-p1', 'lgmw-sso-test-p1@example.com', 'subscriber' );
wp_set_password( 'Link-Pass-987', $u );
$failed = did_action( 'wp_login_failed' );
$try    = function ( $pass ) use ( $u ) {
	wp_set_current_user( $u );
	$_REQUEST = $_POST = array( '_lgmw_sso_link' => wp_create_nonce( 'lgmw_sso_link' ), 'lgmw_sso_pass' => $pass );
	try { LGMW_SSO_Profile::link(); $to = ''; } catch ( T_Redirect $e ) { $to = $e->getMessage(); }
	$_REQUEST = $_POST = array();
	return $to;
};
for ( $i = 0; $i < 5; $i++ ) {
	$to = $try( 'falsch' );
}
t( '04 five tries reported', false !== strpos( $to, 'badpass' ) && 5 === did_action( 'wp_login_failed' ) - $failed );
t( '04 then a pause, even for the right password', false !== strpos( $try( 'Link-Pass-987' ), 'lgmw-sso=wait' ) );
delete_site_transient( 'lgmw_sso_p_' . $u );
t( '04 works again afterwards', 0 === strpos( $try( 'Link-Pass-987' ), 'https://login.microsoftonline.com/' ) );
wp_set_current_user( 0 );

// Roles that can change the code are administrator roles; other plugins can add capabilities.
add_role( 'lgmw_sso_test_tech', 'Test Tech', array( 'read' => true, 'edit_plugins' => true ) );
add_role( 'lgmw_sso_test_lead', 'Test Lead', array( 'read' => true, 'lgmw_sso_test_cap' => true ) );
t( '04 edit_plugins is an administrator capability', LGMW_SSO_Accounts::is_admin_role( 'lgmw_sso_test_tech' ) && ! LGMW_SSO_Accounts::is_admin_role( 'editor' ) );
$caps = function ( $list ) {
	$list[] = 'lgmw_sso_test_cap';
	return $list;
};
$before = LGMW_SSO_Accounts::is_admin_role( 'lgmw_sso_test_lead' );
add_filter( 'lgmw_sso_admin_caps', $caps );
t( '04 capability added by filter', ! $before && LGMW_SSO_Accounts::is_admin_role( 'lgmw_sso_test_lead' ) );
remove_filter( 'lgmw_sso_admin_caps', $caps );

// Last administrator on a site with many accounts.
$cap = $wpdb->get_blog_prefix() . 'capabilities';
for ( $i = 0; $i < 201; $i++ ) {
	$n = sprintf( '0-lgmw-sso-test-%03d', $i );
	$wpdb->insert( $wpdb->users, array( 'user_login' => $n, 'user_pass' => '!', 'user_nicename' => $n, 'user_email' => $n . '@example.com', 'user_registered' => '2026-01-01 00:00:00', 'display_name' => $n ) );
	$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $wpdb->insert_id, 'meta_key' => $cap, 'meta_value' => 'a:1:{s:10:"subscriber";b:1;}' ) );
}
t( '04 other administrators found among many accounts', ! LGMW_SSO_Accounts::last_admin( $u_admin ) );

// Log: failures do not push out changes. Nothing is written when the button is clicked.
LGMW_SSO_Log::add( 'role', 1, 'MARKER' );
for ( $i = 0; $i < 210; $i++ ) {
	LGMW_SSO_Log::add( 'error', 0, 'x' . $i );
}
$log   = LGMW_SSO_Log::all();
$kinds = array_count_values( array_map( array( 'LGMW_SSO_Log', 'kind' ), array_column( $log, 'e' ) ) );
t( '04 log keeps changes', in_array( 'MARKER', array_column( $log, 'd' ), true ) && LGMW_SSO_Log::MAX === $kinds['failure'] );
t( '04 log keeps the order', array_column( $log, 't' ) === ( function ( $t ) { sort( $t ); return $t; } )( array_column( $log, 't' ) ) );
try { LGMW_SSO_Login::begin( 'login' ); } catch ( T_Redirect $e ) { unset( $e ); }
t( '04 start writes nothing', 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE '%lgmw\\_sso\\_s\\_%'" ) );

// One IPv6 network counts as one address, IPv4 stays separate.
$key = function ( $ip ) use ( $m ) {
	$_SERVER['REMOTE_ADDR'] = $ip;
	return $m->invoke( null );
};
$ip = $_SERVER['REMOTE_ADDR'] ?? null;
t( '04 IPv6 /64', $key( '2001:db8::1' ) === $key( '2001:db8::ffff:1' ) && $key( '2001:db8::1' ) !== $key( '2001:db8:0:1::1' ) );
t( '04 IPv4', $key( '192.0.2.1' ) !== $key( '192.0.2.2' ) && $key( '::ffff:192.0.2.1' ) === $key( '192.0.2.1' ) );
$_SERVER['REMOTE_ADDR'] = $ip;

// Redirect URI change, privacy tools, GUID with a line break.
LGMW_SSO_Settings::remember_redirect_uri();
$none = LGMW_SSO_Settings::former_redirect_uri();
$move = function ( $url ) {
	return str_replace( 'wp-login.php', 'anmelden/', $url );
};
add_filter( 'site_url', $move );
$gone = LGMW_SSO_Settings::former_redirect_uri();
remove_filter( 'site_url', $move );
t( '04 changed redirect URI noticed', '' === $none && false !== strpos( $gone, 'wp-login.php' ) );
if ( ! class_exists( 'LGMW_SSO_Privacy' ) ) {
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-privacy.php';
}
$u = t_user( 'lgmw-sso-test-d1', 'lgmw-sso-test-d1@example.com', 'subscriber' );
LGMW_SSO_Accounts::link( $u, $oid4( 13 ), $tenant, 'test', 'd1@example.com' );
$ex = LGMW_SSO_Privacy::export( 'lgmw-sso-test-d1@example.com' );
$er = LGMW_SSO_Privacy::erase( 'lgmw-sso-test-d1@example.com' );
t( '04 privacy export and erasure', 'd1@example.com' === $ex['data'][0]['data'][0]['value'] && $er['items_removed'] && ! LGMW_SSO_Accounts::has_link( $u ) );
t( '04 GUID with line break refused', ! LGMW_SSO_Settings::is_guid( $tenant . "\n" ) );

// login screen button
$_REQUEST = array( 'redirect_to' => array( 'x' ) );
t( '04 redirect_to as a list', false !== strpos( LGMW_SSO_Login::button( '' ), 'action=lgmw-sso-start' ) );
$_REQUEST = array();
t( 'button shown', false !== strpos( LGMW_SSO_Login::button( '' ), 'action=lgmw-sso-start' ) );
$_REQUEST = array( 'redirect_to' => 'https://evil.example.org/' );
t( 'button drops foreign redirect', false === strpos( LGMW_SSO_Login::button( '' ), 'evil' ) );

// ---- done ------------------------------------------------------------------------
ob_end_clean();
$wpdb->query( 'ROLLBACK' );
$wpdb->query( 'SET autocommit = 1' );
wp_cache_flush();

echo 'OK: ' . $GLOBALS['t_ok'] . ', FAILED: ' . count( $GLOBALS['t_fail'] ) . "\n";
foreach ( $GLOBALS['t_fail'] as $f ) {
	echo "  - $f\n";
}
