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
LGMW_SSO_Settings::save_app( array( 'tenant_id' => $tenant, 'client_id' => $client, 'button_text' => '', 'select_account' => true ) );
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
	$p->setAccessible( true );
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
	$_COOKIE[ LGMW_SSO_Login::COOKIE ] = $q['state'];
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
t( 'guest not matched', 'not_registered' === $r['error'] );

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
$_COOKIE[ LGMW_SSO_Login::COOKIE ] = $r['state'];
$_GET = array( 'action' => 'lgmw-sso', 'state' => $r['state'], 'code' => 'code-123' );
try { LGMW_SSO_Login::callback(); $red = null; } catch ( T_Redirect $e ) { $red = $e->getMessage(); }
t( 'replay refused', null === $red && 'expired' === t_error() );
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

// 14. throttle
for ( $i = 0; $i < 21; $i++ ) {
	$_COOKIE[ LGMW_SSO_Login::COOKIE ] = 'a';
	$_GET = array( 'action' => 'lgmw-sso', 'state' => 'b' );
	LGMW_SSO_Login::callback();
	$last_err = t_error();
}
t( 'throttled', 'throttled' === $last_err );

// login screen button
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
