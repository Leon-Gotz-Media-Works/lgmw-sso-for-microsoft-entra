<?php
defined( 'ABSPATH' ) || exit;

/**
 * ID token checks. RS256 only, keys from the tenant's JWKS (x5c).
 */
class LGMW_SSO_JWT {

	const LEEWAY = 300;

	public static function b64url_decode( $s ) {
		$s = strtr( $s, '-_', '+/' );
		$s .= str_repeat( '=', ( 4 - strlen( $s ) % 4 ) % 4 );
		$out = base64_decode( $s, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		return false === $out ? null : $out;
	}

	/**
	 * @param string $jwt       Raw ID token.
	 * @param string $tenant    Expected tenant GUID.
	 * @param string $client_id Expected audience.
	 * @param string $nonce     Nonce sent with the request.
	 * @return array|WP_Error Claims.
	 */
	public static function verify_id_token( $jwt, $tenant, $client_id, $nonce ) {
		if ( ! is_string( $jwt ) || substr_count( $jwt, '.' ) !== 2 || strlen( $jwt ) > 16000 ) {
			return new WP_Error( 'lgmw_sso_token', 'malformed' );
		}
		list( $h64, $p64, $s64 ) = explode( '.', $jwt );

		$header = json_decode( (string) self::b64url_decode( $h64 ), true );
		$claims = json_decode( (string) self::b64url_decode( $p64 ), true );
		$sig    = self::b64url_decode( $s64 );
		if ( ! is_array( $header ) || ! is_array( $claims ) || null === $sig ) {
			return new WP_Error( 'lgmw_sso_token', 'malformed' );
		}
		if ( ( $header['alg'] ?? '' ) !== 'RS256' || empty( $header['kid'] ) || ! is_string( $header['kid'] ) ) {
			return new WP_Error( 'lgmw_sso_token', 'alg' );
		}

		$key = LGMW_SSO_Client::signing_key( $tenant, $header['kid'] );
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		$ok = openssl_verify( $h64 . '.' . $p64, $sig, $key, OPENSSL_ALGO_SHA256 );
		if ( 1 !== $ok ) {
			return new WP_Error( 'lgmw_sso_token', 'signature' );
		}

		$now = time();
		$iss = 'https://login.microsoftonline.com/' . strtolower( $tenant ) . '/v2.0';

		if ( ! isset( $claims['iss'] ) || ! is_string( $claims['iss'] ) || strtolower( $claims['iss'] ) !== $iss ) {
			return new WP_Error( 'lgmw_sso_token', 'iss' );
		}
		if ( ! isset( $claims['tid'] ) || ! is_string( $claims['tid'] ) || strtolower( $claims['tid'] ) !== strtolower( $tenant ) ) {
			return new WP_Error( 'lgmw_sso_token', 'tid' );
		}
		$aud = $claims['aud'] ?? null;
		if ( is_array( $aud ) ? ! in_array( $client_id, $aud, true ) : $aud !== $client_id ) {
			return new WP_Error( 'lgmw_sso_token', 'aud' );
		}
		if ( ! isset( $claims['exp'] ) || ! is_numeric( $claims['exp'] ) || (int) $claims['exp'] < $now - self::LEEWAY ) {
			return new WP_Error( 'lgmw_sso_token', 'exp' );
		}
		if ( isset( $claims['nbf'] ) && ( ! is_numeric( $claims['nbf'] ) || (int) $claims['nbf'] > $now + self::LEEWAY ) ) {
			return new WP_Error( 'lgmw_sso_token', 'nbf' );
		}
		if ( isset( $claims['iat'] ) && ( ! is_numeric( $claims['iat'] ) || (int) $claims['iat'] > $now + self::LEEWAY ) ) {
			return new WP_Error( 'lgmw_sso_token', 'iat' );
		}
		if ( ! isset( $claims['nonce'] ) || ! is_string( $claims['nonce'] ) || ! hash_equals( $nonce, $claims['nonce'] ) ) {
			return new WP_Error( 'lgmw_sso_token', 'nonce' );
		}
		if ( ! isset( $claims['oid'] ) || ! LGMW_SSO_Settings::is_guid( $claims['oid'] ) ) {
			return new WP_Error( 'lgmw_sso_token', 'oid' );
		}
		return $claims;
	}
}
