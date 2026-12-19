<?php
defined( 'ABSPATH' ) || exit;

/**
 * Talks to login.microsoftonline.com and graph.microsoft.com. Server side only.
 */
class LGMW_SSO_Client {

	const LOGIN = 'https://login.microsoftonline.com/';
	const GRAPH = 'https://graph.microsoft.com/v1.0/';

	const SCOPE_LOGIN  = 'openid profile email User.Read';
	const SCOPE_GROUPS = 'openid profile GroupMember.Read.All';

	public static function authorize_url( $state, $nonce, $verifier, $scope, $login_hint = '' ) {
		$app  = LGMW_SSO_Settings::app();
		$args = array(
			'client_id'             => $app['client_id'],
			'response_type'         => 'code',
			'response_mode'         => 'query',
			'redirect_uri'          => LGMW_SSO_Settings::redirect_uri(),
			'scope'                 => $scope,
			'state'                 => $state,
			'nonce'                 => $nonce,
			'code_challenge'        => self::b64url( hash( 'sha256', $verifier, true ) ),
			'code_challenge_method' => 'S256',
		);
		if ( $app['select_account'] ) {
			$args['prompt'] = 'select_account';
		}
		if ( '' !== $login_hint ) {
			$args['login_hint'] = $login_hint;
		}
		return self::LOGIN . rawurlencode( strtolower( $app['tenant_id'] ) ) . '/oauth2/v2.0/authorize?' . http_build_query( $args, '', '&', PHP_QUERY_RFC3986 );
	}

	/**
	 * @return array|WP_Error Token response (id_token, access_token).
	 */
	public static function redeem_code( $code, $verifier, $scope ) {
		$app = LGMW_SSO_Settings::app();
		$res = self::request( self::LOGIN . rawurlencode( strtolower( $app['tenant_id'] ) ) . '/oauth2/v2.0/token', array(
			'method'  => 'POST',
			'headers' => array( 'Content-Type' => 'application/x-www-form-urlencoded' ),
			'body'    => array(
				'client_id'     => $app['client_id'],
				'client_secret' => LGMW_SSO_Settings::secret(),
				'grant_type'    => 'authorization_code',
				'code'          => $code,
				'redirect_uri'  => LGMW_SSO_Settings::redirect_uri(),
				'code_verifier' => $verifier,
				'scope'         => $scope,
			),
		) );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		if ( 200 !== $res['code'] || empty( $res['json']['id_token'] ) || ! is_string( $res['json']['id_token'] ) ) {
			// Only the error code from Microsoft, never the description (may echo request data).
			$err = isset( $res['json']['error'] ) && is_string( $res['json']['error'] ) ? sanitize_key( $res['json']['error'] ) : 'http_' . $res['code'];
			return new WP_Error( 'lgmw_sso_token_endpoint', $err );
		}
		return $res['json'];
	}

	/**
	 * Public key for a key ID. JWKS is cached for a day; an unknown kid
	 * triggers one refresh, at most every five minutes.
	 *
	 * @return OpenSSLAsymmetricKey|resource|WP_Error
	 */
	public static function signing_key( $tenant, $kid ) {
		$cache = 'lgmw_sso_jwks_' . md5( strtolower( $tenant ) );
		$keys  = get_site_transient( $cache );

		if ( ! is_array( $keys ) || ! isset( $keys[ $kid ] ) ) {
			$lock = $cache . '_r';
			if ( is_array( $keys ) && get_site_transient( $lock ) ) {
				return new WP_Error( 'lgmw_sso_token', 'kid' );
			}
			set_site_transient( $lock, 1, 5 * MINUTE_IN_SECONDS );
			$fresh = self::fetch_jwks( $tenant );
			if ( is_wp_error( $fresh ) ) {
				return $fresh;
			}
			$keys = $fresh;
			set_site_transient( $cache, $keys, DAY_IN_SECONDS );
			if ( ! isset( $keys[ $kid ] ) ) {
				return new WP_Error( 'lgmw_sso_token', 'kid' );
			}
		}

		$pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split( $keys[ $kid ], 64, "\n" ) . "-----END CERTIFICATE-----\n";
		$key = openssl_pkey_get_public( $pem );
		return false === $key ? new WP_Error( 'lgmw_sso_token', 'key' ) : $key;
	}

	/** @return array|WP_Error kid => base64 DER certificate */
	private static function fetch_jwks( $tenant ) {
		$res = self::request( self::LOGIN . rawurlencode( strtolower( $tenant ) ) . '/discovery/v2.0/keys', array( 'method' => 'GET' ) );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		if ( 200 !== $res['code'] || empty( $res['json']['keys'] ) || ! is_array( $res['json']['keys'] ) ) {
			return new WP_Error( 'lgmw_sso_jwks', 'http_' . $res['code'] );
		}
		$out = array();
		foreach ( $res['json']['keys'] as $k ) {
			if ( ! is_array( $k ) || ( $k['kty'] ?? '' ) !== 'RSA' || empty( $k['kid'] ) || ! is_string( $k['kid'] ) ) {
				continue;
			}
			if ( isset( $k['use'] ) && 'sig' !== $k['use'] ) {
				continue;
			}
			if ( empty( $k['x5c'][0] ) || ! is_string( $k['x5c'][0] ) || ! preg_match( '#^[A-Za-z0-9+/=]+$#', $k['x5c'][0] ) ) {
				continue;
			}
			$out[ $k['kid'] ] = $k['x5c'][0];
		}
		return $out ? $out : new WP_Error( 'lgmw_sso_jwks', 'empty' );
	}

	/**
	 * Which of the given group IDs the signed-in user belongs to (transitively).
	 * Needs only User.Read. Max 20 IDs per call.
	 *
	 * @return string[]|WP_Error
	 */
	public static function member_of( $access_token, array $group_ids ) {
		$hits = array();
		foreach ( array_chunk( array_values( array_unique( $group_ids ) ), 20 ) as $chunk ) {
			$res = self::request( self::GRAPH . 'me/checkMemberGroups', array(
				'method'  => 'POST',
				'headers' => array(
					'Authorization' => 'Bearer ' . $access_token,
					'Content-Type'  => 'application/json',
				),
				'body'    => wp_json_encode( array( 'groupIds' => $chunk ) ),
			) );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
			if ( 200 !== $res['code'] || ! isset( $res['json']['value'] ) || ! is_array( $res['json']['value'] ) ) {
				return new WP_Error( 'lgmw_sso_graph', 'http_' . $res['code'] );
			}
			foreach ( $res['json']['value'] as $id ) {
				if ( LGMW_SSO_Settings::is_guid( $id ) ) {
					$hits[] = strtolower( $id );
				}
			}
		}
		return $hits;
	}

	/**
	 * Group search by display name, for the settings page.
	 *
	 * @return array|WP_Error list of [ id, name ]
	 */
	public static function search_groups( $access_token, $term ) {
		$term = trim( str_replace( array( '"', '\\' ), '', $term ) );
		$url  = self::GRAPH . 'groups?' . http_build_query( array(
			'$search' => '"displayName:' . $term . '"',
			'$select' => 'id,displayName',
			'$orderby' => 'displayName',
			'$top'    => 50,
			'$count'  => 'true',
		), '', '&', PHP_QUERY_RFC3986 );
		$res = self::request( $url, array(
			'method'  => 'GET',
			'headers' => array(
				'Authorization'    => 'Bearer ' . $access_token,
				'ConsistencyLevel' => 'eventual',
			),
		) );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		if ( 200 !== $res['code'] || ! isset( $res['json']['value'] ) || ! is_array( $res['json']['value'] ) ) {
			return new WP_Error( 'lgmw_sso_graph', 'http_' . $res['code'] );
		}
		$out = array();
		foreach ( $res['json']['value'] as $g ) {
			if ( is_array( $g ) && LGMW_SSO_Settings::is_guid( $g['id'] ?? '' ) ) {
				$out[] = array( strtolower( $g['id'] ), substr( sanitize_text_field( (string) ( $g['displayName'] ?? '' ) ), 0, 200 ) );
			}
		}
		return $out;
	}

	/** @return array|WP_Error [ code => int, json => array|null ] */
	private static function request( $url, array $args ) {
		$args = array_merge( array(
			'timeout'             => 10,
			'redirection'         => 0,
			'limit_response_size' => 512 * KB_IN_BYTES,
			'user-agent'          => 'LGMW-SSO/' . LGMW_SSO_VERSION . '; WordPress',
		), $args );
		$res = wp_safe_remote_request( $url, $args );
		if ( is_wp_error( $res ) ) {
			return new WP_Error( 'lgmw_sso_http', 'unreachable' );
		}
		$json = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		return array(
			'code' => (int) wp_remote_retrieve_response_code( $res ),
			'json' => is_array( $json ) ? $json : null,
		);
	}

	public static function b64url( $bin ) {
		return rtrim( strtr( base64_encode( $bin ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}
}
