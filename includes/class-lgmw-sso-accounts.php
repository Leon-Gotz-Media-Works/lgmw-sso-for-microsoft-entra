<?php
defined( 'ABSPATH' ) || exit;

/**
 * Finding, linking and creating WordPress users, and roles from groups.
 *
 * Identity is oid + tid. The e-mail address is only used once, in the
 * optional transition mode, and never for administrators.
 */
class LGMW_SSO_Accounts {

	const META_OID  = 'lgmw_sso_oid';
	const META_TID  = 'lgmw_sso_tid';
	const META_INFO = 'lgmw_sso_linked';

	public static function find_linked( $oid, $tid ) {
		$ids = get_users( array(
			'blog_id'    => 0,
			'fields'     => 'ID',
			'number'     => 2,
			'meta_query' => array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
				'relation' => 'AND',
				array( 'key' => self::META_OID, 'value' => strtolower( $oid ) ),
				array( 'key' => self::META_TID, 'value' => strtolower( $tid ) ),
			),
		) );
		// Two users with the same identity must not happen; refuse rather than guess.
		return 1 === count( $ids ) ? (int) $ids[0] : ( count( $ids ) > 1 ? -1 : 0 );
	}

	public static function is_linked( $user_id ) {
		return '' !== (string) get_user_meta( $user_id, self::META_OID, true );
	}

	public static function link( $user_id, $oid, $tid, $how ) {
		update_user_meta( $user_id, self::META_OID, strtolower( $oid ) );
		update_user_meta( $user_id, self::META_TID, strtolower( $tid ) );
		update_user_meta( $user_id, self::META_INFO, array( 't' => time(), 'how' => $how ) );
	}

	public static function unlink( $user_id ) {
		delete_user_meta( $user_id, self::META_OID );
		delete_user_meta( $user_id, self::META_TID );
		delete_user_meta( $user_id, self::META_INFO );
	}

	/** Admins on this site (or super admins) are handled with extra care. */
	public static function is_admin_user( $user_id ) {
		if ( is_multisite() && is_super_admin( $user_id ) ) {
			return true;
		}
		$user = get_userdata( $user_id );
		return $user && ( in_array( 'administrator', (array) $user->roles, true ) || user_can( $user, 'manage_options' ) );
	}

	/**
	 * Transition mode: link an existing, unlinked, non-admin account whose
	 * e-mail equals the UPN. Guests (#EXT#) are never matched.
	 */
	public static function match_by_upn( array $claims ) {
		if ( ! LGMW_SSO_Settings::transition_active() ) {
			return 0;
		}
		$upn = isset( $claims['preferred_username'] ) && is_string( $claims['preferred_username'] ) ? strtolower( trim( $claims['preferred_username'] ) ) : '';
		if ( '' === $upn || false !== strpos( $upn, '#ext#' ) || ! is_email( $upn ) ) {
			return 0;
		}
		$user = get_user_by( 'email', $upn );
		if ( ! $user || self::is_linked( $user->ID ) || self::is_admin_user( $user->ID ) ) {
			return 0;
		}
		return (int) $user->ID;
	}

	/** @return int|WP_Error */
	public static function create( array $claims, $role ) {
		$upn   = isset( $claims['preferred_username'] ) && is_string( $claims['preferred_username'] ) ? strtolower( trim( $claims['preferred_username'] ) ) : '';
		$email = is_email( $upn ) ? $upn : '';
		if ( '' === $email || false !== strpos( $upn, '#ext#' ) ) {
			return new WP_Error( 'lgmw_sso', 'no_email' );
		}
		if ( email_exists( $email ) ) {
			// Someone already uses this address. An admin has to link it.
			return new WP_Error( 'lgmw_sso', 'email_exists' );
		}

		$base = sanitize_user( strstr( $email, '@', true ), true );
		$base = '' !== $base ? substr( $base, 0, 50 ) : 'user';
		$login = $base;
		for ( $i = 2; username_exists( $login ); $i++ ) {
			$login = $base . '-' . $i;
		}

		$name = isset( $claims['name'] ) && is_string( $claims['name'] ) ? sanitize_text_field( $claims['name'] ) : '';
		$pass = wp_generate_password( 32, true, true );

		if ( is_multisite() ) {
			$id = wpmu_create_user( $login, $pass, $email );
			if ( ! $id ) {
				return new WP_Error( 'lgmw_sso', 'create_failed' );
			}
			add_user_to_blog( get_current_blog_id(), $id, $role );
		} else {
			$id = wp_insert_user( array(
				'user_login' => $login,
				'user_pass'  => $pass,
				'user_email' => $email,
				'role'       => $role,
			) );
			if ( is_wp_error( $id ) ) {
				return new WP_Error( 'lgmw_sso', 'create_failed' );
			}
		}
		if ( '' !== $name ) {
			wp_update_user( array( 'ID' => $id, 'display_name' => $name, 'nickname' => $name ) );
		}
		return (int) $id;
	}

	/**
	 * Role from the group table. First matching row wins (table order = priority).
	 *
	 * @param string[]|null $hits Group IDs the user is in, null if no groups are configured.
	 * @return string|null Role slug, '' for "keep as is", null for "no access".
	 */
	public static function role_from_groups( $hits ) {
		$site = LGMW_SSO_Settings::site();
		if ( null === $hits ) {
			return '';
		}
		foreach ( $site['groups'] as $row ) {
			if ( ! in_array( strtolower( $row[0] ), $hits, true ) ) {
				continue;
			}
			if ( 'administrator' === $row[2] && ! $site['admin_by_group'] ) {
				continue;
			}
			if ( get_role( $row[2] ) ) {
				return $row[2];
			}
		}
		return 'default' === $site['no_group'] ? self::default_role() : null;
	}

	public static function default_role() {
		$r = LGMW_SSO_Settings::site()['default_role'];
		return ( 'administrator' !== $r && get_role( $r ) ) ? $r : 'subscriber';
	}

	/** Users whose roles we never change. */
	public static function untouchable( $user_id ) {
		$site = LGMW_SSO_Settings::site();
		if ( in_array( (int) $user_id, array_map( 'intval', $site['protected'] ), true ) ) {
			return true;
		}
		if ( is_multisite() && is_super_admin( $user_id ) ) {
			return true;
		}
		// Without "admin by group" the plugin keeps its hands off administrators.
		return ! $site['admin_by_group'] && self::is_admin_user( $user_id );
	}

	/**
	 * Make sure the user may use this site and has the role the groups say.
	 *
	 * @param string|null $role Result of role_from_groups().
	 * @return true|WP_Error
	 */
	public static function apply_role( $user_id, $role ) {
		$blog   = get_current_blog_id();
		$member = ! is_multisite() || is_user_member_of_blog( $user_id, $blog );

		if ( self::untouchable( $user_id ) ) {
			return $member ? true : new WP_Error( 'lgmw_sso', 'no_site_access' );
		}

		if ( null === $role ) {
			return new WP_Error( 'lgmw_sso', 'no_group' );
		}

		if ( ! $member ) {
			$site = LGMW_SSO_Settings::site();
			// Joining a site needs either a group role or "create accounts" switched on.
			if ( '' === $role && ! $site['auto_create'] ) {
				return new WP_Error( 'lgmw_sso', 'no_site_access' );
			}
			$role = '' === $role ? self::default_role() : $role;
			add_user_to_blog( $blog, $user_id, $role );
			LGMW_SSO_Log::add( 'added_to_site', $user_id, $role );
			return true;
		}

		if ( '' === $role ) {
			return true;
		}

		$user = new WP_User( $user_id );
		$old  = (array) $user->roles;
		if ( array( $role ) !== array_values( $old ) ) {
			$user->set_role( $role );
			LGMW_SSO_Log::add( 'role', $user_id, implode( ',', $old ) . ' > ' . $role );
		}
		return true;
	}
}
