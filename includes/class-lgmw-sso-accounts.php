<?php
defined( 'ABSPATH' ) || exit;

/**
 * Finding, linking and creating WordPress users, and roles from groups.
 *
 * Identity is oid + tid. The e-mail address is only used once, to find the
 * account on the first Microsoft sign-in, and only if the site switched that
 * on. Never for guests. Administrators of this site only if that is switched
 * on as well; never super admins or administrators of another site.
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

	public static function link( $user_id, $oid, $tid, $how, $upn = '' ) {
		update_user_meta( $user_id, self::META_OID, strtolower( $oid ) );
		update_user_meta( $user_id, self::META_TID, strtolower( $tid ) );
		update_user_meta( $user_id, self::META_INFO, array(
			't'    => time(),
			'how'  => $how,
			'upn'  => substr( sanitize_text_field( (string) $upn ), 0, 200 ),
			'blog' => get_current_blog_id(),
		) );
	}

	/** Microsoft user name for display (stored when linking). */
	public static function linked_upn( $user_id ) {
		$info = get_user_meta( $user_id, self::META_INFO, true );
		return is_array( $info ) && ! empty( $info['upn'] ) ? (string) $info['upn'] : '';
	}

	public static function upn( array $claims ) {
		return isset( $claims['preferred_username'] ) && is_string( $claims['preferred_username'] ) ? strtolower( trim( $claims['preferred_username'] ) ) : '';
	}

	/**
	 * B2B guests: their preferred_username is the home address, not the #EXT# UPN,
	 * so the user name alone does not tell. The idp claim is only present when the
	 * account comes from another tenant or a personal Microsoft account; acct = 1
	 * (optional claim) says the same.
	 */
	public static function is_guest( array $claims ) {
		if ( isset( $claims['acct'] ) && 1 === (int) $claims['acct'] ) {
			return true;
		}
		if ( false !== strpos( self::upn( $claims ), '#ext#' ) ) {
			return true;
		}
		if ( ! isset( $claims['idp'] ) || ! is_string( $claims['idp'] ) || '' === $claims['idp'] ) {
			return false;
		}
		$idp  = strtolower( rtrim( $claims['idp'], '/' ) );
		$tid  = strtolower( (string) ( $claims['tid'] ?? '' ) );
		$home = array(
			strtolower( rtrim( (string) ( $claims['iss'] ?? '' ), '/' ) ),
			'https://sts.windows.net/' . $tid,
			'https://login.microsoftonline.com/' . $tid . '/v2.0',
		);
		return ! in_array( $idp, $home, true );
	}

	public static function unlink( $user_id ) {
		delete_user_meta( $user_id, self::META_OID );
		delete_user_meta( $user_id, self::META_TID );
		delete_user_meta( $user_id, self::META_INFO );
	}

	/** Capabilities that make a role an administrator role for this plugin. */
	const ADMIN_CAPS = array( 'manage_options', 'promote_users', 'edit_users', 'create_users', 'delete_users', 'manage_network' );

	/** administrator, or any custom role that can manage the site or its users. */
	public static function is_admin_role( $slug ) {
		if ( 'administrator' === $slug ) {
			return true;
		}
		$role = get_role( $slug );
		if ( ! $role ) {
			return false;
		}
		foreach ( self::ADMIN_CAPS as $cap ) {
			if ( $role->has_cap( $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/** Admins on this site (or super admins) are handled with extra care. */
	public static function is_admin_user( $user_id ) {
		if ( is_multisite() && is_super_admin( $user_id ) ) {
			return true;
		}
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return false;
		}
		foreach ( (array) $user->roles as $r ) {
			if ( self::is_admin_role( $r ) ) {
				return true;
			}
		}
		foreach ( self::ADMIN_CAPS as $cap ) {
			if ( user_can( $user, $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/** Admin on this or any other site of the network. */
	public static function is_admin_anywhere( $user_id ) {
		if ( self::is_admin_user( $user_id ) ) {
			return true;
		}
		if ( ! is_multisite() ) {
			return false;
		}
		foreach ( array_keys( get_blogs_of_user( $user_id, true ) ) as $blog ) {
			switch_to_blog( $blog );
			try {
				$admin = self::is_admin_user( $user_id );
			} finally {
				restore_current_blog();
			}
			if ( $admin ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Addresses Microsoft vouches for. The user name (UPN) of a member always
	 * ends in a domain verified in the tenant. The email claim comes from the
	 * mail attribute, which admins can set freely, so it only counts when the
	 * optional claim xms_edov says its domain is verified.
	 *
	 * @return string[]
	 */
	public static function verified_addresses( array $claims ) {
		$out = array();
		$upn = self::upn( $claims );
		if ( '' !== $upn && is_email( $upn ) ) {
			$out[] = $upn;
		}
		$edov = $claims['xms_edov'] ?? null;
		if ( ( true === $edov || 'true' === $edov || 1 === $edov || '1' === $edov ) && isset( $claims['email'] ) && is_string( $claims['email'] ) ) {
			$mail = strtolower( trim( $claims['email'] ) );
			if ( is_email( $mail ) && ! in_array( $mail, $out, true ) ) {
				$out[] = $mail;
			}
		}
		return $out;
	}

	/**
	 * Find an existing, unlinked account by e-mail address (see verified_addresses()).
	 * Only if the site switched it on, only members of this site, never guests.
	 * Administrators only with the extra switch, and only if they administer no
	 * other site and are no super admin: one site's setting must not open up
	 * accounts that hold rights elsewhere. The caller links only after the role
	 * check passed.
	 */
	public static function match_by_email( array $claims ) {
		if ( ! LGMW_SSO_Settings::email_linking() || self::is_guest( $claims ) ) {
			return 0;
		}
		foreach ( self::verified_addresses( $claims ) as $address ) {
			$user = get_user_by( 'email', $address );
			if ( ! $user || self::is_linked( $user->ID ) ) {
				continue;
			}
			if ( is_multisite() && ! is_user_member_of_blog( $user->ID, get_current_blog_id() ) ) {
				continue;
			}
			if ( ! self::is_admin_anywhere( $user->ID ) || self::admin_link_allowed( $user->ID ) ) {
				return (int) $user->ID;
			}
		}
		return 0;
	}

	/** May this administrator be linked by e-mail on the current site? */
	public static function admin_link_allowed( $user_id ) {
		if ( ! LGMW_SSO_Settings::site()['link_email_admins'] ) {
			return false;
		}
		if ( ! is_multisite() ) {
			return true;
		}
		if ( is_super_admin( $user_id ) ) {
			return false;
		}
		$here = get_current_blog_id();
		foreach ( array_keys( get_blogs_of_user( $user_id, true ) ) as $blog ) {
			if ( (int) $blog === $here ) {
				continue;
			}
			switch_to_blog( $blog );
			try {
				$admin = self::is_admin_user( $user_id );
			} finally {
				restore_current_blog();
			}
			if ( $admin ) {
				return false;
			}
		}
		return true;
	}

	/** @return int|WP_Error */
	public static function create( array $claims, $role ) {
		$upn   = self::upn( $claims );
		$email = is_email( $upn ) ? $upn : '';
		if ( '' === $email || false !== strpos( $upn, '#ext#' ) ) {
			return new WP_Error( 'lgmw_sso', 'no_email' );
		}
		if ( email_exists( $email ) ) {
			// Someone already uses this address. Its owner links it in their profile.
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
			if ( self::is_admin_role( $row[2] ) && ! $site['admin_by_group'] ) {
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
		return ( get_role( $r ) && ! self::is_admin_role( $r ) ) ? $r : 'subscriber';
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
		$old  = array_values( (array) $user->roles );
		if ( in_array( $role, $old, true ) && 1 === count( array_intersect( $old, self::managed_roles() ) ) ) {
			return true;
		}
		if ( self::is_admin_user( $user_id ) && ! self::is_admin_role( $role ) && self::last_admin( $user_id ) ) {
			// Never leave a site without an administrator.
			LGMW_SSO_Log::add( 'error', $user_id, 'last_admin_kept' );
			return true;
		}
		$was_admin = self::is_admin_user( $user_id );
		// Only roles this plugin hands out are replaced; other roles (shop, forum ...) stay.
		foreach ( array_intersect( $old, self::managed_roles() ) as $r ) {
			if ( $r !== $role ) {
				$user->remove_role( $r );
			}
		}
		if ( ! in_array( $role, $old, true ) ) {
			$user->add_role( $role );
		}
		LGMW_SSO_Log::add( 'role', $user_id, implode( ',', $old ) . ' > ' . $role );
		if ( $was_admin && ! self::is_admin_user( $user_id ) ) {
			// Other sessions of a demoted admin end now, not when their cookie runs out.
			WP_Session_Tokens::get_instance( $user_id )->destroy_all();
		}
		return true;
	}

	/** Roles the group table may set: everything in the table, the default role and the core roles. */
	public static function managed_roles() {
		$site  = LGMW_SSO_Settings::site();
		$roles = array( 'administrator', 'editor', 'author', 'contributor', 'subscriber', $site['default_role'] );
		foreach ( $site['groups'] as $row ) {
			$roles[] = $row[2];
		}
		return array_values( array_unique( $roles ) );
	}

	/** Is this user the only administrator of the current site? */
	public static function last_admin( $user_id ) {
		foreach ( get_users( array( 'fields' => 'ID', 'number' => 200, 'exclude' => array( (int) $user_id ) ) ) as $other ) {
			if ( self::is_admin_user( (int) $other ) ) {
				return false;
			}
		}
		return true;
	}
}
