<?php
defined( 'ABSPATH' ) || exit;

/**
 * Settings screens. Site: Settings > Microsoft Entra ID.
 * Network-activated: the app registration moves to Network Admin > Settings.
 */
class LGMW_SSO_Admin {


	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'network_admin_menu', array( __CLASS__, 'network_menu' ) );
		add_action( 'admin_post_lgmw_sso_save_site', array( __CLASS__, 'save_site' ) );
		add_action( 'admin_post_lgmw_sso_save_app', array( __CLASS__, 'save_app' ) );
		add_action( 'admin_post_lgmw_sso_find_groups', array( __CLASS__, 'find_groups' ) );
		add_action( 'admin_notices', array( __CLASS__, 'expiry_notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'expiry_notice' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( LGMW_SSO_FILE ), array( __CLASS__, 'action_link' ) );
		add_filter( 'network_admin_plugin_action_links_' . plugin_basename( LGMW_SSO_FILE ), array( __CLASS__, 'network_action_link' ) );
	}

	public static function menu() {
		add_options_page( __( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ), __( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ), 'manage_options', 'lgmw-sso', array( __CLASS__, 'site_page' ) );
	}

	public static function network_menu() {
		if ( LGMW_SSO_Settings::network_mode() ) {
			add_submenu_page( 'settings.php', __( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ), __( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ), 'manage_network_options', 'lgmw-sso', array( __CLASS__, 'network_page' ) );
		}
	}

	public static function action_link( $links ) {
		array_unshift( $links, '<a href="' . esc_url( LGMW_SSO_Settings::page_url() ) . '">' . esc_html__( 'Settings', 'lgmw-sso-for-microsoft-entra' ) . '</a>' );
		return $links;
	}

	public static function network_action_link( $links ) {
		array_unshift( $links, '<a href="' . esc_url( LGMW_SSO_Settings::network_page_url() ) . '">' . esc_html__( 'Settings', 'lgmw-sso-for-microsoft-entra' ) . '</a>' );
		return $links;
	}

	// ---- pages -----------------------------------------------------------

	public static function network_page() {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			return;
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ) . '</h1>';
		self::notice();
		echo '<p>' . esc_html__( 'Here you connect the network with your Microsoft organization. This is done once and applies to all sites. Each site then switches Microsoft sign-in on by itself and decides which groups get which role.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		self::app_form( true );
		self::sites_table();
		echo '</div>';
	}

	public static function site_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s = LGMW_SSO_Settings::site();
		echo '<div class="wrap"><h1>' . esc_html__( 'Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ) . '</h1>';
		self::notice();
		echo '<p>' . esc_html__( 'People sign in to this site with their Microsoft work account instead of a separate WordPress password.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		self::status();

		if ( ! LGMW_SSO_Settings::network_mode() ) {
			self::app_form( false );
		}

		$roles    = self::roles();
		$complete = LGMW_SSO_Settings::app_complete();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="lgmw_sso_save_site">';
		wp_nonce_field( 'lgmw_sso_save_site' );

		echo '<h2>' . esc_html__( 'Sign-in on this site', 'lgmw-sso-for-microsoft-entra' ) . '</h2><table class="form-table" role="presentation">';
		self::row_check( 'enabled', __( 'Microsoft sign-in', 'lgmw-sso-for-microsoft-entra' ), __( 'Show the "Sign in with Microsoft" button on the login page', 'lgmw-sso-for-microsoft-entra' ), $s['enabled'], __( 'Existing accounts are linked by their owners under Users > Profile, or automatically by e-mail address (see below).', 'lgmw-sso-for-microsoft-entra' ) );
		$create = __( 'Without this, only people whose WordPress account is already linked can sign in. New accounts get their role from the groups below, otherwise the default role.', 'lgmw-sso-for-microsoft-entra' );
		if ( is_multisite() ) {
			$create .= ' ' . __( 'People with an account on another site of the network can join this site if this is switched on or if they are in one of the groups.', 'lgmw-sso-for-microsoft-entra' );
		}
		if ( ! LGMW_SSO_Accounts::creation_allowed() ) {
			$create .= ' ' . ( LGMW_SSO_Settings::network_mode()
				? __( 'Currently no new accounts are created: a network administrator has to allow it under Network Admin > Settings > Microsoft Entra ID.', 'lgmw-sso-for-microsoft-entra' )
				: __( 'Currently no new accounts are created: a network administrator has to allow sites to add new users under Network Admin > Settings.', 'lgmw-sso-for-microsoft-entra' ) );
		}
		self::row_check( 'auto_create', __( 'New accounts', 'lgmw-sso-for-microsoft-entra' ), __( 'Create an account on first sign-in if none is linked yet', 'lgmw-sso-for-microsoft-entra' ), $s['auto_create'], $create );

		echo '<tr><th scope="row"><label for="lgmw-sso-default-role">' . esc_html__( 'Default role', 'lgmw-sso-for-microsoft-entra' ) . '</label></th><td><select id="lgmw-sso-default-role" name="default_role">';
		foreach ( $roles as $slug => $name ) {
			if ( LGMW_SSO_Accounts::is_admin_role( $slug ) ) {
				continue;
			}
			echo '<option value="' . esc_attr( $slug ) . '"' . selected( $s['default_role'], $slug, false ) . '>' . esc_html( $name ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'For new accounts, and for people in none of the groups below if that is allowed.', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';

		$lock = __( 'Recommended once everybody is linked. For these accounts, password reset and application passwords are switched off as well. Switching it on signs them out once, and only administrators can remove their link.', 'lgmw-sso-for-microsoft-entra' );
		if ( LGMW_SSO_Settings::network_mode() ) {
			$lock .= ' ' . __( 'The password is the same on all sites of the network, so it is then locked on every site for the members of this one.', 'lgmw-sso-for-microsoft-entra' );
		}
		self::row_check( 'block_password', __( 'Password sign-in', 'lgmw-sso-for-microsoft-entra' ), __( 'Linked accounts must sign in with Microsoft (does not apply to administrators and protected accounts)', 'lgmw-sso-for-microsoft-entra' ), $s['block_password'], $lock );

		self::row_check( 'link_email', __( 'Existing accounts', 'lgmw-sso-for-microsoft-entra' ), __( 'Link by e-mail address on first Microsoft sign-in', 'lgmw-sso-for-microsoft-entra' ), LGMW_SSO_Settings::email_linking(), __( 'Someone who signs in with Microsoft for the first time is linked to the existing account whose e-mail address equals their Microsoft user name (for example name@example.com). Only for members of your organization who already belong to this site. Administrators are left out unless you switch that on below; they can always link their account themselves in their profile. The person gets an e-mail about the link.', 'lgmw-sso-for-microsoft-entra' ) );
		echo '<tr><th scope="row"></th><td><p class="description">' . esc_html__( 'After this the account belongs to the Microsoft account: the previous WordPress password, open sessions and application passwords stop working. Protected accounts, accounts whose link was removed and people who changed their e-mail address themselves are not linked this way, only in the profile.', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';
		echo '<tr><th scope="row"></th><td><p class="description">' . esc_html__( 'If the e-mail address in Microsoft differs from the user name, it is used as well, but only if Microsoft confirms that its domain is verified. For that, add the optional claim xms_edov to the ID token in the app registration (Token configuration).', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';
		self::row_check( 'link_email_admins', __( 'Administrators', 'lgmw-sso-for-microsoft-entra' ), __( 'Link accounts with administrator rights by e-mail address as well', 'lgmw-sso-for-microsoft-entra' ), $s['link_email_admins'], __( 'Only together with the setting above. Caution: whoever may edit users in Microsoft 365 (for example a user administrator) could give a Microsoft account the user name of an administrator here and would then be an administrator of this site. Switch this on only if you trust everyone with these rights in Microsoft, and off again once the administrators are linked. Super admins and administrators of other sites of the network are never linked this way.', 'lgmw-sso-for-microsoft-entra' ) . ' ' . __( 'Without this, people whose group would make them an administrator are not linked by e-mail address either.', 'lgmw-sso-for-microsoft-entra' ) );
		self::row_check( 'allow_guests', __( 'Guests', 'lgmw-sso-for-microsoft-entra' ), __( 'Allow guest accounts from other organizations', 'lgmw-sso-for-microsoft-entra' ), $s['allow_guests'], __( 'Off (recommended): only members of your own organization can sign in. Guests invited in Entra are refused, even if they are in one of the groups. Guests are never linked by e-mail address.', 'lgmw-sso-for-microsoft-entra' ) );
		echo '</table>';

		// Groups.
		echo '<h2>' . esc_html__( 'Roles from Entra groups', 'lgmw-sso-for-microsoft-entra' ) . '</h2>';
		echo '<p>' . esc_html__( 'Optional. If you add groups here, the role is checked on every sign-in. The first matching row wins, so put the group with the most rights at the top. Without any rows, roles stay as they are set in WordPress.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th style="width:70px">' . esc_html__( 'Order', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Group', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Role', 'lgmw-sso-for-microsoft-entra' ) . '</th><th style="width:80px">' . esc_html__( 'Remove', 'lgmw-sso-for-microsoft-entra' ) . '</th></tr></thead><tbody>';
		foreach ( $s['groups'] as $i => $row ) {
			echo '<tr><td><input type="number" class="small-text" name="groups[' . (int) $i . '][order]" value="' . (int) ( $i + 1 ) . '" aria-label="' . esc_attr__( 'Order', 'lgmw-sso-for-microsoft-entra' ) . '"></td>';
			echo '<td><input type="text" class="regular-text" name="groups[' . (int) $i . '][name]" value="' . esc_attr( $row[1] ) . '" aria-label="' . esc_attr__( 'Name', 'lgmw-sso-for-microsoft-entra' ) . '"><br><code>' . esc_html( $row[0] ) . '</code><input type="hidden" name="groups[' . (int) $i . '][id]" value="' . esc_attr( $row[0] ) . '"></td>';
			echo '<td>' . self::role_select( 'groups[' . (int) $i . '][role]', $row[2], $roles ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in role_select
			echo '<td><input type="checkbox" name="groups[' . (int) $i . '][remove]" value="1" aria-label="' . esc_attr__( 'Remove', 'lgmw-sso-for-microsoft-entra' ) . '"></td></tr>';
		}
		if ( ! $s['groups'] ) {
			echo '<tr><td colspan="4">' . esc_html__( 'No groups yet. Use the search below to add one.', 'lgmw-sso-for-microsoft-entra' ) . '</td></tr>';
		}
		echo '</tbody></table>';

		echo '<h3>' . esc_html__( 'Add groups', 'lgmw-sso-for-microsoft-entra' ) . '</h3>';
		if ( $complete ) {
			// The search field belongs to the separate form below (form attribute), so it can sit here.
			echo '<p><input type="search" form="lgmw-sso-find" name="term" class="regular-text" required maxlength="100" aria-label="' . esc_attr__( 'Group name', 'lgmw-sso-for-microsoft-entra' ) . '" placeholder="' . esc_attr__( 'Group name', 'lgmw-sso-for-microsoft-entra' ) . '"> ';
			echo '<button type="submit" form="lgmw-sso-find" class="button">' . esc_html__( 'Search at Microsoft', 'lgmw-sso-for-microsoft-entra' ) . '</button></p>';
			echo '<p class="description">' . esc_html__( 'You will be sent to Microsoft briefly and come back here with the results. The app needs the permission GroupMember.Read.All with admin consent (see the guide on the app registration page).', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'Available once the app registration is complete.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		}

		$found = get_transient( 'lgmw_sso_found_' . get_current_user_id() );
		if ( is_array( $found ) && isset( $_GET['lgmw-sso-found'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<h4>' . esc_html__( 'Search results', 'lgmw-sso-for-microsoft-entra' ) . '</h4>';
			if ( isset( $found['error'] ) ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The groups could not be loaded. The app probably lacks the permission GroupMember.Read.All or the admin consent for it.', 'lgmw-sso-for-microsoft-entra' ) . '</p></div>';
			} elseif ( empty( $found['groups'] ) ) {
				echo '<p>' . esc_html__( 'No groups found. The search looks for names that start with the words you entered.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
			} else {
				echo '<p><strong>' . esc_html__( 'Tick the groups you want, choose a role and click "Save changes" at the bottom.', 'lgmw-sso-for-microsoft-entra' ) . '</strong></p>';
				echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th style="width:70px">' . esc_html__( 'Add', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Group', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Role', 'lgmw-sso-for-microsoft-entra' ) . '</th></tr></thead><tbody>';
				foreach ( $found['groups'] as $j => $g ) {
					echo '<tr><td><input type="checkbox" name="add[' . (int) $j . '][on]" value="1" aria-label="' . esc_attr__( 'Add', 'lgmw-sso-for-microsoft-entra' ) . '"><input type="hidden" name="add[' . (int) $j . '][id]" value="' . esc_attr( $g[0] ) . '"><input type="hidden" name="add[' . (int) $j . '][name]" value="' . esc_attr( $g[1] ) . '"></td>';
					echo '<td>' . esc_html( $g[1] ) . '<br><code>' . esc_html( $g[0] ) . '</code></td>';
					echo '<td>' . self::role_select( 'add[' . (int) $j . '][role]', 'subscriber', $roles ) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				}
				echo '</tbody></table>';
			}
		}

		echo '<details style="margin:1em 0"><summary>' . esc_html__( 'Add a group by its object ID instead', 'lgmw-sso-for-microsoft-entra' ) . '</summary>';
		echo '<p class="description">' . esc_html__( 'In the Microsoft Entra admin center under Groups > All groups, open the group and copy the object ID.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		echo '<p><input type="text" class="regular-text code" name="new_id" placeholder="00000000-0000-0000-0000-000000000000" aria-label="' . esc_attr__( 'Object ID of the group', 'lgmw-sso-for-microsoft-entra' ) . '"> ';
		echo '<input type="text" class="regular-text" name="new_name" placeholder="' . esc_attr__( 'Name (for you)', 'lgmw-sso-for-microsoft-entra' ) . '" aria-label="' . esc_attr__( 'Name', 'lgmw-sso-for-microsoft-entra' ) . '"> ';
		echo self::role_select( 'new_role', 'subscriber', $roles ) . '</p></details>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped

		echo '<table class="form-table" role="presentation">';
		echo '<tr><th scope="row"><label for="lgmw-sso-no-group">' . esc_html__( 'In no group', 'lgmw-sso-for-microsoft-entra' ) . '</label></th><td><select id="lgmw-sso-no-group" name="no_group">';
		echo '<option value="default"' . selected( $s['no_group'], 'default', false ) . '>' . esc_html__( 'Give the default role', 'lgmw-sso-for-microsoft-entra' ) . '</option>';
		echo '<option value="deny"' . selected( $s['no_group'], 'deny', false ) . '>' . esc_html__( 'Refuse sign-in', 'lgmw-sso-for-microsoft-entra' ) . '</option>';
		echo '</select><p class="description">' . esc_html__( 'What happens to people who are in none of the groups above. Only applies once groups are set up.', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';
		self::row_check( 'admin_by_group', __( 'Administrators', 'lgmw-sso-for-microsoft-entra' ), __( 'Allow groups to grant and remove the Administrator role', 'lgmw-sso-for-microsoft-entra' ), $s['admin_by_group'], __( 'Off (recommended): groups never make anyone an administrator, and existing administrators are left alone. When switched on, you are added to the protected accounts if none of them is an administrator, so that you cannot lock yourself out.', 'lgmw-sso-for-microsoft-entra' ) );
		echo '<tr><th scope="row">' . esc_html__( 'Protected accounts', 'lgmw-sso-for-microsoft-entra' ) . '</th><td>';
		foreach ( get_users( array( 'role' => 'administrator', 'number' => 100, 'fields' => array( 'ID', 'display_name', 'user_login' ) ) ) as $u ) {
			echo '<label style="display:block"><input type="checkbox" name="protected[]" value="' . (int) $u->ID . '"' . checked( in_array( (int) $u->ID, array_map( 'intval', $s['protected'] ), true ), true, false ) . '> ' . esc_html( $u->display_name . ' (' . $u->user_login . ')' ) . '</label>';
		}
		echo '<p class="description">' . esc_html__( 'Roles of these accounts are never changed, they can always use their password and they are never linked by e-mail address. Keep at least one emergency administrator here.', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';
		echo '</table>';

		submit_button( __( 'Save changes', 'lgmw-sso-for-microsoft-entra' ) );
		echo '</form>';

		if ( $complete ) {
			echo '<form id="lgmw-sso-find" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="lgmw_sso_find_groups">';
			wp_nonce_field( 'lgmw_sso_find_groups', '_lgmw_sso_find', false );
			echo '</form>';
		}

		self::log_table();
		echo '</div>';
	}

	/** Checklist with the next step, so nobody has to guess what is missing. */
	private static function status() {
		$app      = LGMW_SSO_Settings::app();
		$ids      = LGMW_SSO_Settings::is_guid( $app['tenant_id'] ) && LGMW_SSO_Settings::is_guid( $app['client_id'] );
		$secret   = '' !== LGMW_SSO_Settings::secret();
		$enabled  = LGMW_SSO_Settings::site()['enabled'];
		$network  = LGMW_SSO_Settings::network_mode();
		$app_url  = LGMW_SSO_Settings::app_page_url();
		$linked   = count( get_users( array(
			'fields'   => 'ID',
			'meta_key' => LGMW_SSO_Accounts::META_OID, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
			'number'   => 10000,
		) ) );

		$items = array(
			array( $ids, __( 'Tenant and client ID entered', 'lgmw-sso-for-microsoft-entra' ) ),
			array( $secret, __( 'Client secret stored', 'lgmw-sso-for-microsoft-entra' ) ),
			array( $enabled, __( 'Sign-in switched on for this site', 'lgmw-sso-for-microsoft-entra' ) ),
		);
		echo '<div class="card" style="max-width:900px"><h2>' . esc_html__( 'Status', 'lgmw-sso-for-microsoft-entra' ) . '</h2><ul>';
		foreach ( $items as $it ) {
			echo '<li>' . ( $it[0] ? '<span class="dashicons dashicons-yes" style="color:#008a20"></span> ' : '<span class="dashicons dashicons-minus" style="color:#b32d2e"></span> ' ) . esc_html( $it[1] ) . '</li>';
		}
		echo '</ul>';

		// Next step.
		$next = '';
		if ( ! $ids || ! $secret ) {
			if ( $network ) {
				$next = $app_url
					? sprintf( '%s <a href="%s">%s</a>', esc_html__( 'Next step: the app registration is entered once for the whole network.', 'lgmw-sso-for-microsoft-entra' ), esc_url( $app_url ), esc_html__( 'Open Network Admin > Settings > Microsoft Entra ID', 'lgmw-sso-for-microsoft-entra' ) )
					: esc_html__( 'Next step: a network administrator has to enter the app registration under Network Admin > Settings > Microsoft Entra ID.', 'lgmw-sso-for-microsoft-entra' );
			} else {
				$next = esc_html__( 'Next step: fill in the app registration below. The guide there shows where to find each value.', 'lgmw-sso-for-microsoft-entra' );
			}
		} elseif ( ! $enabled ) {
			$next = esc_html__( 'Next step: tick "Microsoft sign-in" below and save.', 'lgmw-sso-for-microsoft-entra' );
		} elseif ( ! $linked ) {
			$next = esc_html__( 'Ready. Next step: link your own account under Users > Profile, then try "Sign in with Microsoft" in a private browser window.', 'lgmw-sso-for-microsoft-entra' );
		} else {
			$next = esc_html__( 'Ready. The login page shows the "Sign in with Microsoft" button.', 'lgmw-sso-for-microsoft-entra' );
		}
		echo '<p><strong>' . $next . '</strong></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts

		$days = LGMW_SSO_Settings::secret_days_left();
		// Single site: the admin notice at the top already says it.
		if ( null !== $days && $days <= 30 && ( $network || '' === $app_url ) ) {
			echo '<p style="color:#b32d2e">' . esc_html( self::expiry_text( $days ) ) . '</p>';
		}

		$ip = LGMW_SSO_Login::client_ip();
		if ( '' !== $ip && false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			echo '<p style="color:#b32d2e">' . esc_html__( 'This site sees a private IP address for your request, probably that of a proxy or CDN. Failed Microsoft sign-ins are counted per address, so a few failures can then block the sign-in for everybody for 15 minutes. Pass the real visitor address to WordPress (for example with the filter lgmw_sso_client_ip).', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		}

		/* translators: %d: number of users */
		echo '<p>' . esc_html( sprintf( _n( '%d account is linked to Microsoft.', '%d accounts are linked to Microsoft.', $linked, 'lgmw-sso-for-microsoft-entra' ), $linked ) ) . '</p>';
		if ( LGMW_SSO_Settings::email_linking() ) {
			echo '<p>' . esc_html__( 'Existing accounts are linked by e-mail address on first sign-in.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
			if ( LGMW_SSO_Settings::site()['link_email_admins'] ) {
				echo '<p style="color:#b32d2e">' . esc_html__( 'This currently includes administrators. Switch "Administrators" off again as soon as they are linked.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
			}
		}
		$former = LGMW_SSO_Settings::former_redirect_uri();
		if ( '' !== $former ) {
			echo '<p style="color:#b32d2e">' . esc_html__( 'The address of the login page has changed since the last sign-in with Microsoft. Make sure the new redirect URI is entered in the app registration, otherwise Microsoft refuses the sign-in:', 'lgmw-sso-for-microsoft-entra' ) . '<br><code>' . esc_html( LGMW_SSO_Settings::redirect_uri() ) . '</code></p>';
		}
		echo '</div>';
	}

	/** Step-by-step guide for the Microsoft side. Open while the registration is incomplete. */
	private static function guide( $network ) {
		$uris = LGMW_SSO_Settings::all_redirect_uris();
		echo '<details class="card" style="max-width:900px"' . ( LGMW_SSO_Settings::app_complete() ? '' : ' open' ) . '><summary style="cursor:pointer"><strong>' . esc_html__( 'Guide: register the app at Microsoft', 'lgmw-sso-for-microsoft-entra' ) . '</strong></summary><ol>';
		echo '<li>' . sprintf(
			/* translators: %s: link to the Microsoft Entra admin center */
			esc_html__( 'Open the %s and sign in as an administrator of your organization.', 'lgmw-sso-for-microsoft-entra' ),
			'<a href="https://entra.microsoft.com/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Microsoft Entra admin center', 'lgmw-sso-for-microsoft-entra' ) . '</a>'
		) . '</li>';
		echo '<li>' . esc_html__( 'Go to Entra ID > App registrations > New registration. Name: for example the name of this website. Supported account types: single tenant only (accounts in this organizational directory only).', 'lgmw-sso-for-microsoft-entra' ) . '</li>';
		echo '<li>' . esc_html__( 'Redirect URI: choose the platform "Web" and enter this address:', 'lgmw-sso-for-microsoft-entra' );
		if ( count( $uris ) > 1 ) {
			echo '<br><textarea class="large-text code" rows="' . (int) min( 8, count( $uris ) ) . '" readonly onclick="this.select()" aria-label="' . esc_attr__( 'Redirect URIs', 'lgmw-sso-for-microsoft-entra' ) . '">' . esc_textarea( implode( "\n", $uris ) ) . '</textarea>';
			echo '<br><span class="description">' . esc_html__( 'Enter the first address there. Add the others afterwards under Authentication > Redirect URI configuration. Only sites listed there can offer Microsoft sign-in; new sites appear here automatically.', 'lgmw-sso-for-microsoft-entra' ) . '</span>';
		} else {
			echo '<br><input type="text" class="large-text code" readonly onclick="this.select()" value="' . esc_attr( $uris[0] ) . '" aria-label="' . esc_attr__( 'Redirect URI', 'lgmw-sso-for-microsoft-entra' ) . '">';
		}
		echo '</li>';
		echo '<li>' . esc_html__( 'Click "Register". On the overview page of the app, copy the "Directory (tenant) ID" and the "Application (client) ID" into the fields below.', 'lgmw-sso-for-microsoft-entra' ) . '</li>';
		echo '<li>' . esc_html__( 'Certificates & secrets > New client secret. Copy the entry in the "Value" column right away, not the "Secret ID": the value is shown only once. Enter it below together with the expiry date.', 'lgmw-sso-for-microsoft-entra' ) . '</li>';
		echo '<li>' . esc_html__( 'Only needed for roles from groups: API permissions > Add a permission > Microsoft Graph > Delegated permissions > GroupMember.Read.All, then click "Grant admin consent".', 'lgmw-sso-for-microsoft-entra' ) . '</li>';
		echo '<li>' . esc_html__( 'Recommended: Entra ID > Enterprise applications > your app > Properties > set "Assignment required" to "Yes" and assign the people who may sign in. Microsoft then turns everybody else away.', 'lgmw-sso-for-microsoft-entra' ) . '</li>';
		echo '<li>' . ( $network
			? esc_html__( 'Save here. Then switch Microsoft sign-in on for each site under Settings > Microsoft Entra ID.', 'lgmw-sso-for-microsoft-entra' )
			: esc_html__( 'Save here. Then switch Microsoft sign-in on further down this page.', 'lgmw-sso-for-microsoft-entra' ) ) . '</li>';
		echo '</ol></details>';
	}

	private static function app_form( $network ) {
		$app = LGMW_SSO_Settings::app();
		echo '<h2>' . esc_html__( 'App registration', 'lgmw-sso-for-microsoft-entra' ) . '</h2>';
		self::guide( $network );
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="lgmw_sso_save_app">';
		if ( $network ) {
			echo '<input type="hidden" name="network" value="1">';
		}
		wp_nonce_field( 'lgmw_sso_save_app' );
		echo '<table class="form-table" role="presentation">';
		self::row_text( 'tenant_id', __( 'Directory (tenant) ID', 'lgmw-sso-for-microsoft-entra' ), $app['tenant_id'], 'code', '00000000-0000-0000-0000-000000000000', __( 'Overview page of the app in Entra.', 'lgmw-sso-for-microsoft-entra' ) );
		self::row_text( 'client_id', __( 'Application (client) ID', 'lgmw-sso-for-microsoft-entra' ), $app['client_id'], 'code', '00000000-0000-0000-0000-000000000000', __( 'Overview page of the app in Entra.', 'lgmw-sso-for-microsoft-entra' ) );

		echo '<tr><th scope="row"><label for="lgmw-sso-secret">' . esc_html__( 'Client secret', 'lgmw-sso-for-microsoft-entra' ) . '</label></th><td>';
		if ( LGMW_SSO_Settings::secret_from_constant() ) {
			echo '<p>' . esc_html__( 'Set in wp-config.php (LGMW_SSO_CLIENT_SECRET).', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		} else {
			echo '<input type="password" id="lgmw-sso-secret" name="secret" class="regular-text" value="" autocomplete="new-password">';
			if ( LGMW_SSO_Settings::has_secret() ) {
				echo '<p class="description">' . esc_html__( 'A secret is stored. Leave empty to keep it.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
				echo '<label><input type="checkbox" name="secret_delete" value="1"> ' . esc_html__( 'Delete stored secret', 'lgmw-sso-for-microsoft-entra' ) . '</label>';
			} else {
				echo '<p class="description">' . esc_html__( 'Certificates & secrets in Entra: the "Value" of the client secret, not the "Secret ID".', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
			}
			if ( LGMW_SSO_Settings::secret_unreadable() ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The stored secret can no longer be read, probably because the security keys (salts) of this site were changed. Please enter it again.', 'lgmw-sso-for-microsoft-entra' ) . '</p></div>';
			}
			echo '<p class="description">' . esc_html__( 'Stored encrypted. If the security keys (salts) in wp-config.php are changed, the secret has to be entered again.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		}
		echo '</td></tr>';
		echo '<tr><th scope="row"><label for="lgmw-sso-secret-expires">' . esc_html__( 'Secret valid until', 'lgmw-sso-for-microsoft-entra' ) . '</label></th><td>';
		echo '<input type="date" id="lgmw-sso-secret-expires" name="secret_expires" value="' . esc_attr( $app['secret_expires'] ) . '">';
		echo '<p class="description">' . esc_html__( 'Shown in Entra next to the secret. Administrators are reminded 30 days before it expires, because sign-in stops working after that date.', 'lgmw-sso-for-microsoft-entra' ) . '</p></td></tr>';
		self::row_text( 'button_text', __( 'Button text', 'lgmw-sso-for-microsoft-entra' ), $app['button_text'], '', __( 'Sign in with Microsoft', 'lgmw-sso-for-microsoft-entra' ), __( 'Leave empty for the standard text.', 'lgmw-sso-for-microsoft-entra' ) );
		self::row_check( 'select_account', __( 'Account selection', 'lgmw-sso-for-microsoft-entra' ), __( 'Always let people choose the Microsoft account', 'lgmw-sso-for-microsoft-entra' ), $app['select_account'], __( 'Useful on shared computers. Without it, Microsoft may sign in with the account that is already signed in.', 'lgmw-sso-for-microsoft-entra' ) );
		if ( $network && ! get_site_option( 'add_new_users' ) ) {
			self::row_check( 'create_users', __( 'New accounts', 'lgmw-sso-for-microsoft-entra' ), __( 'Sites may create accounts on first Microsoft sign-in', 'lgmw-sso-for-microsoft-entra' ), $app['create_users'], __( 'In this network, site administrators are not allowed to add new users. With this, sites that switch on "New accounts" may still create them for people of your organization.', 'lgmw-sso-for-microsoft-entra' ) );
		}
		echo '</table>';
		submit_button( __( 'Save app registration', 'lgmw-sso-for-microsoft-entra' ) );
		echo '</form>';
	}

	/** Network page: which site has sign-in switched on. */
	private static function sites_table() {
		echo '<h2>' . esc_html__( 'Sites', 'lgmw-sso-for-microsoft-entra' ) . '</h2>';
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th>' . esc_html__( 'Site', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Microsoft sign-in', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Groups', 'lgmw-sso-for-microsoft-entra' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( get_sites( array( 'number' => 200, 'deleted' => 0, 'archived' => 0 ) ) as $site ) {
			switch_to_blog( (int) $site->blog_id );
			try {
				$s    = LGMW_SSO_Settings::site();
				$name = get_bloginfo( 'name' );
				$url  = LGMW_SSO_Settings::page_url();
			} finally {
				restore_current_blog();
			}
			echo '<tr><td>' . esc_html( $name ) . '<br><code>' . esc_html( $site->domain . $site->path ) . '</code></td>';
			echo '<td>' . ( $s['enabled'] ? esc_html__( 'on', 'lgmw-sso-for-microsoft-entra' ) : esc_html__( 'off', 'lgmw-sso-for-microsoft-entra' ) ) . '</td>';
			echo '<td>' . (int) count( $s['groups'] ) . '</td>';
			echo '<td><a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'lgmw-sso-for-microsoft-entra' ) . '</a></td></tr>';
		}
		echo '</tbody></table>';
	}

	private static function log_table() {
		$changes = array();
		$signins = array();
		foreach ( array_reverse( LGMW_SSO_Log::all() ) as $row ) {
			if ( 'change' === LGMW_SSO_Log::kind( $row['e'] ) ) {
				$changes[] = $row;
			} else {
				$signins[] = $row;
			}
		}
		echo '<h2>' . esc_html__( 'Log', 'lgmw-sso-for-microsoft-entra' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'The last 50 entries each, kept for 90 days.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		self::log_rows( __( 'Links, roles and settings', 'lgmw-sso-for-microsoft-entra' ), $changes );
		self::log_rows( __( 'Sign-ins', 'lgmw-sso-for-microsoft-entra' ), $signins );
	}

	private static function log_rows( $title, array $log ) {
		echo '<h3>' . esc_html( $title ) . '</h3>';
		if ( ! $log ) {
			echo '<p>' . esc_html__( 'No entries yet.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th>' . esc_html__( 'Time', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Event', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'User', 'lgmw-sso-for-microsoft-entra' ) . '</th><th>' . esc_html__( 'Detail', 'lgmw-sso-for-microsoft-entra' ) . '</th></tr></thead><tbody>';
		foreach ( array_slice( $log, 0, 50 ) as $row ) {
			$user = $row['u'] ? get_userdata( $row['u'] ) : null;
			$detail = self::log_detail( (string) $row['d'] );
			echo '<tr><td>' . esc_html( wp_date( 'd.m.Y H:i', $row['t'] ) ) . '</td><td>' . esc_html( LGMW_SSO_Log::label( $row['e'] ) ) . '</td><td>' . ( $user ? esc_html( $user->user_login ) : ( $row['u'] ? esc_html__( '(deleted)', 'lgmw-sso-for-microsoft-entra' ) : '&ndash;' ) ) . '</td><td>' . ( '' === $detail[0] ? '' : ( $detail[1] ? '<code>' . esc_html( $detail[0] ) . '</code>' : esc_html( $detail[0] ) ) ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/** Readable detail text: [ text, is_technical ]. Technical codes stay visible for support. */
	private static function log_detail( $d ) {
		if ( '' === $d ) {
			return array( '', false );
		}
		if ( 'site' === $d ) {
			return array( __( 'Settings of this site', 'lgmw-sso-for-microsoft-entra' ), false );
		}
		if ( 'app' === $d ) {
			return array( __( 'App registration', 'lgmw-sso-for-microsoft-entra' ), false );
		}
		if ( preg_match( '/^([a-z0-9_,-]*) > ([a-z0-9_-]*)$/', $d, $m ) ) {
			$roles = self::roles();
			$name  = function ( $list ) use ( $roles ) {
				$out = array();
				foreach ( array_filter( explode( ',', $list ) ) as $slug ) {
					$out[] = $roles[ $slug ] ?? $slug;
				}
				return $out ? implode( ', ', $out ) : __( '(none)', 'lgmw-sso-for-microsoft-entra' );
			};
			return array( $name( $m[1] ) . ' → ' . $name( $m[2] ), false );
		}
		if ( preg_match( '/^by (\d+)$/', $d, $m ) ) {
			$by = get_userdata( (int) $m[1] );
			/* translators: %s: user name */
			return array( sprintf( __( 'by %s', 'lgmw-sso-for-microsoft-entra' ), $by ? $by->user_login : __( '(deleted)', 'lgmw-sso-for-microsoft-entra' ) ), false );
		}
		return array( $d, true );
	}

	private static function notice() {
		if ( isset( $_GET['lgmw-sso-saved'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', 'lgmw-sso-for-microsoft-entra' ) . '</p></div>';
		}
		if ( isset( $_GET['protected-self'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Groups may now change administrators. So that the site keeps an administrator, your account was added to the protected accounts.', 'lgmw-sso-for-microsoft-entra' ) . '</p></div>';
		}
		if ( isset( $_GET['invalid'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Some entries were not valid IDs and were not saved. An ID looks like 00000000-0000-0000-0000-000000000000.', 'lgmw-sso-for-microsoft-entra' ) . '</p></div>';
		}
	}

	private static function expiry_text( $days ) {
		$date = date_i18n( get_option( 'date_format' ), strtotime( LGMW_SSO_Settings::app()['secret_expires'] ) );
		if ( $days < 0 ) {
			/* translators: %s: date */
			return sprintf( __( 'The client secret for Microsoft sign-in expired on %s. Sign-in with Microsoft no longer works until a new secret is entered.', 'lgmw-sso-for-microsoft-entra' ), $date );
		}
		/* translators: 1: number of days, 2: date */
		return sprintf( _n( 'The client secret for Microsoft sign-in expires in %1$d day (%2$s). Create a new one in Entra under Certificates & secrets and enter it here.', 'The client secret for Microsoft sign-in expires in %1$d days (%2$s). Create a new one in Entra under Certificates & secrets and enter it here.', $days, 'lgmw-sso-for-microsoft-entra' ), $days, $date );
	}

	/** Reminder on every admin screen for those who can renew the secret. */
	public static function expiry_notice() {
		$network = LGMW_SSO_Settings::network_mode();
		if ( $network !== is_network_admin() ) {
			return;
		}
		$url = LGMW_SSO_Settings::app_page_url();
		$days = LGMW_SSO_Settings::secret_days_left();
		if ( '' === $url || null === $days || $days > 30 ) {
			return;
		}
		echo '<div class="notice ' . ( $days < 0 ? 'notice-error' : 'notice-warning' ) . '"><p>' . esc_html( self::expiry_text( $days ) ) . ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Open settings', 'lgmw-sso-for-microsoft-entra' ) . '</a></p></div>';
	}


	// ---- saving ----------------------------------------------------------

	public static function save_app() {
		$network = ! empty( $_POST['network'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked below
		check_admin_referer( 'lgmw_sso_save_app' );
		if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) || $network !== LGMW_SSO_Settings::network_mode() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'lgmw-sso-for-microsoft-entra' ), 403 );
		}
		$tenant  = strtolower( trim( sanitize_text_field( wp_unslash( $_POST['tenant_id'] ?? '' ) ) ) );
		$client  = strtolower( trim( sanitize_text_field( wp_unslash( $_POST['client_id'] ?? '' ) ) ) );
		$invalid = ( '' !== $tenant && ! LGMW_SSO_Settings::is_guid( $tenant ) ) || ( '' !== $client && ! LGMW_SSO_Settings::is_guid( $client ) );

		$app = LGMW_SSO_Settings::app();
		$app['tenant_id']      = LGMW_SSO_Settings::is_guid( $tenant ) ? $tenant : ( '' === $tenant ? '' : $app['tenant_id'] );
		$app['client_id']      = LGMW_SSO_Settings::is_guid( $client ) ? $client : ( '' === $client ? '' : $app['client_id'] );
		$app['button_text']    = substr( sanitize_text_field( wp_unslash( $_POST['button_text'] ?? '' ) ), 0, 80 );
		$app['select_account'] = ! empty( $_POST['select_account'] );
		if ( $network && ! get_site_option( 'add_new_users' ) ) {
			$app['create_users'] = ! empty( $_POST['create_users'] );
		}
		$expires               = sanitize_text_field( wp_unslash( $_POST['secret_expires'] ?? '' ) );
		$app['secret_expires'] = preg_match( '/^\d{4}-\d{2}-\d{2}$/D', $expires ) ? $expires : '';
		LGMW_SSO_Settings::save_app( $app );

		if ( ! LGMW_SSO_Settings::secret_from_constant() ) {
			// Secret is not sanitized like text: it may contain any printable characters.
			$secret = isset( $_POST['secret'] ) ? trim( (string) wp_unslash( $_POST['secret'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			if ( ! empty( $_POST['secret_delete'] ) ) {
				LGMW_SSO_Settings::store_secret( '' );
			} elseif ( '' !== $secret && strlen( $secret ) <= 512 && ! preg_match( '/[\x00-\x1f\x7f]/', $secret ) ) {
				LGMW_SSO_Settings::store_secret( $secret );
			}
		}
		LGMW_SSO_Log::add( 'settings', get_current_user_id(), 'app' );

		$args = $invalid ? array( 'lgmw-sso-saved' => 1, 'invalid' => 1 ) : array( 'lgmw-sso-saved' => 1 );
		wp_safe_redirect( $network ? LGMW_SSO_Settings::network_page_url( $args ) : LGMW_SSO_Settings::page_url( $args ) );
		exit;
	}

	public static function save_site() {
		check_admin_referer( 'lgmw_sso_save_site' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'lgmw-sso-for-microsoft-entra' ), 403 );
		}
		$roles = self::roles();
		$s     = LGMW_SSO_Settings::site();
		$invalid = false;
		$locked  = $s['enabled'] && $s['block_password'];

		$s['enabled']        = ! empty( $_POST['enabled'] );
		$s['auto_create']    = ! empty( $_POST['auto_create'] );
		$s['block_password'] = ! empty( $_POST['block_password'] );
		$s['admin_by_group'] = ! empty( $_POST['admin_by_group'] );
		$s['allow_guests']   = ! empty( $_POST['allow_guests'] );
		$s['no_group']       = ( isset( $_POST['no_group'] ) && 'deny' === $_POST['no_group'] ) ? 'deny' : 'default';

		$role = sanitize_key( wp_unslash( $_POST['default_role'] ?? 'subscriber' ) );
		$s['default_role'] = ( isset( $roles[ $role ] ) && ! LGMW_SSO_Accounts::is_admin_role( $role ) ) ? $role : 'subscriber';

		$s['link_email']       = ! empty( $_POST['link_email'] );
		$s['link_email_admins'] = ! empty( $_POST['link_email_admins'] );
		$s['transition_until'] = ''; // Replaced by link_email in 0.2.0; an old date only counts until the next save.

		// Existing rows, re-sorted by the order field.
		$rows = array();
		$seen = array();
		$in   = isset( $_POST['groups'] ) && is_array( $_POST['groups'] ) ? wp_unslash( $_POST['groups'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized per field
		foreach ( $in as $g ) {
			if ( ! is_array( $g ) || ! empty( $g['remove'] ) ) {
				continue;
			}
			$row = self::clean_row( $g['id'] ?? '', $g['name'] ?? '', $g['role'] ?? '', $roles );
			if ( $row && ! isset( $seen[ $row[0] ] ) ) {
				$seen[ $row[0] ] = true;
				$rows[]          = array( (int) ( $g['order'] ?? 999 ), count( $rows ), $row );
			}
		}
		usort( $rows, function ( $a, $b ) {
			return $a[0] <=> $b[0] ?: $a[1] <=> $b[1];
		} );
		$groups = array_column( $rows, 2 );

		// From the search results and the manual field: appended at the end.
		$add = isset( $_POST['add'] ) && is_array( $_POST['add'] ) ? wp_unslash( $_POST['add'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		foreach ( $add as $g ) {
			if ( ! is_array( $g ) || empty( $g['on'] ) ) {
				continue;
			}
			$row = self::clean_row( $g['id'] ?? '', $g['name'] ?? '', $g['role'] ?? '', $roles );
			if ( $row && ! isset( $seen[ $row[0] ] ) ) {
				$seen[ $row[0] ] = true;
				$groups[]        = $row;
			}
		}
		$new_id = trim( sanitize_text_field( wp_unslash( $_POST['new_id'] ?? '' ) ) );
		if ( '' !== $new_id ) {
			$row = self::clean_row( $new_id, wp_unslash( $_POST['new_name'] ?? '' ), wp_unslash( $_POST['new_role'] ?? '' ), $roles ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			if ( $row && ! isset( $seen[ $row[0] ] ) ) {
				$groups[] = $row;
			} elseif ( ! $row ) {
				$invalid = true;
			}
		}
		$s['groups'] = array_slice( $groups, 0, 100 );

		$protected = isset( $_POST['protected'] ) && is_array( $_POST['protected'] ) ? array_map( 'intval', wp_unslash( $_POST['protected'] ) ) : array();
		$s['protected'] = array_values( array_filter( array_unique( $protected ) ) );

		// With groups allowed to remove the admin role, at least one administrator
		// must stay out of their reach, otherwise a missing admin row locks everyone out.
		$self_protected = false;
		if ( $s['admin_by_group'] ) {
			$safe = false;
			foreach ( $s['protected'] as $pid ) {
				if ( LGMW_SSO_Accounts::is_admin_user( $pid ) ) {
					$safe = true;
					break;
				}
			}
			if ( ! $safe ) {
				$s['protected'][] = get_current_user_id();
				$self_protected   = true;
			}
		}

		LGMW_SSO_Settings::save_site( $s );
		if ( ! $locked && $s['enabled'] && $s['block_password'] ) {
			// Sessions started with a password must not outlive the lock.
			foreach ( get_users( array( 'fields' => 'ID', 'meta_key' => LGMW_SSO_Accounts::META_OID ) ) as $uid ) { // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				if ( LGMW_SSO_Login::password_locked( (int) $uid ) ) {
					WP_Session_Tokens::get_instance( (int) $uid )->destroy_all();
				}
			}
		}
		LGMW_SSO_Log::add( 'settings', get_current_user_id(), 'site' );
		delete_transient( 'lgmw_sso_found_' . get_current_user_id() );

		$args = array( 'lgmw-sso-saved' => 1 );
		if ( $invalid ) {
			$args['invalid'] = 1;
		}
		if ( $self_protected ) {
			$args['protected-self'] = 1;
		}
		wp_safe_redirect( LGMW_SSO_Settings::page_url( $args ) );
		exit;
	}

	public static function find_groups() {
		check_admin_referer( 'lgmw_sso_find_groups', '_lgmw_sso_find' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'lgmw-sso-for-microsoft-entra' ), 403 );
		}
		$term = substr( trim( sanitize_text_field( wp_unslash( $_POST['term'] ?? '' ) ) ), 0, 100 );
		$app  = LGMW_SSO_Settings::app();
		if ( '' === $term || ! LGMW_SSO_Settings::is_guid( $app['tenant_id'] ) || ! LGMW_SSO_Settings::is_guid( $app['client_id'] ) || '' === LGMW_SSO_Settings::secret() ) {
			wp_safe_redirect( LGMW_SSO_Settings::page_url() );
			exit;
		}
		LGMW_SSO_Login::begin( 'groups', array( 'term' => $term ) );
	}

	// ---- helpers ---------------------------------------------------------

	private static function clean_row( $id, $name, $role, array $roles ) {
		$id   = strtolower( trim( sanitize_text_field( (string) $id ) ) );
		$role = sanitize_key( (string) $role );
		if ( ! LGMW_SSO_Settings::is_guid( $id ) || ! isset( $roles[ $role ] ) ) {
			return null;
		}
		return array( $id, substr( sanitize_text_field( (string) $name ), 0, 200 ), $role );
	}

	private static function roles() {
		if ( ! function_exists( 'get_editable_roles' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		$out = array();
		foreach ( get_editable_roles() as $slug => $r ) {
			$out[ $slug ] = translate_user_role( $r['name'] );
		}
		return $out;
	}

	private static function role_select( $name, $current, array $roles ) {
		$html = '<select name="' . esc_attr( $name ) . '" aria-label="' . esc_attr__( 'Role', 'lgmw-sso-for-microsoft-entra' ) . '">';
		foreach ( $roles as $slug => $label ) {
			$html .= '<option value="' . esc_attr( $slug ) . '"' . selected( $current, $slug, false ) . '>' . esc_html( $label ) . '</option>';
		}
		return $html . '</select>';
	}

	private static function row_check( $name, $label, $text, $on, $help = '' ) {
		echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td><label><input type="checkbox" name="' . esc_attr( $name ) . '" value="1"' . checked( $on, true, false ) . '> ' . esc_html( $text ) . '</label>';
		if ( '' !== $help ) {
			echo '<p class="description">' . esc_html( $help ) . '</p>';
		}
		echo '</td></tr>';
	}

	private static function row_text( $name, $label, $value, $class = '', $placeholder = '', $help = '' ) {
		echo '<tr><th scope="row"><label for="lgmw-sso-' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label></th><td><input type="text" id="lgmw-sso-' . esc_attr( $name ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" class="regular-text ' . esc_attr( $class ) . '" placeholder="' . esc_attr( $placeholder ) . '">';
		if ( '' !== $help ) {
			echo '<p class="description">' . esc_html( $help ) . '</p>';
		}
		echo '</td></tr>';
	}
}
