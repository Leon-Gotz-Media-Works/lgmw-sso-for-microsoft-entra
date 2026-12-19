<?php
defined( 'ABSPATH' ) || exit;

/**
 * Settings screens. Site: Settings > Microsoft Entra ID.
 * Network-activated: the app registration moves to Network Admin > Settings.
 */
class LGMW_SSO_Admin {

	const TD = 'lgmw-sso-for-microsoft-entra';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'network_admin_menu', array( __CLASS__, 'network_menu' ) );
		add_action( 'admin_post_lgmw_sso_save_site', array( __CLASS__, 'save_site' ) );
		add_action( 'admin_post_lgmw_sso_save_app', array( __CLASS__, 'save_app' ) );
		add_action( 'admin_post_lgmw_sso_find_groups', array( __CLASS__, 'find_groups' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( LGMW_SSO_FILE ), array( __CLASS__, 'action_link' ) );
		add_filter( 'network_admin_plugin_action_links_' . plugin_basename( LGMW_SSO_FILE ), array( __CLASS__, 'network_action_link' ) );
	}

	public static function menu() {
		add_options_page( __( 'Microsoft Entra ID', self::TD ), __( 'Microsoft Entra ID', self::TD ), 'manage_options', 'lgmw-sso', array( __CLASS__, 'site_page' ) );
	}

	public static function network_menu() {
		if ( LGMW_SSO_Settings::network_mode() ) {
			add_submenu_page( 'settings.php', __( 'Microsoft Entra ID', self::TD ), __( 'Microsoft Entra ID', self::TD ), 'manage_network_options', 'lgmw-sso', array( __CLASS__, 'network_page' ) );
		}
	}

	public static function action_link( $links ) {
		array_unshift( $links, '<a href="' . esc_url( LGMW_SSO_Settings::page_url() ) . '">' . esc_html__( 'Settings', self::TD ) . '</a>' );
		return $links;
	}

	public static function network_action_link( $links ) {
		array_unshift( $links, '<a href="' . esc_url( LGMW_SSO_Settings::network_page_url() ) . '">' . esc_html__( 'Settings', self::TD ) . '</a>' );
		return $links;
	}

	// ---- pages -----------------------------------------------------------

	public static function network_page() {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			return;
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Microsoft Entra ID', self::TD ) . '</h1>';
		self::notice();
		echo '<p>' . esc_html__( 'The app registration applies to all sites in the network. Each site switches sign-in on and sets up groups and roles under Settings > Microsoft Entra ID.', self::TD ) . '</p>';
		self::app_form( true );

		echo '<h2>' . esc_html__( 'Redirect URIs', self::TD ) . '</h2>';
		echo '<p>' . esc_html__( 'Add the address of every site that should offer Microsoft sign-in to the app registration (Authentication > Web > Redirect URIs).', self::TD ) . '</p>';
		echo '<textarea class="large-text code" rows="6" readonly onclick="this.select()">';
		foreach ( get_sites( array( 'number' => 200, 'deleted' => 0, 'archived' => 0 ) ) as $site ) {
			echo esc_textarea( get_site_url( $site->blog_id, 'wp-login.php?action=lgmw-sso', 'login' ) ) . "\n";
		}
		echo '</textarea></div>';
	}

	public static function site_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s = LGMW_SSO_Settings::site();
		echo '<div class="wrap"><h1>' . esc_html__( 'Microsoft Entra ID', self::TD ) . '</h1>';
		self::notice();
		self::status();

		if ( ! LGMW_SSO_Settings::network_mode() ) {
			self::app_form( false );
		}

		$roles = self::roles();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="lgmw_sso_save_site">';
		wp_nonce_field( 'lgmw_sso_save_site' );

		echo '<h2>' . esc_html__( 'Sign-in on this site', self::TD ) . '</h2><table class="form-table" role="presentation">';
		self::row_check( 'enabled', __( 'Microsoft sign-in', self::TD ), __( 'Show the "Sign in with Microsoft" button on the login page', self::TD ), $s['enabled'] );
		self::row_check( 'auto_create', __( 'New accounts', self::TD ), __( 'Create an account on first sign-in if none is linked yet', self::TD ), $s['auto_create'] );

		echo '<tr><th scope="row"><label for="lgmw-sso-default-role">' . esc_html__( 'Default role', self::TD ) . '</label></th><td><select id="lgmw-sso-default-role" name="default_role">';
		foreach ( $roles as $slug => $name ) {
			if ( 'administrator' === $slug ) {
				continue;
			}
			echo '<option value="' . esc_attr( $slug ) . '"' . selected( $s['default_role'], $slug, false ) . '>' . esc_html( $name ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'For new accounts, and for people in none of the groups below if that is allowed.', self::TD ) . '</p></td></tr>';

		self::row_check( 'block_password', __( 'Password sign-in', self::TD ), __( 'Linked accounts must sign in with Microsoft (does not apply to administrators and protected accounts)', self::TD ), $s['block_password'] );

		echo '<tr><th scope="row"><label for="lgmw-sso-transition">' . esc_html__( 'Transition until', self::TD ) . '</label></th><td>';
		echo '<input type="date" id="lgmw-sso-transition" name="transition_until" value="' . esc_attr( $s['transition_until'] ) . '">';
		echo '<p class="description">' . esc_html__( 'Until this date, an existing account is linked once if its e-mail address equals the Microsoft user name. Not for administrators. Leave empty to switch off.', self::TD ) . '</p></td></tr>';
		echo '</table>';

		// Groups.
		echo '<h2>' . esc_html__( 'Roles from Entra groups', self::TD ) . '</h2>';
		echo '<p>' . esc_html__( 'The role is checked on every sign-in. The first matching row wins, so put the group with the most rights at the top. Without any rows, roles are not changed.', self::TD ) . '</p>';
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th style="width:70px">' . esc_html__( 'Order', self::TD ) . '</th><th>' . esc_html__( 'Group', self::TD ) . '</th><th>' . esc_html__( 'Role', self::TD ) . '</th><th style="width:80px">' . esc_html__( 'Remove', self::TD ) . '</th></tr></thead><tbody>';
		$i = 0;
		foreach ( $s['groups'] as $i => $row ) {
			echo '<tr><td><input type="number" class="small-text" name="groups[' . (int) $i . '][order]" value="' . (int) ( $i + 1 ) . '"></td>';
			echo '<td><input type="text" class="regular-text" name="groups[' . (int) $i . '][name]" value="' . esc_attr( $row[1] ) . '"><br><code>' . esc_html( $row[0] ) . '</code><input type="hidden" name="groups[' . (int) $i . '][id]" value="' . esc_attr( $row[0] ) . '"></td>';
			echo '<td>' . self::role_select( 'groups[' . (int) $i . '][role]', $row[2], $roles ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in role_select
			echo '<td><input type="checkbox" name="groups[' . (int) $i . '][remove]" value="1" aria-label="' . esc_attr__( 'Remove', self::TD ) . '"></td></tr>';
		}
		if ( ! $s['groups'] ) {
			echo '<tr><td colspan="4">' . esc_html__( 'No groups yet.', self::TD ) . '</td></tr>';
		}
		echo '</tbody></table>';

		$found = get_transient( 'lgmw_sso_found_' . get_current_user_id() );
		if ( is_array( $found ) && isset( $_GET['lgmw-sso-found'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<h3>' . esc_html__( 'Search results', self::TD ) . '</h3>';
			if ( isset( $found['error'] ) ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The groups could not be loaded. The app may need the permission GroupMember.Read.All with admin consent.', self::TD ) . '</p></div>';
			} elseif ( empty( $found['groups'] ) ) {
				echo '<p>' . esc_html__( 'No groups found.', self::TD ) . '</p>';
			} else {
				echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th style="width:70px">' . esc_html__( 'Add', self::TD ) . '</th><th>' . esc_html__( 'Group', self::TD ) . '</th><th>' . esc_html__( 'Role', self::TD ) . '</th></tr></thead><tbody>';
				foreach ( $found['groups'] as $j => $g ) {
					echo '<tr><td><input type="checkbox" name="add[' . (int) $j . '][on]" value="1" aria-label="' . esc_attr__( 'Add', self::TD ) . '"><input type="hidden" name="add[' . (int) $j . '][id]" value="' . esc_attr( $g[0] ) . '"><input type="hidden" name="add[' . (int) $j . '][name]" value="' . esc_attr( $g[1] ) . '"></td>';
					echo '<td>' . esc_html( $g[1] ) . '<br><code>' . esc_html( $g[0] ) . '</code></td>';
					echo '<td>' . self::role_select( 'add[' . (int) $j . '][role]', 'subscriber', $roles ) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				}
				echo '</tbody></table>';
			}
		}

		echo '<h3>' . esc_html__( 'Add a group by ID', self::TD ) . '</h3>';
		echo '<p><input type="text" class="regular-text code" name="new_id" placeholder="00000000-0000-0000-0000-000000000000" aria-label="' . esc_attr__( 'Object ID of the group', self::TD ) . '"> ';
		echo '<input type="text" class="regular-text" name="new_name" placeholder="' . esc_attr__( 'Name (for you)', self::TD ) . '" aria-label="' . esc_attr__( 'Name', self::TD ) . '"> ';
		echo self::role_select( 'new_role', 'subscriber', $roles ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped

		echo '<table class="form-table" role="presentation">';
		echo '<tr><th scope="row"><label for="lgmw-sso-no-group">' . esc_html__( 'In no group', self::TD ) . '</label></th><td><select id="lgmw-sso-no-group" name="no_group">';
		echo '<option value="default"' . selected( $s['no_group'], 'default', false ) . '>' . esc_html__( 'Give the default role', self::TD ) . '</option>';
		echo '<option value="deny"' . selected( $s['no_group'], 'deny', false ) . '>' . esc_html__( 'Refuse sign-in', self::TD ) . '</option>';
		echo '</select></td></tr>';
		self::row_check( 'admin_by_group', __( 'Administrators', self::TD ), __( 'Allow groups to grant and remove the Administrator role', self::TD ), $s['admin_by_group'] );
		echo '<tr><th scope="row">' . esc_html__( 'Protected accounts', self::TD ) . '</th><td>';
		foreach ( get_users( array( 'role' => 'administrator', 'number' => 100, 'fields' => array( 'ID', 'display_name', 'user_login' ) ) ) as $u ) {
			echo '<label style="display:block"><input type="checkbox" name="protected[]" value="' . (int) $u->ID . '"' . checked( in_array( (int) $u->ID, array_map( 'intval', $s['protected'] ), true ), true, false ) . '> ' . esc_html( $u->display_name . ' (' . $u->user_login . ')' ) . '</label>';
		}
		echo '<p class="description">' . esc_html__( 'Roles of these accounts are never changed and they can always use their password. Keep at least one emergency administrator here.', self::TD ) . '</p></td></tr>';
		echo '</table>';

		submit_button( __( 'Save changes', self::TD ) );
		echo '</form>';

		// Group search runs through Microsoft, so it is its own form.
		echo '<h2>' . esc_html__( 'Find groups at Microsoft', self::TD ) . '</h2>';
		if ( LGMW_SSO_Settings::ready() || ( LGMW_SSO_Settings::is_guid( LGMW_SSO_Settings::app()['client_id'] ) && '' !== LGMW_SSO_Settings::secret() ) ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="lgmw_sso_find_groups">';
			wp_nonce_field( 'lgmw_sso_find_groups' );
			echo '<p><input type="search" name="term" class="regular-text" required maxlength="100" aria-label="' . esc_attr__( 'Group name', self::TD ) . '" placeholder="' . esc_attr__( 'Group name', self::TD ) . '"> ';
			submit_button( __( 'Search', self::TD ), 'secondary', 'submit', false );
			echo '</p><p class="description">' . esc_html__( 'You will be asked to sign in with Microsoft. Your account needs to be allowed to read groups (permission GroupMember.Read.All, approved once by an Entra administrator).', self::TD ) . '</p></form>';
		} else {
			echo '<p>' . esc_html__( 'Available once the app registration is filled in.', self::TD ) . '</p>';
		}

		self::log_table();
		echo '</div>';
	}

	private static function status() {
		$app    = LGMW_SSO_Settings::app();
		$linked = count( get_users( array(
			'fields'   => 'ID',
			'meta_key' => LGMW_SSO_Accounts::META_OID, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
			'number'   => 10000,
		) ) );
		$items = array(
			array( LGMW_SSO_Settings::is_guid( $app['tenant_id'] ) && LGMW_SSO_Settings::is_guid( $app['client_id'] ), __( 'Tenant and client ID entered', self::TD ) ),
			array( '' !== LGMW_SSO_Settings::secret(), __( 'Client secret stored', self::TD ) ),
			array( LGMW_SSO_Settings::site()['enabled'], __( 'Sign-in switched on for this site', self::TD ) ),
		);
		echo '<div class="card" style="max-width:900px"><h2>' . esc_html__( 'Status', self::TD ) . '</h2><ul>';
		foreach ( $items as $it ) {
			echo '<li>' . ( $it[0] ? '<span class="dashicons dashicons-yes" style="color:#008a20"></span> ' : '<span class="dashicons dashicons-minus" style="color:#b32d2e"></span> ' ) . esc_html( $it[1] ) . '</li>';
		}
		echo '</ul><p>' . esc_html__( 'Redirect URI of this site:', self::TD ) . '<br><input type="text" class="large-text code" readonly onclick="this.select()" value="' . esc_attr( LGMW_SSO_Settings::redirect_uri() ) . '"></p>';
		/* translators: %d: number of users */
		echo '<p>' . esc_html( sprintf( _n( '%d account is linked to Microsoft.', '%d accounts are linked to Microsoft.', $linked, self::TD ), $linked ) ) . '</p>';
		if ( LGMW_SSO_Settings::transition_active() ) {
			/* translators: %s: date */
			echo '<p>' . esc_html( sprintf( __( 'Transition mode is on until %s.', self::TD ), date_i18n( get_option( 'date_format' ), strtotime( LGMW_SSO_Settings::site()['transition_until'] ) ) ) ) . '</p>';
		}
		echo '</div>';
	}

	private static function app_form( $network ) {
		$app = LGMW_SSO_Settings::app();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="lgmw_sso_save_app">';
		if ( $network ) {
			echo '<input type="hidden" name="network" value="1">';
		}
		wp_nonce_field( 'lgmw_sso_save_app' );
		echo '<h2>' . esc_html__( 'App registration', self::TD ) . '</h2>';
		echo '<p>' . esc_html__( 'From the app registration in the Microsoft Entra admin center. Supported account types: accounts in this organizational directory only.', self::TD ) . '</p>';
		echo '<table class="form-table" role="presentation">';
		self::row_text( 'tenant_id', __( 'Directory (tenant) ID', self::TD ), $app['tenant_id'], 'code' );
		self::row_text( 'client_id', __( 'Application (client) ID', self::TD ), $app['client_id'], 'code' );

		echo '<tr><th scope="row"><label for="lgmw-sso-secret">' . esc_html__( 'Client secret', self::TD ) . '</label></th><td>';
		if ( LGMW_SSO_Settings::secret_from_constant() ) {
			echo '<p>' . esc_html__( 'Set in wp-config.php (LGMW_SSO_CLIENT_SECRET).', self::TD ) . '</p>';
		} else {
			echo '<input type="password" id="lgmw-sso-secret" name="secret" class="regular-text" value="" autocomplete="new-password">';
			if ( LGMW_SSO_Settings::has_secret() ) {
				echo '<p class="description">' . esc_html__( 'A secret is stored. Leave empty to keep it.', self::TD ) . '</p>';
				echo '<label><input type="checkbox" name="secret_delete" value="1"> ' . esc_html__( 'Delete stored secret', self::TD ) . '</label>';
			}
			if ( LGMW_SSO_Settings::secret_unreadable() ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The stored secret can no longer be read, probably because the security keys (salts) of this site were changed. Please enter it again.', self::TD ) . '</p></div>';
			}
			echo '<p class="description">' . esc_html__( 'Stored encrypted. If the security keys (salts) in wp-config.php are changed, the secret has to be entered again. Microsoft secrets expire: note the expiry date.', self::TD ) . '</p>';
		}
		echo '</td></tr>';
		self::row_text( 'button_text', __( 'Button text', self::TD ), $app['button_text'], '', __( 'Sign in with Microsoft', self::TD ) );
		self::row_check( 'select_account', __( 'Account selection', self::TD ), __( 'Always let people choose the Microsoft account', self::TD ), $app['select_account'] );
		echo '</table>';
		submit_button( __( 'Save app registration', self::TD ) );
		echo '</form>';
	}

	private static function log_table() {
		$log = array_reverse( LGMW_SSO_Log::all() );
		echo '<h2>' . esc_html__( 'Log', self::TD ) . '</h2>';
		if ( ! $log ) {
			echo '<p>' . esc_html__( 'No entries yet.', self::TD ) . '</p>';
			return;
		}
		echo '<p class="description">' . esc_html__( 'Last 50 of up to 300 entries, kept for 90 days.', self::TD ) . '</p>';
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th>' . esc_html__( 'Time', self::TD ) . '</th><th>' . esc_html__( 'Event', self::TD ) . '</th><th>' . esc_html__( 'User', self::TD ) . '</th><th>' . esc_html__( 'Detail', self::TD ) . '</th></tr></thead><tbody>';
		foreach ( array_slice( $log, 0, 50 ) as $row ) {
			$user = $row['u'] ? get_userdata( $row['u'] ) : null;
			echo '<tr><td>' . esc_html( wp_date( 'd.m.Y H:i', $row['t'] ) ) . '</td><td>' . esc_html( LGMW_SSO_Log::label( $row['e'] ) ) . '</td><td>' . ( $user ? esc_html( $user->user_login ) : '–' ) . '</td><td><code>' . esc_html( $row['d'] ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
	}

	private static function notice() {
		if ( isset( $_GET['lgmw-sso-saved'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', self::TD ) . '</p></div>';
		}
		if ( isset( $_GET['invalid'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Some entries were not valid IDs and were not saved.', self::TD ) . '</p></div>';
		}
	}

	// ---- saving ----------------------------------------------------------

	public static function save_app() {
		$network = ! empty( $_POST['network'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked below
		check_admin_referer( 'lgmw_sso_save_app' );
		if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) || $network !== LGMW_SSO_Settings::network_mode() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', self::TD ), 403 );
		}
		$tenant  = strtolower( trim( sanitize_text_field( wp_unslash( $_POST['tenant_id'] ?? '' ) ) ) );
		$client  = strtolower( trim( sanitize_text_field( wp_unslash( $_POST['client_id'] ?? '' ) ) ) );
		$invalid = ( '' !== $tenant && ! LGMW_SSO_Settings::is_guid( $tenant ) ) || ( '' !== $client && ! LGMW_SSO_Settings::is_guid( $client ) );

		$app = LGMW_SSO_Settings::app();
		$app['tenant_id']      = LGMW_SSO_Settings::is_guid( $tenant ) ? $tenant : ( '' === $tenant ? '' : $app['tenant_id'] );
		$app['client_id']      = LGMW_SSO_Settings::is_guid( $client ) ? $client : ( '' === $client ? '' : $app['client_id'] );
		$app['button_text']    = substr( sanitize_text_field( wp_unslash( $_POST['button_text'] ?? '' ) ), 0, 80 );
		$app['select_account'] = ! empty( $_POST['select_account'] );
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
			wp_die( esc_html__( 'You are not allowed to do this.', self::TD ), 403 );
		}
		$roles = self::roles();
		$s     = LGMW_SSO_Settings::site();
		$invalid = false;

		$s['enabled']        = ! empty( $_POST['enabled'] );
		$s['auto_create']    = ! empty( $_POST['auto_create'] );
		$s['block_password'] = ! empty( $_POST['block_password'] );
		$s['admin_by_group'] = ! empty( $_POST['admin_by_group'] );
		$s['no_group']       = ( isset( $_POST['no_group'] ) && 'deny' === $_POST['no_group'] ) ? 'deny' : 'default';

		$role = sanitize_key( wp_unslash( $_POST['default_role'] ?? 'subscriber' ) );
		$s['default_role'] = ( isset( $roles[ $role ] ) && 'administrator' !== $role ) ? $role : 'subscriber';

		$date = sanitize_text_field( wp_unslash( $_POST['transition_until'] ?? '' ) );
		$s['transition_until'] = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $date ) ? $date : '';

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

		LGMW_SSO_Settings::save_site( $s );
		LGMW_SSO_Log::add( 'settings', get_current_user_id(), 'site' );
		delete_transient( 'lgmw_sso_found_' . get_current_user_id() );

		wp_safe_redirect( LGMW_SSO_Settings::page_url( $invalid ? array( 'lgmw-sso-saved' => 1, 'invalid' => 1 ) : array( 'lgmw-sso-saved' => 1 ) ) );
		exit;
	}

	public static function find_groups() {
		check_admin_referer( 'lgmw_sso_find_groups' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', self::TD ), 403 );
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
		$html = '<select name="' . esc_attr( $name ) . '" aria-label="' . esc_attr__( 'Role', self::TD ) . '">';
		foreach ( $roles as $slug => $label ) {
			$html .= '<option value="' . esc_attr( $slug ) . '"' . selected( $current, $slug, false ) . '>' . esc_html( $label ) . '</option>';
		}
		return $html . '</select>';
	}

	private static function row_check( $name, $label, $text, $on ) {
		echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td><label><input type="checkbox" name="' . esc_attr( $name ) . '" value="1"' . checked( $on, true, false ) . '> ' . esc_html( $text ) . '</label></td></tr>';
	}

	private static function row_text( $name, $label, $value, $class = '', $placeholder = '' ) {
		echo '<tr><th scope="row"><label for="lgmw-sso-' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label></th><td><input type="text" id="lgmw-sso-' . esc_attr( $name ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" class="regular-text ' . esc_attr( $class ) . '" placeholder="' . esc_attr( $placeholder ) . '"></td></tr>';
	}
}
