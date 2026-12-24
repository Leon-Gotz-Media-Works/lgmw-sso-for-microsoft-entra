<?php
// Removes settings, the stored secret and the log. User links (user meta) are
// kept unless LGMW_SSO_REMOVE_DATA is true, so a reinstall does not lock anyone out.

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

function lgmw_sso_uninstall_site() {
	delete_option( 'lgmw_sso_app' );
	delete_option( 'lgmw_sso_secret' );
	delete_option( 'lgmw_sso_site' );
	delete_option( 'lgmw_sso_log' );
	delete_option( 'lgmw_sso_uri' );
}

if ( is_multisite() ) {
	delete_site_option( 'lgmw_sso_app' );
	delete_site_option( 'lgmw_sso_secret' );
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $lgmw_sso_blog ) {
		switch_to_blog( $lgmw_sso_blog );
		try {
			lgmw_sso_uninstall_site();
		} finally {
			restore_current_blog();
		}
	}
} else {
	lgmw_sso_uninstall_site();
}

if ( defined( 'LGMW_SSO_REMOVE_DATA' ) && LGMW_SSO_REMOVE_DATA ) {
	foreach ( array( 'lgmw_sso_oid', 'lgmw_sso_tid', 'lgmw_sso_linked', 'lgmw_sso_manual' ) as $lgmw_sso_key ) {
		delete_metadata( 'user', 0, $lgmw_sso_key, '', true );
	}
}
