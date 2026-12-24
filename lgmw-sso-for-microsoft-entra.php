<?php
/**
 * Plugin Name:       LGMW SSO for Microsoft Entra ID
 * Plugin URI:        https://github.com/Leon-Gotz-Media-Works/lgmw-sso-for-microsoft-entra
 * Description:       Sign in to WordPress with Microsoft Entra ID (OpenID Connect). Links accounts by object ID, optional roles from Entra groups, works on single sites and multisite networks.
 * Version:           0.4.0
 * Requires at least: 6.4
 * Requires PHP:      8.0
 * Author:            Leon Götz Media Works
 * Author URI:        https://lgmw.de/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lgmw-sso-for-microsoft-entra
 * Domain Path:       /languages
 */

defined( 'ABSPATH' ) || exit;

define( 'LGMW_SSO_VERSION', '0.4.0' );
define( 'LGMW_SSO_FILE', __FILE__ );
define( 'LGMW_SSO_DIR', plugin_dir_path( __FILE__ ) );

require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-settings.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-log.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-jwt.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-client.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-accounts.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-login.php';

add_action( 'init', function () {
	load_plugin_textdomain( 'lgmw-sso-for-microsoft-entra', false, dirname( plugin_basename( LGMW_SSO_FILE ) ) . '/languages' );
} );

LGMW_SSO_Accounts::init();
LGMW_SSO_Login::init();

if ( is_admin() ) {
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-admin.php';
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-profile.php';
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-privacy.php';
	LGMW_SSO_Admin::init();
	LGMW_SSO_Profile::init();
	LGMW_SSO_Privacy::init();
}
