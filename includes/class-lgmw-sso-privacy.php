<?php
defined( 'ABSPATH' ) || exit;

/**
 * WordPress privacy tools: text for the privacy policy guide, export and
 * erasure of the Microsoft identifiers stored with a user.
 */
class LGMW_SSO_Privacy {

	const ID = 'lgmw-sso-for-microsoft-entra';

	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'policy' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'erasers' ) );
	}

	public static function policy() {
		$text = '<p>' . esc_html__( 'If you sign in with Microsoft, you are sent to Microsoft and sign in there. We store the ID of your Microsoft account and of your organization, your Microsoft user name and the time of linking with your user account. If roles depend on groups, we ask Microsoft at sign-in which of our groups you belong to; the answer is not stored. A log keeps sign-ins and changes for 90 days without name, e-mail address or IP address. A cookie is needed for up to 10 minutes during sign-in.', 'lgmw-sso-for-microsoft-entra' ) . '</p>';
		wp_add_privacy_policy_content( 'LGMW SSO for Microsoft Entra ID', $text );
	}

	public static function exporters( $list ) {
		$list[ self::ID ] = array(
			'exporter_friendly_name' => __( 'Microsoft account', 'lgmw-sso-for-microsoft-entra' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $list;
	}

	public static function erasers( $list ) {
		$list[ self::ID ] = array(
			'eraser_friendly_name' => __( 'Microsoft account', 'lgmw-sso-for-microsoft-entra' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $list;
	}

	public static function export( $email ) {
		$user = get_user_by( 'email', $email );
		$data = array();
		if ( $user && LGMW_SSO_Accounts::has_link( $user->ID ) ) {
			$info   = get_user_meta( $user->ID, LGMW_SSO_Accounts::META_INFO, true );
			$time   = is_array( $info ) && ! empty( $info['t'] ) ? wp_date( 'c', (int) $info['t'] ) : '';
			$data[] = array(
				'group_id'    => 'lgmw-sso',
				'group_label' => __( 'Microsoft account', 'lgmw-sso-for-microsoft-entra' ),
				'item_id'     => 'lgmw-sso-' . $user->ID,
				'data'        => array(
					array( 'name' => __( 'Microsoft user name', 'lgmw-sso-for-microsoft-entra' ), 'value' => LGMW_SSO_Accounts::linked_upn( $user->ID ) ),
					array( 'name' => __( 'Object ID', 'lgmw-sso-for-microsoft-entra' ), 'value' => get_user_meta( $user->ID, LGMW_SSO_Accounts::META_OID, true ) ),
					array( 'name' => __( 'Directory (tenant) ID', 'lgmw-sso-for-microsoft-entra' ), 'value' => get_user_meta( $user->ID, LGMW_SSO_Accounts::META_TID, true ) ),
					array( 'name' => __( 'Linked', 'lgmw-sso-for-microsoft-entra' ), 'value' => $time ),
				),
			);
		}
		return array( 'data' => $data, 'done' => true );
	}

	public static function erase( $email ) {
		$user    = get_user_by( 'email', $email );
		$removed = $user && LGMW_SSO_Accounts::has_link( $user->ID );
		if ( $removed ) {
			LGMW_SSO_Accounts::unlink( $user->ID );
			LGMW_SSO_Log::add( 'unlinked', $user->ID, 'by ' . get_current_user_id() );
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
	}
}
