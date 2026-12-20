<?php
// Builds languages/*.po and *.mo from tools/de.php. Fails if a string is missing.
// Usage: php tools/build-languages.php

$root  = dirname( __DIR__ );
$td    = 'lgmw-sso-for-microsoft-entra';
$tr    = require __DIR__ . '/de.php';
$found = json_decode( shell_exec( 'php ' . escapeshellarg( __DIR__ . '/strings.php' ) ), true );

$missing = array_diff( $found, array_keys( $tr ) );
if ( $missing ) {
	fwrite( STDERR, "Missing:\n" . implode( "\n", $missing ) . "\n" );
	exit( 1 );
}

function lgmw_po_str( $s ) {
	return '"' . addcslashes( $s, "\"\\\n" ) . '"';
}

foreach ( array( 'de_DE', 'de_DE_formal' ) as $locale ) {
	$po  = "msgid \"\"\nmsgstr \"\"\n";
	$po .= "\"Project-Id-Version: LGMW SSO for Microsoft Entra ID\\n\"\n";
	$po .= "\"Language: {$locale}\\n\"\n\"MIME-Version: 1.0\\n\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\"Content-Transfer-Encoding: 8bit\\n\"\n";
	$po .= "\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\n";

	$entries = array( '' => "Project-Id-Version: LGMW SSO for Microsoft Entra ID\nLanguage: {$locale}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\nPlural-Forms: nplurals=2; plural=(n != 1);\n" );
	foreach ( $tr as $id => $str ) {
		if ( is_array( $str ) ) {
			list( $one, $many ) = explode( "\0", $id );
			$po .= 'msgid ' . lgmw_po_str( $one ) . "\nmsgid_plural " . lgmw_po_str( $many ) . "\nmsgstr[0] " . lgmw_po_str( $str[0] ) . "\nmsgstr[1] " . lgmw_po_str( $str[1] ) . "\n\n";
			$entries[ $id ] = $str[0] . "\0" . $str[1];
		} else {
			$po .= 'msgid ' . lgmw_po_str( $id ) . "\nmsgstr " . lgmw_po_str( $str ) . "\n\n";
			$entries[ $id ] = $str;
		}
	}
	file_put_contents( "$root/languages/$td-$locale.po", $po );

	// .mo: sorted originals, little endian, no hash table.
	ksort( $entries, SORT_STRING );
	$n      = count( $entries );
	$ids    = '';
	$strs   = '';
	$idx_o  = array();
	$idx_t  = array();
	foreach ( $entries as $id => $str ) {
		$idx_o[] = array( strlen( $id ), strlen( $ids ) );
		$ids    .= $id . "\0";
		$idx_t[] = array( strlen( $str ), strlen( $strs ) );
		$strs   .= $str . "\0";
	}
	$o_tab = 28;
	$t_tab = $o_tab + $n * 8;
	$o_dat = $t_tab + $n * 8;
	$t_dat = $o_dat + strlen( $ids );
	$mo    = pack( 'V7', 0x950412de, 0, $n, $o_tab, $t_tab, 0, $o_dat );
	foreach ( $idx_o as $e ) {
		$mo .= pack( 'V2', $e[0], $e[1] + $o_dat );
	}
	foreach ( $idx_t as $e ) {
		$mo .= pack( 'V2', $e[0], $e[1] + $t_dat );
	}
	$mo .= $ids . $strs;
	file_put_contents( "$root/languages/$td-$locale.mo", $mo );
	echo "$locale: $n strings\n";
}
