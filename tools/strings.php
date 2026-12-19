<?php
// Lists translatable strings (single + plural) from the plugin. Usage: php tools/strings.php
$out = array();
foreach ( array_merge( glob( __DIR__ . '/../*.php' ), glob( __DIR__ . '/../includes/*.php' ) ) as $f ) {
	$src = file_get_contents( $f );
	preg_match_all( "/(?:__|esc_html__|esc_attr__|esc_html_e|esc_attr_e|_e)\(\s*'((?:[^'\\\\]|\\\\.)*)'/", $src, $m );
	foreach ( $m[1] as $s ) { $out[ stripslashes( $s ) ] = 1; }
	preg_match_all( "/_n\(\s*'((?:[^'\\\\]|\\\\.)*)',\s*'((?:[^'\\\\]|\\\\.)*)'/", $src, $m, PREG_SET_ORDER );
	foreach ( $m as $p ) { $out[ stripslashes( $p[1] ) . "\0" . stripslashes( $p[2] ) ] = 1; }
}
echo json_encode( array_keys( $out ), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
