<?php
/*
 * Test harness for acmepfblockerpatch (runs on Linux, not on pfSense).
 *
 * Stubs the pfSense functions the patch uses, extracts the patch's code
 * block from a PATCHED acme.inc, and runs it through 8 scenarios.
 *
 * Usage (as root, because the fake pfctl is installed at /sbin/pfctl):
 *   cp tools/fakepfctl.sh /sbin/pfctl
 *   mkdir -p /tmp/inc && touch /tmp/inc/interfaces.inc /tmp/inc/gwlb.inc
 *   php -d include_path=.:/tmp/inc tools/test_harness.php /path/to/patched/acme.inc
 * Expect: "FAILURES: 0"
 * NEVER run this on a real firewall: it replaces /sbin/pfctl.
 */
namespace {
	$T = '/tmp/acmepfb_test';
	define('ACME_PFB_FILTER_LOG', "$T/filter.log");
	define('ACME_PFB_HAPROXY_LOG', "$T/haproxy.log");
	define('ACME_PFB_DATA_DIR', "$T/data");
	define('ACME_PFB_PFBLOCKER_COPY', "$T/pfblockerng/acme_letsencrypt_ips.txt");
	define('ACME_PFB_GRACE_SECONDS', 0);
	define('ACME_PFB_LOG_SETTLE_SECONDS', 0);
	define('LOG_PREFIX_PKG_ACME', 'ACME');
	$GLOBALS['cfg_disablereplyto'] = false;
	function logger($p, $m, $x = null) { file_put_contents($GLOBALS['T'] . '/syslog', "$m\n", FILE_APPEND); }
	function get_configured_interface_list() { return array('wan' => 'wan', 'lan' => 'lan', 'opt5' => 'opt5', 'opt9' => 'opt9'); }
	function interface_has_gateway($f) { return in_array($f, array('wan', 'opt5', 'opt9')); }
	function get_real_interface($f) { return array('wan' => 'ice0', 'lan' => 'ice1.10', 'opt5' => 'igb1', 'opt9' => 'bad;if')[$f]; }
	function get_interface_ip($f) { return array('wan' => '148.76.25.195', 'lan' => '10.0.0.1', 'opt5' => '108.5.2.218', 'opt9' => '1.1.1.1')[$f]; }
	function get_interface_gateway($f) { return array('wan' => '148.76.24.1', 'opt5' => '108.5.2.1', 'opt9' => '1.1.1.254')[$f] ?? ''; }
	function convert_friendly_interface_to_friendly_descr($f) { return array('wan' => 'WAN', 'opt5' => 'WAN2', 'opt9' => 'BAD')[$f]; }
	function config_path_enabled($a, $b) { return $GLOBALS['cfg_disablereplyto']; }
	function is_ipaddrv4($ip) { return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false; }
	function mwexec($cmd, $nolog = false) { $o = array(); $rc = 0; exec($cmd . ' 2>/dev/null', $o, $rc); return $rc; }
}
namespace pfsense_pkg\acme {
	$src = file_get_contents($argv[1] ?? 'acme.inc');
	$a = strpos($src, "\t/*\n\t * =====================================================================\n\t * acmepfblockerpatch");
	$b = strpos($src, "\t/* ===================== end acmepfblockerpatch");
	eval(substr($src, $a, $b - $a));

	function ok($cond, $msg) { echo ($cond ? "PASS " : "FAIL ") . $msg . "\n"; if (!$cond) { $GLOBALS['fails']++; } }
	$GLOBALS['fails'] = 0;
	$T = '/tmp/acmepfb_test';
	function reset_env($T) { exec("rm -rf $T"); mkdir("$T/pfblockerng", 0755, true); file_put_contents("$T/filter.log", "Dec 13 11:00:00 pfSense filterlog[1]: old line\n"); file_put_contents("$T/haproxy.log", "Dec 13 11:00:00 pfSense haproxy[1]: 9.9.9.9:1 [13/Dec/2026:11:00:00.000] http-edge acme \"GET /.well-known/acme-challenge/OLD HTTP/1.1\"\n"); }
	function fl($src, $tracker = 4100000080, $action = 'pass', $if = 'ice0') { return "Dec 13 11:08:02 pfSense filterlog[3672]: 1,82,userrules/acme_http01_1_1,$tracker,$if,match,$action,in,4,0x0,,50,1286,0,none,6,tcp,40,$src,148.76.25.195,51388,80,0,S,2283901598,,1024,,\n"; }
	function hl($src, $path) { return "Dec 13 11:08:03 pfSense haproxy[14454]: $src:5555 [13/Dec/2026:11:08:03.100] http-edge acme-be-8085_ipvANY/acme 0/0/0/1/1 200 150 - - ---- 1/1/0/0/0 0/0 \"GET $path HTTP/1.1\"\n"; }

	$cert = array('name' => 'fw752', 'a_domainlist' => array('item' => array(
		array('name' => 'a.example', 'method' => 'dns_cloudflare', 'status' => 'enable'),
		array('name' => 'b.example', 'method' => 'standalone', 'status' => 'enable'))));

	/* ---- Scenario 1: normal run, 2 WANs, scanner + 2 validators ---- */
	reset_env($T);
	file_put_contents("$T/table_pfB_Europe_v4", "18.1.1.1\n");
	$ctx = acme_pfb_open($cert, 'letsencrypt-production-2');
	$rules = @file_get_contents("$T/loaded_rules");
	ok(is_array($ctx), "open returns context");
	ok(substr_count($rules, "\n") == 2, "two rules (WAN + WAN2), LAN and bad-name iface skipped");
	ok(strpos($rules, "pass in log quick on ice0 reply-to ( ice0 148.76.24.1 ) inet proto tcp from any to (ice0) port 80 ridentifier 4100000080 flags S/SA keep state label \"acmepfb WAN\"") !== false, "WAN rule text exact");
	ok(strpos($rules, "on igb1 reply-to ( igb1 108.5.2.1 )") !== false, "WAN2 rule has its own reply-to");
	ok(strpos($rules, 'bad;if') === false, "unsafe interface name rejected");
	ok(preg_match('#^userrules/acme_http01_\d+_\d+$#', $ctx['anchor']) == 1, "anchor under userrules");
	/* during the run */
	file_put_contents("$T/filter.log", fl('45.1.1.1') . fl('18.1.1.1') . fl('3.2.2.2', 4100000080, 'pass', 'igb1') . fl('77.7.7.7', 1770009039, 'block'), FILE_APPEND);
	file_put_contents("$T/haproxy.log", hl('45.1.1.1', '/') . hl('18.1.1.1', '/.well-known/acme-challenge/TOK') . hl('3.2.2.2', '/.well-known/acme-challenge/TOK') . hl('66.6.6.6', '/.well-known/acme-challenge/TOK'), FILE_APPEND);
	acme_pfb_close($ctx, $cert, 'letsencrypt-production-2', true);
	$calls = file_get_contents("$T/pfctl.calls");
	ok(strpos($calls, "-a " . $ctx['anchor'] . " -F rules") !== false || strpos($calls, "-a '" . $ctx['anchor'] . "' -F rules") !== false, "anchor flushed on close");
	ok($ctx['closed'] === true, "context marked closed");
	$list = file_get_contents("$T/data/letsencrypt_ips.txt");
	$ips = array_values(array_filter(explode("\n", $list), function ($l) { return $l !== '' && $l[0] != '#'; }));
	ok($ips == array('3.2.2.2', '18.1.1.1', '66.6.6.6'), "LE list = confirmed only, numeric order: " . implode(',', $ips));
	ok(strpos($list, '9.9.9.9') === false, "pre-run haproxy line ignored");
	ok(file_get_contents("$T/pfblockerng/acme_letsencrypt_ips.txt") === $list, "pfBlockerNG copy written");
	$hist = file_get_contents("$T/data/validation_history.csv");
	ok(strpos($hist, ",45.1.1.1,unconfirmed,") !== false, "scanner recorded as unconfirmed");
	ok(strpos($hist, ",18.1.1.1,confirmed,pfB_Europe_v4") !== false, "blocked validator shows pfBlocker table");
	ok(strpos($hist, "igb1,3.2.2.2,confirmed") !== false, "WAN2 hit recorded with interface");
	ok(strpos($hist, "77.7.7.7") === false, "other rules' hits ignored");
	ok(substr_count($hist, "time_utc") == 1, "CSV header written once");

	/* ---- Scenario 2: second run merges, no duplicates; staging/other CA ---- */
	$ctx = acme_pfb_open($cert, 'letsencrypt-production-2');
	file_put_contents("$T/haproxy.log", hl('18.1.1.1', '/.well-known/acme-challenge/X') . hl('52.0.0.1', '/.well-known/acme-challenge/X'), FILE_APPEND);
	acme_pfb_close($ctx, $cert, 'letsencrypt-production-2', true);
	$list = file_get_contents("$T/data/letsencrypt_ips.txt");
	ok(substr_count($list, "18.1.1.1") == 1 && strpos($list, "52.0.0.1") !== false && strpos($list, "Count: 4") !== false, "merge without duplicates");
	$ctx = acme_pfb_open($cert, 'zerossl-production');
	file_put_contents("$T/haproxy.log", hl('91.0.0.1', '/.well-known/acme-challenge/Z'), FILE_APPEND);
	acme_pfb_close($ctx, $cert, 'zerossl-production', true);
	ok(strpos(file_get_contents("$T/data/letsencrypt_ips.txt"), "91.0.0.1") === false, "non-LE CA not added to LE list");
	ok(strpos(file_get_contents("$T/data/validation_history.csv"), "zerossl-production,ok,?,91.0.0.1,confirmed") !== false, "non-LE CA still in history");

	/* ---- Scenario 3: no standalone domain -> nothing opened ---- */
	@unlink("$T/pfctl.calls");
	$c2 = $cert; $c2['a_domainlist']['item'][1]['status'] = 'disable';
	ok(acme_pfb_open($c2, 'letsencrypt-production-2') === null && !file_exists("$T/pfctl.calls"), "disabled standalone domain: no pfctl at all");

	/* ---- Scenario 4: exception inside signCertificate still closes ---- */
	@unlink("$T/pfctl.calls");
	$result = true;
	try {
		$pfbctx = acme_pfb_open($cert, 'letsencrypt-production-2');
		try { throw new \RuntimeException("boom"); } finally { acme_pfb_close($pfbctx, $cert, 'letsencrypt-production-2', $result); }
	} catch (\RuntimeException $e) {}
	ok(strpos(file_get_contents("$T/pfctl.calls"), "-F rules") !== false, "rule flushed when acme.sh throws");

	/* ---- Scenario 5: stale anchors ---- */
	@unlink("$T/pfctl.calls");
	$me = getmypid(); $old = time() - 7200; $fresh = time();
	file_put_contents("$T/anchors", "  userrules/acme_http01_999999_$fresh\n  userrules/acme_http01_{$me}_$old\n  userrules/acme_http01_{$me}_$fresh\n  userrules/somethingelse\n");
	acme_pfb_cleanup_stale();
	$calls = file_get_contents("$T/pfctl.calls");
	ok(strpos($calls, "acme_http01_999999_$fresh") !== false, "dead-pid anchor flushed");
	ok(strpos($calls, "acme_http01_{$me}_$old") !== false, "too-old anchor flushed");
	ok(strpos($calls, "acme_http01_{$me}_$fresh' -F") === false && strpos($calls, "acme_http01_{$me}_$fresh -F") === false, "live, fresh anchor kept");
	ok(strpos($calls, "somethingelse") === false, "other anchors untouched");
	@unlink("$T/anchors");

	/* ---- Scenario 6: log rotated during run ---- */
	$ctx = acme_pfb_open($cert, 'letsencrypt-production-2');
	rename("$T/haproxy.log", "$T/haproxy.log.0");
	file_put_contents("$T/haproxy.log.0", hl('13.13.13.13', '/.well-known/acme-challenge/R'), FILE_APPEND);
	file_put_contents("$T/haproxy.log", hl('14.14.14.14', '/.well-known/acme-challenge/R'));
	acme_pfb_close($ctx, $cert, 'letsencrypt-production-2', true);
	$list = file_get_contents("$T/data/letsencrypt_ips.txt");
	ok(strpos($list, "13.13.13.13") !== false && strpos($list, "14.14.14.14") !== false, "rotation: both old-tail and new file read");

	/* ---- Scenario 7: disable reply-to honored ---- */
	$GLOBALS['cfg_disablereplyto'] = true;
	$ctx = acme_pfb_open($cert, 'letsencrypt-production-2');
	ok(strpos(file_get_contents("$T/loaded_rules"), "reply-to") === false, "no reply-to when disabled in System > Advanced");
	acme_pfb_close($ctx, $cert, 'letsencrypt-production-2', true);
	$GLOBALS['cfg_disablereplyto'] = false;

	/* ---- Scenario 8: no detailed HAProxy logging -> warning ---- */
	@unlink("$T/syslog");
	$ctx = acme_pfb_open($cert, 'letsencrypt-production-2');
	file_put_contents("$T/filter.log", fl('20.20.20.20'), FILE_APPEND);
	file_put_contents("$T/haproxy.log", "Dec 13 11:09:00 pfSense haproxy[1]: Connect from 20.20.20.20:1 to 148.76.25.195:80 (http-edge/HTTP)\n", FILE_APPEND);
	acme_pfb_close($ctx, $cert, 'letsencrypt-production-2', true);
	ok(strpos(file_get_contents("$T/syslog"), "Detailed logging") !== false, "warns when HAProxy detailed logging is off");

	echo "\nFAILURES: {$GLOBALS['fails']}\n";
}
