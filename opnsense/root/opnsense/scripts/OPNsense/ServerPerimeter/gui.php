#!/usr/local/bin/php
<?php

/*
 * Moves the web GUI of OPNsense away from ports 80 and 443, which belong to the sites behind HAProxy.
 *
 *   gui.php state        {"port", "redirect", "waiting"} as JSON; waiting: a move that nobody confirmed yet
 *   gui.php move PORT    the GUI answers on PORT and leaves port 80; without "keep" it goes back after two minutes
 *   gui.php keep         the GUI was reached at its new port: it stays there
 *   gui.php back NUMBER  takes the move with this number back unless it was confirmed
 */

set_include_path('.:/usr/local/etc/inc:/usr/local/opnsense/mvc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

const WAITING = '/var/run/serverperimeter-gui.json';
const SECONDS = 120;

function leave(string $why): never
{
    echo $why . "\n";
    exit(1);
}

/** port and "no redirect from 80" of the GUI, '' for the values OPNsense starts with */
function now(): array
{
    $g = Config::getInstance()->object()->system->webgui;
    return [(string)$g->port, (string)$g->disablehttpredirect];
}

function set(array $to): void
{
    $g = Config::getInstance()->object()->system->webgui;
    foreach (['port', 'disablehttpredirect'] as $i => $key) {
        if ($to[$i] === '') {
            unset($g->$key);
        } else {
            $g->$key = $to[$i];
        }
    }
    Config::getInstance()->save(['description' => 'ServerPerimeter: port of the web GUI']);
    // the rule that keeps administrators on the LAN from locking themselves out names the port
    exec('/usr/local/sbin/configctl filter reload; /usr/local/sbin/configctl webgui restart 1');
}

$lock = fopen('/var/run/serverperimeter-gui.lock', 'ce');
flock($lock, LOCK_EX);
$waiting = json_decode((string)@file_get_contents(WAITING), true);
[$port, $quiet] = now();
switch ($argv[1] ?? '') {
    case 'state':
        $http = (string)Config::getInstance()->object()->system->webgui->protocol === 'http';
        echo json_encode(['port' => (int)($port ?: ($http ? 80 : 443)), 'redirect' => !$http && $quiet === '', 'waiting' => (bool)$waiting]);
        break;
    case 'move':
        $to = (int)($argv[2] ?? 0);
        if ($to < 1024 || $to > 65535) {
            leave('Choose a port from 1024 to 65535.');
        }
        if ($waiting) {
            leave('The last move is not confirmed yet. Open the web GUI at its new address, or wait two minutes.');
        }
        exec('/usr/bin/sockstat -46 -l -P tcp -p ' . $to, $used);
        if (count($used) > 1 && (string)$to !== $port) {
            leave("Port $to is in use. Choose another one.");
        }
        $number = bin2hex(random_bytes(8));
        file_put_contents(WAITING, json_encode(['number' => $number, 'back' => [$port, $quiet]]));
        exec('/usr/sbin/daemon -f /bin/sh -c ' . escapeshellarg('sleep ' . SECONDS . '; exec ' . __FILE__ . ' back ' . $number));
        set([(string)$to, '1']);
        echo "OK\n";
        break;
    case 'keep':
        @unlink(WAITING);
        echo "OK\n";
        break;
    case 'back':
        if ($waiting && $waiting['number'] === ($argv[2] ?? '')) {
            unlink(WAITING);
            set($waiting['back']);
            syslog(LOG_NOTICE, 'serverperimeter: nobody opened the web GUI at its new port; it is back at the old one');
        }
        break;
    default:
        leave('usage: gui.php state | move PORT | keep | back NUMBER');
}
