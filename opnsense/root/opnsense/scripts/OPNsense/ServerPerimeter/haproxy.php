#!/usr/local/bin/php
<?php

/*
 * Keeps ServerPerimeter's rules in the HAProxy configuration of OPNsense.
 *
 *   haproxy.php state              the sites and which of them are protected, as JSON
 *   haproxy.php protect UUID,...   exactly these sites are protected ("none": none of them)
 *   haproxy.php apply              stores the rules found in the configuration text on stdin (called by the panel)
 *   haproxy.php reload             makes HAProxy load its files again (called when country or network data is new)
 *
 * The rules stand between "# BEGIN SERVERPERIMETER" and "# END SERVERPERIMETER" in the free option fields of a public
 * service and of the global parameters; whatever else is in these fields stays. A change is applied only when HAProxy
 * accepts it, and taken back when it does not load.
 *
 * Ends with 0: done, 3: refused, nothing changed, 4: did not load, the previous configuration is back.
 */

set_include_path('.:/usr/local/etc/inc:/usr/local/opnsense/mvc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\HAProxy\HAProxy;

const PANEL = '/usr/local/serverperimeter/serverperimeter';
const ACTIVE = '/usr/local/etc/haproxy.conf';
const STAGED = '/usr/local/etc/haproxy.conf.staging';
const ACTION = 'ServerPerimeter verification';
const TABLES = 'HPM-URLGUARD-TABLES';

function leave(int $code, string $why): never
{
    echo $why . "\n";
    exit($code);
}

function run(string $command, ?int &$status = null): string
{
    exec($command . ' 2>&1', $out, $status);
    return trim(implode("\n", $out));
}

/** the block from its BEGIN line to its END line, null when it is not there */
function block(string $text, string $name): ?string
{
    $n = preg_quote($name, '/');
    return preg_match("/^[ \t]*# BEGIN {$n}(?=[ \t(]|\$).*?^[ \t]*# END {$n}[ \t]*\$/ms", $text, $m) ? $m[0] : null;
}

function without(string $text, ?string $block): string
{
    return $block === null ? $text : preg_replace("/^\n+|\n+\$/", '', str_replace([$block . "\n", $block], '', $text));
}

/** the site a rule block was written for */
function owner(string $text): ?string
{
    return preg_match('/^[ \t]*# BEGIN SERVERPERIMETER RULES (\S+)[ \t]*$/m', $text, $m) ? $m[1] : null;
}

function renamed(string $block, string $from, string $to): string
{
    $f = preg_quote($from, '/');
    return preg_replace("/^([ \t]*# (?:BEGIN|END) (?:SERVERPERIMETER RULES|HPM-[A-Z]+) )$f(?=\\s|\$)/m", '${1}' . $to, $block);
}

function plain($field): string
{
    return str_replace("\r", '', (string)$field);
}

function save(HAProxy $model): void
{
    $bad = [];
    foreach ($model->performValidation() as $e) {
        $bad[] = $e->getField() . ': ' . $e->getMessage();
    }
    if ($bad) {
        leave(3, "OPNsense does not accept the HAProxy settings:\n" . implode("\n", $bad));
    }
    $model->serializeToConfig();
    Config::getInstance()->save(['description' => 'ServerPerimeter: HAProxy rules']);
}

function staged(): string
{
    $said = run('/usr/local/sbin/configctl template reload OPNsense/HAProxy');
    if ($said !== 'OK') {
        leave(3, "OPNsense could not write the HAProxy configuration: $said");
    }
    return (string)@file_get_contents(STAGED);
}

function pending(): bool
{
    return is_file(ACTIVE) && staged() !== file_get_contents(ACTIVE);
}

/** global options and options, linked actions of every site: what this program changes, and can put back */
function fields(HAProxy $model): array
{
    $out = ['' => [(string)$model->general->tuning->customOptions, '']];
    foreach ($model->frontends->frontend->iterateItems() as $f) {
        $out[$f->getAttribute('uuid')] = [(string)$f->customOptions, (string)$f->linkedActions];
    }
    return $out;
}

function put(HAProxy $model, array $fields): void
{
    $model->general->tuning->customOptions = $fields[''][0];
    foreach ($model->frontends->frontend->iterateItems() as $f) {
        [$f->customOptions, $f->linkedActions] = $fields[$f->getAttribute('uuid')] ?? [(string)$f->customOptions, (string)$f->linkedActions];
    }
}

/** stores the fields, has HAProxy check and load them; the old ones come back when that fails */
function change(array $new): void
{
    $model = new HAProxy();
    $old = fields($model);
    if ($new == $old) {
        return;
    }
    put($model, $new);
    save($model);
    $back = function () use ($old) {
        $model = new HAProxy();
        put($model, $old);
        save($model);
        staged();
    };
    staged();
    // the files the configuration names (certificates, error pages) are written by OPNsense's own set-up step
    run('/usr/local/opnsense/scripts/OPNsense/HAProxy/setup.sh');
    $said = run('/usr/local/sbin/haproxy -c -f ' . STAGED, $status);
    if ($status !== 0) {
        $back();
        leave(3, $said);
    }
    if ((string)$model->general->enabled !== '1') {
        return;
    }
    $said = reload();
    run('/usr/local/etc/rc.d/haproxy status', $status);
    if ($status !== 0 || file_get_contents(ACTIVE) !== file_get_contents(STAGED)) {
        $back();
        reload();
        leave(4, "HAProxy did not load the new configuration: $said");
    }
}

function listening(): array
{
    // USER COMMAND PID ... of every process that takes new connections for HAProxy
    preg_match_all('/^\S+\s+haproxy\s+(\d+)\s/m', run('/usr/bin/sockstat -46 -l -P tcp'), $m);
    return array_unique($m[1]);
}

/**
 * Loads the configuration, one caller at a time. Two reloads at the same moment, as from the pages of OPNsense, leave
 * a process nobody knows: it goes on taking half of the visitors with the old rules. Such a one is told to finish.
 */
function reload(): string
{
    $said = run('/usr/local/sbin/configctl haproxy reload');
    $until = microtime(true) + 5;
    do {
        usleep(200000);
        $known = trim((string)@file_get_contents('/var/run/haproxy.pid'));
        $others = array_diff(listening(), [$known]);
    } while ($others && microtime(true) < $until);
    if ($known !== '') {
        foreach ($others as $pid) {
            run('/bin/kill -USR1 ' . (int)$pid);
        }
    }
    return $said;
}

function action_id(HAProxy $model): ?string
{
    foreach ($model->actions->action->iterateItems() as $a) {
        if ((string)$a->name === ACTION) {
            return $a->getAttribute('uuid');
        }
    }
    return null;
}

function refuse_pending(): void
{
    if (pending()) {
        leave(3, 'HAProxy has changes in OPNsense that are not applied yet. Apply them under Services: HAProxy first.');
    }
}

function state(): void
{
    $model = new HAProxy();
    $names = [];
    foreach ($model->actions->action->iterateItems() as $a) {
        // these answer the visitor before our rules are asked
        if ((string)$a->name !== ACTION && preg_match('/redirect|return|silent|\bdeny|\ballow/', $a->type . ' ' . $a->custom)) {
            $names[$a->getAttribute('uuid')] = (string)$a->name;
        }
    }
    $sites = [];
    foreach ($model->frontends->frontend->iterateItems() as $f) {
        $sites[] = [
            'uuid' => $f->getAttribute('uuid'),
            'name' => (string)$f->name,
            'description' => (string)$f->description,
            'bind' => (string)$f->bind,
            'enabled' => (string)$f->enabled === '1',
            'http' => (string)$f->mode === 'http',
            'protected' => owner(plain($f->customOptions)) !== null,
            'before' => array_values(array_intersect_key($names, array_flip(explode(',', (string)$f->linkedActions)))),
        ];
    }
    echo json_encode(['haproxy' => (string)$model->general->enabled === '1', 'sites' => $sites]);
}

function protect(array $wanted): void
{
    refuse_pending();
    $model = new HAProxy();
    $sites = [];
    $kept = null;
    foreach ($model->frontends->frontend->iterateItems() as $f) {
        $id = $f->getAttribute('uuid');
        $text = plain($f->customOptions);
        $name = owner($text);
        if ($name !== null) {
            $kept ??= [$name, block($text, "SERVERPERIMETER RULES $name")];
        }
        if (in_array($id, $wanted) && (string)$f->mode !== 'http') {
            leave(3, "{$f->name}: only services of the type HTTP / HTTPS can be protected.");
        }
        $sites[$id] = [(string)$f->name, $text, $name];
    }
    if (array_diff($wanted, array_keys($sites))) {
        leave(3, 'This public service does not exist any more. Reload the page.');
    }
    $names = array_map(fn($id) => $sites[$id][0], $wanted);
    $made = null;
    if ($wanted) {
        $said = run(PANEL . ' snippet files', $status);
        if ($status !== 0) {
            leave(3, $said);
        }
        $said = run(PANEL . ' snippet blocks ' . implode(' ', array_map('escapeshellarg', $names)), $status);
        $made = json_decode($said, true);
        if ($status !== 0 || !$made) {
            leave(3, $said);
        }
        if (action_id($model) === null) {
            // a relation to an entry is accepted only when the entry was there at the start of the program
            $a = $model->actions->action->Add();
            $a->name = ACTION;
            $a->description = 'Kept by ServerPerimeter: the way to its browser check';
            $a->type = 'custom';
            $a->custom = $made['to_panel'];
            save($model);
            pcntl_exec('/usr/local/bin/php', [__FILE__, 'protect', implode(',', $wanted)]);
            leave(3, 'php could not be started again');
        }
    }
    $action = action_id($model);
    $new = fields($model);
    foreach ($sites as $id => [$name, $text, $was]) {
        $rules = $was === null ? null : block($text, "SERVERPERIMETER RULES $was");
        if ($was !== null && $rules === null) {
            leave(3, "$name: the END line of the ServerPerimeter rules is missing in its options.");
        }
        $own = without($text, $rules);
        $links = array_filter(explode(',', $new[$id][1]), fn($x) => $x !== '' && $x !== $action);
        if (in_array($id, $wanted)) {
            // a site that joins gets the decision order and the limits the others have
            $rules = match (true) {
                $rules !== null => renamed($rules, $was, $name),
                $kept !== null => renamed($kept[1], $kept[0], $name),
                default => $made['frontends'][$name],
            };
            $own = $rules . ($own === '' ? '' : "\n" . $own);
            // before the administrator's own actions: the check has to be reachable whatever they do
            array_unshift($links, $action);
        }
        if ($was !== null || in_array($id, $wanted)) {
            $new[$id] = [$own, implode(',', $links)];
        }
    }
    $global = plain($new[''][0]);
    $parts = [block($global, 'SERVERPERIMETER GLOBAL'), block($global, 'SERVERPERIMETER BACKENDS'), block($global, TABLES)];
    $own = array_reduce($parts, 'without', $global);
    if ($wanted) {
        // sections of their own start in the last two: they have to stand after every global option
        $own = implode("\n", array_filter([$parts[0] ?? $made['global'], $own, $parts[1] ?? $made['backends'], $parts[2]], fn($x) => (string)$x !== ''));
    }
    if ($own !== $global) {
        $new[''][0] = $own;
    }
    change($new);
    if (!$wanted && $action !== null) {
        $model = new HAProxy();
        $model->actions->action->del($action);
        save($model);
        copy(STAGED, STAGED . '.sp');
        // the unused entry leaves no trace in the file
        if (staged() !== file_get_contents(STAGED . '.sp') && (string)$model->general->enabled === '1') {
            reload();
        }
        unlink(STAGED . '.sp');
    }
}

function apply(string $text): void
{
    refuse_pending();
    $new = fields(new HAProxy());
    foreach ($new as $id => [$options, $links]) {
        $options = plain($options);
        if ($id === '') {
            foreach (['SERVERPERIMETER GLOBAL', 'SERVERPERIMETER BACKENDS'] as $name) {
                $old = block($options, $name);
                $now = block($text, $name);
                if ($old === null || $now === null) {
                    leave(3, "The block $name is missing. Save the protected sites again under Services: ServerPerimeter.");
                }
                $options = str_replace($old, $now, $options);
            }
            $options = without($options, block($options, TABLES));
            $tables = block($text, TABLES);
            $new[$id][0] = $options . ($tables === null ? '' : "\n" . $tables);
        } elseif (($name = owner($options)) !== null) {
            $old = block($options, "SERVERPERIMETER RULES $name");
            $now = block($text, "SERVERPERIMETER RULES $name");
            // a site that is switched off is not in the file; its rules follow when it is saved again
            if ($old !== null && $now !== null) {
                $new[$id][0] = str_replace($old, $now, $options);
            }
        }
    }
    change($new);
}

$lock = fopen('/var/run/serverperimeter-haproxy.lock', 'ce');
switch ($argv[1] ?? '') {
    case 'state':
        state();
        break;
    case 'protect':
        flock($lock, LOCK_EX);
        protect(($argv[2] ?? '') === 'none' ? [] : array_values(array_filter(explode(',', $argv[2] ?? ''))));
        echo "OK\n";
        break;
    case 'apply':
        $text = stream_get_contents(STDIN);
        flock($lock, LOCK_EX);
        apply($text);
        break;
    case 'reload':
        flock($lock, LOCK_EX);
        $said = reload();
        run('/usr/local/etc/rc.d/haproxy status', $status);
        if ($status !== 0) {
            leave(4, $said);
        }
        break;
    default:
        leave(2, 'usage: haproxy.php state | reload | protect UUID,...|none | apply < haproxy.cfg');
}
