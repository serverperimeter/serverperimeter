<?php

function serverperimeter_services()
{
    $services = [];
    if ((string)(new \OPNsense\ServerPerimeter\ServerPerimeter())->general->enabled === '1') {
        $services[] = [
            'description' => gettext('ServerPerimeter panel'),
            'configd' => [
                'restart' => ['serverperimeter restart'],
                'start' => ['serverperimeter start'],
                'stop' => ['serverperimeter stop'],
            ],
            'name' => 'serverperimeter',
            'pidfile' => '/var/run/serverperimeter.pid',
        ];
    }
    return $services;
}
