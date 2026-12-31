<?php

namespace OPNsense\ServerPerimeter\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\ServerPerimeter\ServerPerimeter';
    protected static $internalServiceTemplate = 'OPNsense/ServerPerimeter';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'serverperimeter';

    /** the public services of HAProxy and which of them are protected */
    public function sitesAction()
    {
        $state = json_decode((new Backend())->configdRun('serverperimeter state'), true);
        return is_array($state) ? $state : ['error' => gettext('The HAProxy settings could not be read.')];
    }

    /** exactly the given sites are protected from now on */
    public function protectAction()
    {
        $sites = $this->request->isPost() ? $this->request->getPost('sites') : null;
        if (!is_string($sites) || !preg_match('/^(none|[0-9a-f-]{36}(,[0-9a-f-]{36})*)$/', $sites)) {
            return ['status' => 'failed'];
        }
        $said = trim((new Backend())->configdpRun('serverperimeter protect', [$sites], false, 300));
        return $said === 'OK' ? ['status' => 'ok'] : ['status' => 'failed', 'message' => $said];
    }

    /** where the web GUI answers; asked at the port it was moved to, this confirms the move */
    public function guiAction()
    {
        $backend = new Backend();
        $gui = json_decode($backend->configdpRun('serverperimeter gui', ['state']), true);
        if (!is_array($gui)) {
            return [];
        }
        if ($gui['waiting'] && (int)$this->request->getServer('SERVER_PORT') === $gui['port']) {
            $backend->configdpRun('serverperimeter gui', ['keep']);
            $gui['waiting'] = false;
        }
        return $gui;
    }

    public function moveGuiAction()
    {
        $port = $this->request->isPost() ? $this->request->getPost('port') : null;
        if (!is_string($port) || !preg_match('/^[0-9]{4,5}$/', $port)) {
            return ['status' => 'failed', 'message' => gettext('Choose a port from 1024 to 65535.')];
        }
        $said = trim((new Backend())->configdpRun('serverperimeter guimove', [$port], false, 60));
        return $said === 'OK' ? ['status' => 'ok'] : ['status' => 'failed', 'message' => $said];
    }

    /** a new password for the panel's administrator; it is shown once and not kept */
    public function passwordAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok', 'message' => trim((new Backend())->configdRun('serverperimeter password'))];
    }
}
