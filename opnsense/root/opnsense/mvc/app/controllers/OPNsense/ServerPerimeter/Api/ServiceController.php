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

    /** a new password for the panel's administrator; it is shown once and not kept */
    public function passwordAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok', 'message' => trim((new Backend())->configdRun('serverperimeter password'))];
    }
}
