<?php

namespace OPNsense\ServerPerimeter\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'serverperimeter';
    protected static $internalModelClass = '\OPNsense\ServerPerimeter\ServerPerimeter';
}
