{% if not helpers.empty('OPNsense.ServerPerimeter.general.enabled') %}
serverperimeter_enable="YES"
serverperimeter_address="{{ OPNsense.ServerPerimeter.general.address }}"
serverperimeter_port="{{ OPNsense.ServerPerimeter.general.port }}"
serverperimeter_tz="{{ system.timezone|default('UTC') }}"
{% else %}
serverperimeter_enable="NO"
{% endif %}
