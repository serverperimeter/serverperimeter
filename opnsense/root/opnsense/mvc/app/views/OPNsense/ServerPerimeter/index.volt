<script>
    $(document).ready(function () {
        const api = '/api/serverperimeter/';
        let port = '6969';

        function show(title, text, type) {
            BootstrapDialog.show({
                type: type,
                title: title,
                message: $('<pre style="white-space: pre-wrap; margin: 0">').text(text),
                buttons: [{label: '{{ lang._('Close') }}', action: function (d) { d.close(); }}]
            });
        }

        function busy(button, on) {
            button.prop('disabled', on).find('i').toggleClass('fa fa-spinner fa-pulse', on);
        }

        function settings() {
            mapDataToFormUI({'frm_general': api + 'settings/get'}).done(function (data) {
                port = data.frm_general.serverperimeter.general.port;
                $('.selectpicker').selectpicker('refresh');
                updateServiceControlUI('serverperimeter');
            });
        }

        function sites() {
            ajaxGet(api + 'service/sites', {}, function (data) {
                const body = $('#sites tbody').empty();
                $('#haproxyOff').toggle(data.haproxy === false);
                if (data.error || !data.sites || !data.sites.length) {
                    body.append($('<tr>').append($('<td colspan="3">').text(data.error || '{{ lang._('HAProxy has no public service yet. Add one under Services: HAProxy.') }}')));
                    $('#protectAct').prop('disabled', true);
                    return;
                }
                $('#protectAct').prop('disabled', false);
                data.sites.forEach(function (s) {
                    const note = [];
                    if (!s.http) {
                        note.push('{{ lang._('Not of the type HTTP / HTTPS, cannot be protected') }}');
                    }
                    if (!s.enabled) {
                        note.push('{{ lang._('Switched off in HAProxy') }}');
                    }
                    if (s.http && s.before.length) {
                        note.push('{{ lang._('These rules answer before ServerPerimeter is asked:') }} ' + s.before.join(', '));
                    }
                    const box = $('<input type="checkbox">').val(s.uuid).prop({checked: s.protected, disabled: !s.http, id: 'site-' + s.uuid});
                    const label = $('<label style="font-weight: normal; margin: 0">').attr('for', 'site-' + s.uuid).text(s.name + (s.description ? ' (' + s.description + ')' : ''));
                    body.append($('<tr>').append($('<td>').append(box, ' ', label), $('<td>').text(s.bind.split(',').join(', ')), $('<td>').text(note.join('. '))));
                });
            });
        }

        function gui() {
            ajaxGet(api + 'service/gui', {}, function (data) {
                $('#guiBox').toggle(data.port === 80 || data.port === 443 || data.redirect === true);
            });
        }

        $('#guiAct').click(function () {
            const button = $(this);
            const port = $('#guiPort').val().trim();
            busy(button, true);
            const address = 'https://' + location.hostname + ':' + port + '/ui/serverperimeter';
            const moved = function () {
                busy(button, false);
                $('#guiBox').hide();
                BootstrapDialog.show({
                    type: BootstrapDialog.TYPE_WARNING,
                    title: '{{ lang._('Open the new address now') }}',
                    message: $('<div>').append(
                        $('<p>').append($('<a>').attr({href: address, target: '_blank', rel: 'noopener'}).text(address)),
                        $('<p style="margin: 0">').text('{{ lang._('The web GUI stays there once you have opened this page at the new address. If it cannot be reached, it is back at the old address after two minutes.') }}')
                    )
                });
            };
            // the web server restarts under this request: no answer is the usual one
            $.ajax({url: api + 'service/moveGui', type: 'POST', dataType: 'json', data: {port: port}, timeout: 20000})
                .done(function (data) {
                    if (data.status === 'ok') {
                        moved();
                    } else {
                        busy(button, false);
                        show('{{ lang._('Nothing was changed') }}', data.message || '', BootstrapDialog.TYPE_DANGER);
                    }
                }).fail(moved);
        });

        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function () {
                const saved = new $.Deferred();
                saveFormToEndpoint(api + 'settings/set', 'frm_general', saved.resolve, true, saved.reject);
                return saved;
            },
            onAction: settings
        });

        $('#protectAct').click(function () {
            const button = $(this);
            const chosen = $('#sites input:checked').map(function () { return this.value; }).get();
            busy(button, true);
            ajaxCall(api + 'service/protect', {sites: chosen.join(',') || 'none'}, function (data) {
                busy(button, false);
                if (data && data.status === 'ok') {
                    show('ServerPerimeter', '{{ lang._('Saved and loaded by HAProxy.') }}', BootstrapDialog.TYPE_SUCCESS);
                } else {
                    show('{{ lang._('Nothing was changed') }}', (data && data.message) || '{{ lang._('No answer from the firewall.') }}', BootstrapDialog.TYPE_DANGER);
                }
                sites();
            });
        });

        $('#passwordAct').click(function () {
            const button = $(this);
            busy(button, true);
            ajaxCall(api + 'service/password', {}, function (data) {
                busy(button, false);
                show('{{ lang._('Sign-in for the panel, shown only now') }}', (data && data.message) || '{{ lang._('No answer from the firewall.') }}', BootstrapDialog.TYPE_INFO);
            });
        });

        $('#openAct').click(function () {
            const host = location.hostname.includes(':') ? '[' + location.hostname.replace(/[\[\]]/g, '') + ']' : location.hostname;
            window.open('https://' + host + ':' + port + '/', '_blank', 'noopener');
        });

        settings();
        sites();
        gui();
    });
</script>

<div class="content-box">
    {{ partial('layout_partials/base_form', ['fields': generalForm, 'id': 'frm_general']) }}
    <div style="padding: 0 15px 15px">
        <button class="btn btn-default" id="openAct" type="button">{{ lang._('Open the panel') }}</button>
        <button class="btn btn-default" id="passwordAct" type="button">{{ lang._('New administrator password') }} <i></i></button>
    </div>
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/serverperimeter/service/reconfigure', 'data_service_widget': 'serverperimeter'}) }}

<div class="content-box" style="padding: 15px">
    <h2 style="margin-top: 0">{{ lang._('Protected sites') }}</h2>
    <p>{{ lang._('Visitors of these public services pass the rules you set in the panel. The rules are stored in the HAProxy settings of this firewall and are part of its backup.') }}</p>
    <div class="alert alert-warning" id="guiBox" style="display: none">
        <p>{{ lang._('The web GUI of OPNsense uses port 80 or 443, so HAProxy cannot serve sites there. Move the GUI to another port. To reach it from outside, allow the new port in the firewall rules first.') }}</p>
        <label for="guiPort">{{ lang._('New port of the web GUI') }}</label>
        <input type="text" id="guiPort" value="4443" inputmode="numeric" style="width: 80px; display: inline-block; margin: 0 8px">
        <button class="btn btn-default" id="guiAct" type="button">{{ lang._('Move the web GUI') }} <i></i></button>
    </div>
    <div class="alert alert-warning" id="haproxyOff" style="display: none">{{ lang._('HAProxy is switched off. Enable it under Services: HAProxy.') }}</div>
    <table class="table table-condensed" id="sites">
        <thead><tr><th>{{ lang._('Public service') }}</th><th>{{ lang._('Listens on') }}</th><th>{{ lang._('Note') }}</th></tr></thead>
        <tbody></tbody>
    </table>
    <button class="btn btn-primary" id="protectAct" type="button">{{ lang._('Save protected sites') }} <i></i></button>
</div>
