# Inside an instance: package managers and curl use the harness proxy. Only their own configuration files are used, so
# the installer and the services under test run with a normal environment.
[ -f /.gw-test-root ] && [ -e /gw/ready ] || { echo "not inside a test instance" >&2; exit 97; }
P=http://127.0.0.1:3128
if [ -d /etc/apt ]; then
    printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\nAPT::Keep-Downloaded-Packages "true";\nBinary::apt::APT::Keep-Downloaded-Packages "true";\nAPT::Install-Recommends "false";\nAPT::Sandbox::User "root";\n' $P $P >/etc/apt/apt.conf.d/99gw-harness
    rm -f /etc/apt/apt.conf.d/docker-clean
fi
if [ -d /etc/dnf ]; then printf 'proxy=%s\nkeepcache=1\ninstall_weak_deps=0\ntsflags=nodocs\n' $P >>/etc/dnf/dnf.conf; fi
printf '[global]\nproxy = %s\n' $P >/etc/pip.conf
printf 'proxy = "%s"\nnoproxy = "localhost,127.0.0.1,203.0.113.10,a.test,b.test,.test"\n' $P >/root/.curlrc
