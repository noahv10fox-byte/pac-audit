// Corporate PAC: internal hosts bypass the proxy
function FindProxyForURL(url, host) {
    if (isPlainHostName(host)) {
        return "DIRECT";
    }
    if (shExpMatch(host, "*.internal.example")) {
        return "DIRECT";
    }
    if (dnsDomainIs(host, ".corp.example")) {
        return "PROXY proxy.corp.example:8080; DIRECT";
    }
    return "proxy-backup.corp.example:3128";
}
