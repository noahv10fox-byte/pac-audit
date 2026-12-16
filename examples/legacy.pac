// Legacy PAC: helper kept from a migration
function FindProxyForURL(url, host) {
    var decoded = decodeURIComponent(host);
    if (decoded == "intranet") {
        return "PROXY intranet-proxy.corp.example:8080";
    }
    if (isInNet(host, "10.0.0.0", "255.0.0.0")) {
        return "PROXY 10.1.1.10:8080";
    }
    return "DIRECT";
}

function logAndRoute(value) {
    eval("var x = '" + value + "'");
    document.write(value);
    return "DIRECT";
}
