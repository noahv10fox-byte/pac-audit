// Migration export: the entry function still has the old name
function FindProxyForURLEx(url, host) {
    return "PROXY proxy.corp.example:8080";
}
