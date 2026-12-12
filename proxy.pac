// proxy.pac -- aturan proxy: HANYA host target yang lewat MITM proxy,
// sisanya langsung (DIRECT). Dipakai lewat "Use setup script" / AutoConfigURL
// supaya browsing lain tidak ikut terganggu.
//
// Pasang sementara (user-level, tidak perlu admin):
//   reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" ^
//       /v AutoConfigURL /t REG_SZ /d "file:///C:/path/to/proxy.pac" /f
// Hapus:
//   reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" ^
//       /v AutoConfigURL /f

function FindProxyForURL(url, host) {
    // target lab -> semua request HTTPS-nya masuk ke proxy kita
    if (host === "192.168.1.14") {
        return "PROXY 127.0.0.1:8080";
    }
    // selain itu jangan diapa-apakan
    return "DIRECT";
}
