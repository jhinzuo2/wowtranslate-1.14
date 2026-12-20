// curl_bridge_wininet.cpp - v0.19.13 local-build shim.
//
// Implements the curl_bridge.h API (CurlBridgeGlobalInit / CurlBridgeGlobalCleanup
// / CurlHttpsGet / CurlHttpsPost) on top of WinINet so the DLL can be built on
// this machine with plain MSVC - no vcpkg, no static OpenSSL, no libcurl.
//
// Why this exists here: the shipped v0.19.12 DLL statically linked libcurl against
// OpenSSL because WOW64's Schannel produced a TLS fingerprint that Google's abuse
// detection 429'd. That rationale was written for the 32-bit build - this DLL is
// native x64, so WinINet hands TLS to the native 64-bit Schannel, the same stack
// PowerShell's Invoke-WebRequest uses (which is exactly the traffic shape Google
// does NOT block). If Google ever 429s this shim, the fix is a proper vcpkg
// curl[openssl]:x64-windows-static build with curl_bridge.cpp swapped back in -
// the rest of the DLL does not care which bridge is compiled in.

#include <string>
#include <vector>
#include <utility>

#include "../include/curl_bridge.h"
#include "../include/wininet_bridge.h"
#include "../include/logging.h"

using namespace std;

// WinINet keeps no global init to mirror (each request opens and closes its own
// handles), so these two are no-ops kept for API parity with the curl build.
bool CurlBridgeGlobalInit(string& outError) {
    outError.clear();
    return true;
}

void CurlBridgeGlobalCleanup() {
}

string CurlHttpsGet(const string& host,
                    int port,
                    const string& pathAndQuery,
                    const vector<pair<string, string>>& headers,
                    long& statusCode,
                    string& outError) {
    DWORD sc = 0;
    string response = WinInetHttpsGet(host, port, pathAndQuery, headers, sc, outError);
    statusCode = static_cast<long>(sc);
    return response;
}

string CurlHttpsPost(const string& host,
                     int port,
                     const string& pathAndQuery,
                     const string& body,
                     const vector<pair<string, string>>& headers,
                     long& statusCode,
                     string& outError) {
    DWORD sc = 0;
    string response = WinInetHttpsPost(host, port, pathAndQuery, body, headers, sc, outError);
    statusCode = static_cast<long>(sc);
    return response;
}
