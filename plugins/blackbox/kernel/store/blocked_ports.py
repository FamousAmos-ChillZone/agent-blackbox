"""The ports the node's own store may listen on: the ONE list every layer reads (LES-137).

WHY these: web browsers refuse to open them, so no web page can reach the store, which has no login
and checks no ``Origin`` (``sync.store_port`` puts it there). This is a limit in the browser, not
in the store: it does nothing against a program on this machine.

Each port is on the blocked list of all three browser engines and of the fetch standard, above 1024,
and not an IRC port (security tools flag those). Read 2026-12-17 in:

* Chrome: chromium ``net/base/port_util.cc`` ``kRestrictedPorts``. Its ``kAllowablePorts``, the ones
  a company policy can open again, is empty;
* Firefox: ``netwerk/base/nsIOService.cpp`` ``gBadPortList``;
* Safari: WebKit ``Source/WTF/wtf/URL.cpp`` ``portAllowed``;
* the standard: https://fetch.spec.whatwg.org/#port-blocking.

4190 and 6679 are in the standard, Firefox and Safari but NOT in Chrome: never add a port from one
list alone. Standard library only and no imports: the installer's step loads this file by path.
"""

#: In the order they are tried; the first free one is used.
BROWSER_BLOCKED_PORTS = (10080, 6566, 3659, 4045, 1720, 1719)
