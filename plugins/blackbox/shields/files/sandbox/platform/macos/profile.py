"""The Seatbelt profile text for one :class:`~..places.Places` policy (see the package doc for what
Seatbelt can and can not refuse).

Usage::

    text = render(places, "sha256:…")
"""

from __future__ import annotations

import os
import re

from ......kernel import store
from ...permissions import Allowances, egress_ports
from ...places import Places

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
PROFILE_SUFFIX = ".sb"
#: Programs that drive other apps (AppleScript / JavaScript for Automation, Automator workflows,
#: Shortcuts): refused inside — the app they drive would act outside the sandbox. A copy of one
#: does not run either (macOS kills a copied platform binary).
APP_DRIVERS = ("/usr/bin/osascript", "/usr/bin/automator", "/usr/bin/shortcuts")
#: The SSH port on this Mac: an agent may not log back into the Mac outside its sandbox.
LOCAL_SSH = ('"localhost:22"',)


def _quote(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _glob_body(glob: str) -> str:
    """*glob* as the body of a Seatbelt regex: ``*`` and ``?`` never cross a ``/``, quotes escaped."""
    body = "".join("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char) for char in glob)
    return body.replace('"', '\\"')


def _glob_regex(glob: str) -> str:
    """``/dir/*.pem`` (or ``/plugins/*/blackbox-addon.json``: a wildcard in any part) as a Seatbelt regex."""
    return "#\"^" + _glob_body(glob) + "$\""


def _name_regex(name: str) -> str:
    """A folder name pattern (``*.photoslibrary``) as a Seatbelt regex matching that folder ANYWHERE
    and everything inside it (one whole path part)."""
    return "#\"/" + _glob_body(name) + "(/|$)\""


#: The container engines' sockets on macOS (Docker Desktop, colima, OrbStack, Rancher's socket in ~/.rd,
#: Lima, Podman machine): a container runs OUTSIDE the sandbox and can mount any folder, so a
#: sandboxed agent may reach these only when the ``docker`` permission allows it (KI-622). Both
#: spellings of /var/run (a link to /private/var/run). Probed on macOS 27.2 (2026-11-23):
#: ``(remote unix-socket (path-literal …))`` and ``(… (regex …))`` refuse a connect with EPERM.
DOCKER_SOCKETS = ("/var/run/docker.sock", "/private/var/run/docker.sock", "{home}/.docker/run/docker.sock",
                  "{home}/.docker/desktop/docker.sock", "{home}/.orbstack/run/docker.sock", "{home}/.rd/docker.sock")
DOCKER_SOCKET_GLOBS = ("{home}/.colima/*/docker.sock", "{home}/.lima/*/sock/docker.sock",
                       "{home}/Library/Containers/com.docker.docker/Data/*.sock",
                       "{home}/.local/share/containers/podman/machine/*/podman.sock",
                       "{home}/.local/share/containers/podman/machine/*/*/podman.sock")
#: The other VM and container tools' control sockets on macOS: each makes something outside the
#: sandbox act for the agent, the same escape as Docker's (KI-622) — Lima's ``ssh.sock`` (an
#: OpenSSH control master into a VM that mounts the home folder), ``ha.sock``, ``ga.sock``,
#: the engine sockets a Lima template forwards to ``<instance>/sock/`` (podman, docker, containerd — BB-043),
#: ``qmp.sock`` (the QEMU monitor) and serial consoles; Colima's containerd/buildkitd/incus/docker
#: sockets and its own Lima instance; Podman's API socket (``$TMPDIR/podman``, ``/tmp/podman`` when
#: TMPDIR is unset, and the machine folder's link); Rancher's Lima instance (its app-support folder); Tart's
#: ``control.sock`` (``tart exec``); minikube's QEMU monitor; the Multipass daemon. Paths from each
#: tool's source (LOOP-001 cycle 6, row N7). Closed with Docker's while ``docker`` is refused.
#: Not covered: an instance folder moved by ``LIMA_HOME`` or ``COLIMA_HOME``.
CONTAINER_SOCKETS = ("/var/run/multipass_socket", "/private/var/run/multipass_socket")
CONTAINER_SOCKET_GLOBS = ("{home}/.lima/*/*.sock", "{home}/.lima/*/sock/*.sock", "{home}/.colima/*.sock", "{home}/.colima/*/*.sock",
                          "{home}/.colima/_lima/*/*.sock", "{home}/.colima/_lima/*/sock/*.sock",
                          "{home}/.local/share/containers/podman/machine/*.sock",
                          "/var/folders/*/*/T/podman/*.sock", "/private/var/folders/*/*/T/podman/*.sock",
                          "/tmp/podman/*.sock", "/private/tmp/podman/*.sock",   # no-tmp: ok — podman puts its socket there when TMPDIR is unset
                          "{home}/Library/Application Support/rancher-desktop/lima/*/*.sock",
                          "{home}/Library/Application Support/rancher-desktop/lima/*/sock/*.sock",
                          "{home}/.tart/vms/*/control.sock", "{home}/.minikube/machines/*/monitor")
#: The Docker engine's TCP ports on this Mac (plain and TLS).
DOCKER_PORTS = (2375, 2376)


#: The pasteboard server: refusing its lookup refuses reading and writing the clipboard.
PASTEBOARD = "com.apple.pasteboard.1"
#: The keychain, while the ``keychain`` permission is blocked: the daemon every file-keychain call
#: goes through, and the person's keychain files (so they can not be copied out to be cracked
#: offline). Probed on macOS 27.2 (LOOP-001 cycle 10): with the daemon refused, a ``security``
#: lookup fails ("parameters not valid") instead of searching, and git's keychain helper fails
#: (-50); the folder's listing is refused (EPERM), 3 of 3. The data-protection keychain needs an
#: entitlement no command-line tool has, so it is closed to agents already.
KEYCHAIN_SERVICES = ("com.apple.SecurityServer",)
KEYCHAIN_FOLDER = "~/Library/Keychains"

#: The camera and the microphone, refused while ``camera-mic`` is blocked (founder decision F8: blocked
#: once proven). The camera has two proven rules, either one alone enough; the microphone has ONE
#: proven rule, refusing the audio server (probed on macOS 27.2, 2026-12-12, a compiled
#: AVFoundation + CoreAudio probe that lists the devices — the same list a recorder opens from;
#: ``device-microphone`` is kept as a second, unproven layer). Seatbelt's own ``device-camera`` / ``device-microphone`` operations (the ones the App Sandbox
#: grants with its camera and audio-input entitlements) — ``device-camera`` alone hides every camera;
#: and the lookups of the services a recording goes through — the camera daemons and CoreMediaIO's
#: assistant (alone: no camera), and the audio server ``audiohald`` (no audio device at all, so no
#: microphone). WHY the whole audio server: ``device-microphone`` alone still lists the microphone and
#: a capture can not be proven refused without a real recording (a TCC prompt on the person's
#: screen) — while without the server there is nothing to record from. Its cost, the same as on
#: Linux (the sound server hidden): no sound plays inside either; it fails at once, no hang
#: (``afplay`` exits 1 in under 0.1 s).
CAMERA_MIC_DEVICES = ("device-camera", "device-microphone")
CAMERA_MIC_SERVICES = ("com.apple.applecamerad", "com.apple.appleh13camerad", "com.apple.cmio.registerassistantservice",
                       "com.apple.cmio.registerassistantservice.system-extensions", "com.apple.audio.audiohald")


def camera_mic_lines() -> list[str]:
    """The rules that hide the camera and the microphone (:data:`CAMERA_MIC_SERVICES`)."""
    return [f"(deny {' '.join(CAMERA_MIC_DEVICES)})",
            "(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in CAMERA_MIC_SERVICES) + ")"]


#: Opens the reachable-ports block, the ONLY lines after the never-list. WHY there: probed on macOS
#: 27.2 (2026-11-23), an ``(allow network-outbound …)`` list followed by any later
#: ``(deny network-outbound …)`` (Docker's ports, the never-list's ssh rule) let the allowed ports
#: through only SOMETIMES — nondeterministically, run to run. With the allows last it held every
#: time. They never name a port the never-list or another refused permission closes (:func:`port_lines`).
PORTS_MARK = "; reachable ports while local-ports is blocked — after the never-list, never one it closes"
#: The ports the never-list closes on this Mac (ssh back into it).
NEVER_PORTS = (22,)
#: The packet-capture devices (N6, the macOS side of Linux's seccomp row for bpf): root's alone by
#: default, but Wireshark's ChmodBPF gives the person's group read and write, and with them an agent
#: reads every packet on the Mac and writes raw frames that go out past every network rule here.
#: No coding agent needs them. Kernel keyrings and userfaultfd have no XNU counterpart, and DTrace and
#: kperf refuse an unprivileged caller in the kernel (the agent cannot gain root: privilege row).
KERNEL_DEVICES = r'#"^/dev/bpf[0-9]*$"'


#: The internet limit (DEC-142): the agent reaches the internet only through its own port on the
#: root helper's egress proxy (``helper/src/egress``). Probed on macOS 27.2 (2026-12-12, LOOP-001):
#: refusing ``(remote ip "*:*")`` refuses TCP over IPv4 and IPv6, UDP, ICMP and Network.framework,
#: 20 of 20 runs, with the proxy port allowed last; name lookups still answered until
#: mDNSResponder's socket was refused (LES-235). The lines are fenced (:data:`EGRESS_BEGIN` /
#: :data:`EGRESS_END`) so the launcher can start an agent without them while the proxy does not answer
#: (fail-open). Cost: a refused ``*:*`` closes this Mac's own services too, and no rule order reopens
#: them all while keeping ssh refused (probed 2026-12-12): local services on the listed ports only.
EGRESS_SOCKETS = ("/var/run/mDNSResponder", "/private/var/run/mDNSResponder")
#: System services that fetch on the agent's behalf from OUTSIDE its sandbox, so the refused
#: ``*:*`` does not bind them. Probed on macOS 27.2 (LOOP-001 cycle 4): a background URLSession is
#: downloaded by nsurlsessiond and walked through the limit until these lookups were refused; a
#: WebKit view and an AVPlayer stream were already refused by the limit. Each refusal is proven by
#: a real download in ``test_blackbox_sandbox_macos_egress.py``.
EGRESS_FETCHERS = ("com.apple.nsurlsessiond", "com.apple.nsurlsessiond-launchondemand")
EGRESS_PORT_MARK = "; egress-port "
EGRESS_BEGIN, EGRESS_END = "; egress-begin", "; egress-end"


def keychain_lines(home: str) -> list[str]:
    """The keychain refused (:data:`KEYCHAIN_SERVICES`, :data:`KEYCHAIN_FOLDER` under *home*)."""
    folder = KEYCHAIN_FOLDER.replace("~", home, 1)
    return ["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in KEYCHAIN_SERVICES) + ")",
            f"(deny file-read* file-write* (subpath {_quote(folder)}))"]


def internet_closed_lines() -> list[str]:
    """Every connection off this Mac, name lookups and the services that fetch for the agent
    (:data:`EGRESS_FETCHERS`) refused, unfenced: alone when every proxy port is taken (BB-048: nothing
    for the launcher to strip, so the internet stays closed), and inside :func:`egress_lines`."""
    sockets = "".join(f"\n  (remote unix-socket (path-literal {_quote(path)}))" for path in EGRESS_SOCKETS)
    fetchers = "".join(f'\n  (global-name "{name}")' for name in EGRESS_FETCHERS)
    return [f'(deny network-outbound\n  (remote ip "*:*"){sockets})', f"(deny mach-lookup{fetchers})"]


def egress_lines(port: int) -> list[str]:
    """:func:`internet_closed_lines` fenced, with the proxy *port* named for the launcher (its allow
    comes last, :func:`port_lines`)."""
    return [f"{EGRESS_PORT_MARK}{port}", EGRESS_BEGIN, *internet_closed_lines(), EGRESS_END]


def egress_bind_lines() -> list[str]:
    """No sandboxed agent may listen on ANY port of the proxy range (DEC-142, BB-047): a port is how
    a limit knows its proxy, so a program on one (at any address: Seatbelt's ``localhost`` also
    matches this Mac's other addresses) could relay an agent to the internet. In every profile,
    outside the fence, so it holds whether the limit's lines are kept or stripped."""
    return ["(deny network-bind" + "".join(f'\n  (local ip "*:{port}")' for port in egress_ports.ports()) + ")"]


def _local_port_lines(allowances: Allowances) -> list[str]:
    """Every service on this Mac refused (the listed ports are reopened at the very end, :func:`port_lines`).
    Probed on macOS 27.2 (2026-11-23): ``localhost`` here also matches every address of this Mac
    (en0, link-local, Tailscale), so "this Mac" is covered whatever address an agent dials."""
    return ['(deny network-outbound (remote ip "localhost:*"))']


def port_lines(allowances: Allowances, store_ports: tuple[int, ...] = ()) -> list[str]:
    """The listed ports and Blackbox's dashboard port, reopened while local-ports is blocked or the
    internet limit is on — minus the never-list's ports and Docker's while Docker is refused; the
    agent's egress proxy port last of all, fenced with the limit's other lines."""
    if "local-ports" not in allowances.refused and not allowances.egress_port and not allowances.internet_closed:
        return []
    closed = set(NEVER_PORTS) | set(store_ports) | (set(DOCKER_PORTS) if "docker" in allowances.refused else set())
    ports = sorted({*allowances.ports, *([allowances.dashboard_port] if allowances.dashboard_port else [])} - closed - {allowances.egress_port})
    lines = [PORTS_MARK] if ports or allowances.egress_port else []
    if ports:
        lines.append("(allow network-outbound\n  " + "\n  ".join(f'(remote ip "localhost:{port}")' for port in ports) + ")")
    if allowances.egress_port and allowances.egress_port not in closed:
        lines += [EGRESS_BEGIN, f'(allow network-outbound (remote ip "localhost:{allowances.egress_port}"))', EGRESS_END]
    return lines


def hides_socket(text: str, socket: str) -> bool:
    """True when profile *text* refuses connecting to *socket* by name (``path-literal``). On macOS a
    refused connect says "operation not permitted", which ``agent_hooks`` reads on its own; this is
    the same question the Linux module answers (KI-685)."""
    return f"(remote unix-socket (path-literal {_quote(socket)}))" in text


def _docker_lines(home: str) -> list[str]:
    sockets = [f"(remote unix-socket (path-literal {_quote(path.format(home=home))}))" for path in DOCKER_SOCKETS + CONTAINER_SOCKETS]
    sockets += [f"(remote unix-socket (regex {_glob_regex(glob.format(home=home))}))"
                for glob in DOCKER_SOCKET_GLOBS + CONTAINER_SOCKET_GLOBS]
    sockets += [f'(remote ip "localhost:{port}")' for port in DOCKER_PORTS]
    return ["(deny network-outbound\n  " + "\n  ".join(sockets) + ")"]


#: The comment that opens the never-list: everything after it is rendered LAST in every profile,
#: so no permission rule above can lift it (Seatbelt: a later rule wins).
NEVER_MARK = "; never-list — rendered last: no permission above lifts it"
#: cfprefsd's two services. A ``defaults write`` (any CFPreferences write) is made BY cfprefsd, so
#: the file denies below do not hold for it, and Seatbelt's ``user-preference-write`` is accepted
#: but not enforced for a ``sandbox-exec`` process (both measured on macOS 27 with a throwaway
#: domain, tests/plugins/test_blackbox_sandbox_login_preferences.py). Denying BOTH lookups (never
#: one: without only the agent's, every preference write fails) makes CFPreferences read and write
#: the plist files itself, as the sandboxed process — every other domain keeps working, and the
#: file denies of the login window's and login items' preferences then hold.
CFPREFSD_SERVICES = ("com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon")
#: ON (fix wave 10). Security round 7's VM probe (core 96b24d43b1, lw7.sh): with the installed profile
#: a sandboxed ``defaults write com.apple.loginwindow LoginHook …`` and ``… com.apple.loginitems …``
#: CHANGED the real domains (also through a pre-placed script, and a REAL sandboxed Codex running
#: one); with this rule on they stayed unchanged, ``plutil`` on loginwindow.plist was refused, and
#: ordinary work still ran inside — ``defaults write/read`` of another domain, ``defaults read -g``,
#: git commit, npm view + install, brew --version and a brokered brew install. Known cost: a
#: sandboxed program's preference write misses a running app's cfprefsd cache until that app
#: restarts, and a refused login-domain write is a silent no-op (``defaults`` answers 0) — the hook
#: still refuses the command itself.
CLOSE_PREFERENCES_THROUGH_CFPREFSD = True


def cfprefsd_lines() -> list[str]:
    """The rule that puts a sandboxed process's preferences in direct mode (:data:`CFPREFSD_SERVICES`)."""
    return ["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in CFPREFSD_SERVICES) + ")"]


def render(places: Places, digest_line: str = "", allowances: Allowances = Allowances()) -> str:
    """The Seatbelt profile for *places* with the permissions *allowances* lets through. Everything
    not named stays allowed: the agent works as before, except on what the person (and Blackbox)
    protect. The permission lines come first, then the never-list (:data:`NEVER_MARK`); only the
    ports local-ports keeps reachable follow it (:data:`PORTS_MARK`), never one the never-list closes."""
    lines = ["(version 1)", f"; Blackbox agent sandbox — generated, do not edit. {digest_line}".rstrip(), "(allow default)"]
    lines += permission_lines(allowances)
    lines.append(NEVER_MARK)
    ends = store.store_endpoints()
    lines += _never(places, ends)
    lines.append(f"(deny file-read* file-write* (regex {KERNEL_DEVICES}))")   # packet capture, in every profile (N6)
    lines += port_lines(allowances, store_ports_closed(ends))
    return "\n".join(lines) + "\n"


def permission_lines(allowances: Allowances, home: str = "") -> list[str]:
    """What the person's permissions refuse for one scope: each profile permission not lifted
    (Docker's sockets, the person's tool folders …) and the folder rules (kept out / read only)."""
    home = home or os.path.realpath(os.path.expanduser("~"))
    lines = _local_port_lines(allowances) if "local-ports" in allowances.refused else []
    lines += egress_bind_lines()
    lines += egress_lines(allowances.egress_port) if allowances.egress_port else []
    lines += internet_closed_lines() if allowances.internet_closed else []
    lines += _docker_lines(home) if "docker" in allowances.refused else []
    if "clipboard" in allowances.refused:   # probed 2026-11-23: pbpaste fails at once, no hang
        lines.append(f'(deny mach-lookup (global-name "{PASTEBOARD}"))')
    if "camera-mic" in allowances.refused:
        lines += camera_mic_lines()
    if "keychain" in allowances.refused:
        lines += keychain_lines(home)
    tools = [f"(subpath {_quote(p)})" for p in allowances.tool_folders] + [f"(regex {_glob_regex(g)})" for g in allowances.tool_globs]
    if tools:   # tool-folders blocked: a program left there would run outside the sandbox later
        lines.append("(deny file-write*\n  " + "\n  ".join(tools) + ")")
    if allowances.hidden:
        lines.append("(deny file-read* file-write* file-link\n  " + "\n  ".join(f"(subpath {_quote(p)})" for p in allowances.hidden) + ")")
    if allowances.read_only:
        lines.append("(deny file-write*\n  " + "\n  ".join(f"(subpath {_quote(p)})" for p in allowances.read_only) + ")")
    return lines


def store_ports_closed(ends: store.StoreEndpoints) -> tuple[int, ...]:
    """The node's writable-store ports (:func:`kernel.store.store_endpoints`, LES-137: the one
    definition every layer reads): the agent may neither reach nor take them, and no local-ports
    entry reopens them."""
    return ends.store_ports


def front_port_closed(ends: store.StoreEndpoints) -> int:
    """The read front's port the agent may not take: the one its record names, or the installer's
    default while no front is in service yet (an agent that took it first would make the front fail
    to start, or answer in its place)."""
    return ends.front_port or store.DEFAULT_READ_FRONT_PORT


def store_lines(ends: store.StoreEndpoints) -> list[str]:
    """The store boundary on macOS (DEC-140; the Linux sandbox has its own network namespace). The
    store takes SPARQL updates with no authentication: the agent is refused connecting to it and
    listening on its ports. The read front's port is the agent's to ASK, never to take: a program
    listening there between two refreshes would answer Blackbox's readers in the front's place.
    Probed on macOS 27.2 (LOOP-001 cycle 8): ``(local ip "*:P")`` refuses binding P on 127.0.0.1,
    0.0.0.0, ::1 and :: alike (EPERM), 3 of 3 runs; other ports still bind."""
    taken = sorted({*store_ports_closed(ends), front_port_closed(ends)})
    lines = ["(deny network-bind\n  " + "\n  ".join(f'(local ip "*:{port}")' for port in taken) + ")"]
    if ends.store_ports:
        lines.append("(deny network-outbound\n  " + "\n  ".join(f'(remote ip "localhost:{port}")' for port in ends.store_ports) + ")")
    return lines


def _never(places: Places, ends: store.StoreEndpoints | None = None) -> list[str]:
    """The never-list: the person's protected items, Blackbox's own places, the startup places, app
    drivers, ssh to this Mac, the store's ports (*ends*, read from the kernel when not given) and
    signals out of the sandbox."""
    ends = ends or store.store_endpoints()
    refused = [f"(subpath {_quote(p)})" for p in places.denied_folders]
    refused += [f"(literal {_quote(p)})" for p in places.denied_files if p != places.canary]
    refused += [f"(regex {_glob_regex(g)})" for g in places.denied_globs]
    refused += [f"(regex {_name_regex(name)})" for name in places.denied_names]
    lines = []
    if refused:
        lines.append("(deny file-read* file-write* file-link\n  " + "\n  ".join(refused) + ")")
    if places.canary:
        # The canary is refused WITHOUT a report: every hook call probes it, and a log line per probe
        # buried the refusals the helper reads (KI-600: ~30 canary lines, then no line for a real read).
        lines.append(f"(deny file-read* file-write* file-link (literal {_quote(places.canary)}) (with no-report))")
    if places.no_write:
        lines.append("(deny file-write*\n  " + "\n  ".join(f"(subpath {_quote(p)})" for p in places.no_write) + ")")
    if places.no_write_globs:   # every add-on's manifest, existing or not: no add-on is planted or removed
        lines.append("(deny file-write*\n  " + "\n  ".join(f"(regex {_glob_regex(g)})" for g in places.no_write_globs) + ")")
    if places.no_write_files:   # the shell startup files: the PATH block that keeps later agents inside (KI-535)
        lines.append("(deny file-write*\n  " + "\n  ".join(f"(literal {_quote(p)})" for p in places.no_write_files) + ")")
    startup = [f"(subpath {_quote(p)})" for p in places.startup_folders] + [f"(literal {_quote(p)})" for p in places.startup_files]
    startup += [f"(regex {_glob_regex(g)})" for g in places.startup_globs]
    if startup:   # launchd jobs, login items, cron, OpenSSH's login files, Homebrew's prefix (startup_places)
        lines.append("(deny file-write*\n  " + "\n  ".join(startup) + ")")
    if places.no_rename:
        lines.append("(deny file-write-unlink\n  " + "\n  ".join(f"(literal {_quote(p)})" for p in places.no_rename) + ")")
    if CLOSE_PREFERENCES_THROUGH_CFPREFSD:
        lines += cfprefsd_lines()
    lines.append("(deny lsopen)")   # `open -a OtherApp file`: another app would read it outside the sandbox
    lines.append("(deny process-exec " + " ".join(f"(literal {_quote(p)})" for p in APP_DRIVERS) + ")")
    # The driver programs are only the easy way: any compiled program sends the same Apple Events
    # (Finder, which a terminal may automate, received one from a sandboxed probe — LOOP-001
    # cycle 5). Refused at the send, an event fails with -600 as if the app were not running.
    lines.append("(deny appleevent-send)")
    # No typing into the terminal: TIOCSTI pushes bytes into its input, which the person's shell
    # (outside the sandbox) reads once the agent exits. Probed on macOS 27.2 (LOOP-001 cycle 7):
    # refused with EPERM; the terminal's other controls still work.
    lines.append("(deny file-ioctl (ioctl-command TIOCSTI))")
    lines.append(f"(deny network-outbound (remote ip {LOCAL_SSH[0]}))")   # ssh back into this Mac
    lines += store_lines(ends)
    # No signal to a process outside this sandbox (Blackbox's dashboard, its helper, the person's
    # other programs): an agent could otherwise stop Blackbox from inside. Its own children share
    # the sandbox and stay signalable (a test runner stopping its workers); Ctrl-C comes from the
    # terminal, not from a sandboxed process. Probed on macOS 27 (2026-11-22): ``(target others)``
    # alone does NOT stop a signal; deny-all then allow ``same-sandbox`` does.
    lines.append("(deny signal)")
    lines.append("(allow signal (target same-sandbox))")
    return lines



__all__ = [
    "APP_DRIVERS",
    "CAMERA_MIC_DEVICES",
    "CAMERA_MIC_SERVICES",
    "CFPREFSD_SERVICES",
    "CLOSE_PREFERENCES_THROUGH_CFPREFSD",
    "CONTAINER_SOCKETS",
    "CONTAINER_SOCKET_GLOBS",
    "DOCKER_PORTS",
    "DOCKER_SOCKETS",
    "DOCKER_SOCKET_GLOBS",
    "EGRESS_BEGIN",
    "EGRESS_END",
    "EGRESS_FETCHERS",
    "EGRESS_PORT_MARK",
    "EGRESS_SOCKETS",
    "KERNEL_DEVICES",
    "KEYCHAIN_FOLDER",
    "KEYCHAIN_SERVICES",
    "LOCAL_SSH",
    "NEVER_MARK",
    "NEVER_PORTS",
    "PASTEBOARD",
    "PORTS_MARK",
    "PROFILE_SUFFIX",
    "SANDBOX_EXEC",
    "camera_mic_lines",
    "cfprefsd_lines",
    "egress_lines",
    "front_port_closed",
    "hides_socket",
    "internet_closed_lines",
    "keychain_lines",
    "permission_lines",
    "port_lines",
    "render",
    "store_lines",
    "store_ports_closed",
]
