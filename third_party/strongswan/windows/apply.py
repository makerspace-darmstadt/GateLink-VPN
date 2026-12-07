#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Source changes to strongSwan 6.2.0 that only the Windows build needs. Run in the source directory, after the
patches in ../patches. Every edit names the text it expects and stops the build when it is not there."""
import sys

def edit(path, pairs):
    s = open(path).read()
    for old, new in pairs:
        if old not in s:
            sys.exit(f"{path}: expected text not found: {old[:60]!r}")
        s = s.replace(old, new, 1)
    open(path, "w").write(s)

# 1. TUN device: the Wintun implementation replaces the whole file on Windows
p = "src/libstrongswan/networking/tun_device.c"
s = open(p).read()
open(p, "w").write('#ifdef WIN32\n#include "tun_device_wintun.c"\n#else /* !WIN32 */\n' + s + "\n#endif /* !WIN32 */\n")

# 2. Router: no file descriptors to poll on Windows; one job reads the single adapter (the read blocks briefly)
edit("src/libcharon/plugins/kernel_libipsec/kernel_libipsec_router.c", [
    ("static job_requeue_t handle_plain(private_kernel_libipsec_router_t *this)\n{",
     "#ifdef WIN32\nstatic job_requeue_t handle_plain(private_kernel_libipsec_router_t *this)\n{\n"
     "\tprocess_plain(this->tun.tun);\n\treturn JOB_REQUEUE_DIRECT;\n}\n#else\n"
     "static job_requeue_t handle_plain(private_kernel_libipsec_router_t *this)\n{"),
    ("METHOD(kernel_listener_t, tun, bool,", "#endif /* WIN32 */\n\nMETHOD(kernel_listener_t, tun, bool,"),
    ("\tignore_result(write(this->notify[1], buf, sizeof(buf)));",
     "#ifndef WIN32\n\tignore_result(write(this->notify[1], buf, sizeof(buf)));\n#endif"),
    ("\tclose(this->notify[0]);\n\tclose(this->notify[1]);",
     "#ifndef WIN32\n\tclose(this->notify[0]);\n\tclose(this->notify[1]);\n#endif"),
    ("static bool set_nonblock(int socket)", "#ifndef WIN32\nstatic bool set_nonblock(int socket)"),
    ("kernel_libipsec_router_t *kernel_libipsec_router_create()", "#endif\n\nkernel_libipsec_router_t *kernel_libipsec_router_create()"),
    ("\tif (pipe(this->notify) != 0 ||", "#ifndef WIN32\n\tif (pipe(this->notify) != 0 ||"),
    ("\tthis->tun.fd = this->tun.tun->get_fd(this->tun.tun);", "#endif\n\tthis->tun.fd = this->tun.tun->get_fd(this->tun.tun);"),
])

# 3. kernel-iph cannot install a virtual IP: put it on the libipsec adapter, as a host address of its family
p = "src/libcharon/plugins/kernel_iph/kernel_iph_net.c"
s = open(p).read()
i = s.index("METHOD(kernel_net_t, add_ip, status_t,")
j = s.index("return NOT_SUPPORTED;", i)
s = (s[:j] + "tun_device_t *tun = lib->get(lib, \"kernel-libipsec-tun\");\n\n"
     "\tif (tun && tun->set_address(tun, virtual_ip,\n"
     "\t\t\t\tvirtual_ip->get_family(virtual_ip) == AF_INET6 ? 128 : 32))\n\t{\n\t\treturn SUCCESS;\n\t}\n\t" + s[j:])
if "networking/tun_device.h" not in s:
    s = s.replace("#include <daemon.h>", "#include <daemon.h>\n#include <networking/tun_device.h>", 1)
open(p, "w").write(s)

# 4. unix:// streams on Windows (AF_UNIX exists since Windows 10 1803), so the control socket (VICI) is a file in
#    a directory only the service may open, not a TCP port every local user can connect to. The build leaves the
#    two files out on Windows; stream_manager.c pulls them in.
d = "src/libstrongswan/networking/streams/"
edit(d + "stream_unix.h", [("#include <sys/un.h>", "#ifdef WIN32\n#include <winsock2.h>\n#include <afunix.h>\n#else\n#include <sys/un.h>\n#endif")])
edit(d + "stream_manager.c", [
    ("#ifndef WIN32\n# include \"stream_unix.h\"\n# include \"stream_service_unix.h\"\n#endif",
     "#include \"stream_unix.h\"\n#include \"stream_service_unix.h\"\n#ifdef WIN32\n# include \"stream_unix.c\"\n# include \"stream_service_unix.c\"\n#endif"),
    ("#ifndef WIN32\n\tremove_stream(this, stream_create_unix);\n\tremove_service(this, stream_service_create_unix);\n#endif",
     "\tremove_stream(this, stream_create_unix);\n\tremove_service(this, stream_service_create_unix);"),
    ("#ifndef WIN32\n\tadd_stream(this, \"unix://\", stream_create_unix);\n\tadd_service(this, \"unix://\", stream_service_create_unix);\n#endif",
     "\tadd_stream(this, \"unix://\", stream_create_unix);\n\tadd_service(this, \"unix://\", stream_service_create_unix);"),
])
edit(d + "stream_service_unix.c", [
    ("#include <sys/socket.h>\n#include <sys/un.h>\n#include <sys/stat.h>", "#ifndef WIN32\n#include <sys/socket.h>\n#include <sys/un.h>\n#include <sys/stat.h>\n#endif"),
    ("\tmode_t old;\n", "#ifndef WIN32\n\tmode_t old;\n#endif\n"),
    ("\tif (!lib->caps->check(lib->caps, CAP_CHOWN))\n\t{\t/* required to chown(2) service socket */",
     "#ifndef WIN32\n\tif (!lib->caps->check(lib->caps, CAP_CHOWN))\n\t{\t/* required to chown(2) service socket */"),
    ("\tfd = socket(AF_UNIX, SOCK_STREAM, 0);\n\tif (fd == -1)\n\t{\n\t\tDBG1(DBG_NET, \"opening socket '%s' failed",
     "#endif\n\tfd = socket(AF_UNIX, SOCK_STREAM, 0);\n\tif (fd == -1)\n\t{\n\t\tDBG1(DBG_NET, \"opening socket '%s' failed"),
    ("\told = umask(S_IXUSR | S_IXGRP | S_IRWXO);", "#ifndef WIN32\n\told = umask(S_IXUSR | S_IXGRP | S_IRWXO);\n#endif"),
    ("\tumask(old);\n\t/* Only attempt", "#ifndef WIN32\n\tumask(old);\n\t/* Only attempt"),
    ("\tif (listen(fd, backlog) < 0)", "#endif /* the directory's access list decides on Windows */\n\tif (listen(fd, backlog) < 0)"),
])
# 5. charon-svc loads every plugin that was built; like charon, take the list from `<name>.load`, so ours
#    (fgattr, socket-tcpencap, both linked into libcharon) can be named and the unused ones left out
edit("src/charon-svc/charon-svc.c", [
    ("if (charon->initialize(charon, PLUGINS))",
     "if (charon->initialize(charon,\n\t\t\t\t\t\tlib->settings->get_str(lib->settings, \"%s.load\", PLUGINS, lib->ns)))"),
])
print("Windows changes applied")
