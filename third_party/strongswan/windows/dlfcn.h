/* SPDX-License-Identifier: GPL-2.0-or-later */
/* strongSwan (6.2.0) only enables dlopen()/dlsym() when <dlfcn.h> offers dladdr(). Its own Windows layer supplies
 * dlopen() and friends, so this header only has to exist and declare dladdr(). */
#ifndef GATELINKVPN_DLFCN_H_
#define GATELINKVPN_DLFCN_H_
typedef struct {
	const char *dli_fname;
	void *dli_fbase;
	const char *dli_sname;
	void *dli_saddr;
} Dl_info;
static inline int dladdr(const void *addr, Dl_info *info)
{
	return 0;
}
#endif
