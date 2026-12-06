/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * fgattr: strongSwan plugin of the FortiGate IPsec client.
 *
 * FortiOS only answers configuration attributes the client asks for, and stock strongSwan never asks for the
 * split-include networks. This plugin requests INTERNAL_IP4_SUBNET (13) and, when the connection asks for an IPv6
 * address, INTERNAL_IP6_SUBNET (15), and writes every answer as one line
 *
 *     <type> <value in hex>\n
 *
 * to the file named by `<daemon>.plugins.fgattr.file`. The client's helper reads that file once the IKE SA is up
 * and removes it before each connection attempt. Without the setting the plugin requests nothing.
 *
 * It also requests INTERNAL_DNS_DOMAIN (25, RFC 8598): the domains to resolve through the VPN's DNS servers in a
 * split tunnel (FortiOS: `internal-domain-list` on the phase 1). FortiOS answers with one attribute per domain,
 * the name as plain text, and only when the split networks (13) are requested in the same exchange.
 *
 * With `<daemon>.plugins.fgattr.dns = yes` it also requests the DNS servers (INTERNAL_IP4_DNS 3, INTERNAL_IP6_DNS
 * 10) and writes them the same way: for systems where the helper sets up DNS itself (macOS, Windows). On Linux
 * strongSwan's `resolve` plugin does that, and this setting stays off.
 *
 * Never request 28678 or 28679 (UNITY_PFS): FortiOS answers them in a form strongSwan's parser rejects, and the
 * connection fails.
 *
 * No IKE or ESP logic here. Build: see ../../README.md.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include <daemon.h>
#include <plugins/plugin.h>
#include <attributes/attribute_handler.h>

/* an INTERNAL_IP4_SUBNET value is 8 bytes, an INTERNAL_IP6_SUBNET value 17; anything much longer is not something
 * we asked for */
#define MAX_VALUE 64
/* an INTERNAL_DNS_DOMAIN value is one DNS name: at most 253 characters and a dot */
#define MAX_DOMAIN 254

typedef struct {
	plugin_t plugin;
	attribute_handler_t handler;
	/* where the answers go; NULL: plugin is idle */
	char *file;
	/* also ask for the DNS servers */
	bool dns;
} private_fgattr_t;

static const configuration_attribute_type_t wanted[] = {
	INTERNAL_IP4_SUBNET,
	INTERNAL_IP6_SUBNET,
	INTERNAL_IP4_DNS,
	INTERNAL_IP6_DNS,
	INTERNAL_DNS_DOMAIN,
};

static bool is_dns(configuration_attribute_type_t type)
{
	return type == INTERNAL_IP4_DNS || type == INTERNAL_IP6_DNS;
}

static bool is_v6(configuration_attribute_type_t type)
{
	return type == INTERNAL_IP6_SUBNET || type == INTERNAL_IP6_DNS;
}

static private_fgattr_t *from_handler(attribute_handler_t *handler)
{
	return (private_fgattr_t*)((char*)handler - offsetof(private_fgattr_t, handler));
}

static bool is_wanted(private_fgattr_t *this, configuration_attribute_type_t type)
{
	size_t i;

	for (i = 0; i < countof(wanted); i++)
	{
		if (wanted[i] == type)
		{
			return this->dns || !is_dns(type);
		}
	}
	return FALSE;
}

METHOD(attribute_handler_t, handle, bool,
	attribute_handler_t *handler, ike_sa_t *ike_sa, configuration_attribute_type_t type, chunk_t data)
{
	private_fgattr_t *this = from_handler(handler);
	char line[16 + 2 * MAX_DOMAIN + 2];
	int fd, len;
	size_t i;

	if (!this->file || !is_wanted(this, type))
	{
		return FALSE;
	}
	if (data.len > (type == INTERNAL_DNS_DOMAIN ? MAX_DOMAIN : MAX_VALUE))
	{
		DBG1(DBG_CFG, "fgattr: ignoring attribute %d with %d bytes", (int)type, (int)data.len);
		return TRUE;
	}
	len = snprintf(line, sizeof(line), "%d ", (int)type);
	for (i = 0; i < data.len; i++)
	{
		len += snprintf(line + len, sizeof(line) - len, "%02x", data.ptr[i]);
	}
	line[len++] = '\n';
	/* one write per line: lines from different threads don't mix */
#ifdef WIN32
	/* who may read the file is decided by the access list of its directory, which only the service can open */
	fd = open(this->file, O_WRONLY | O_APPEND | O_CREAT | O_BINARY | O_NOINHERIT, 0600);
#else
	fd = open(this->file, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
#endif
	if (fd < 0 || write(fd, line, len) != len)
	{
		DBG1(DBG_CFG, "fgattr: writing %s failed: %s", this->file, strerror(errno));
	}
	if (fd >= 0)
	{
		close(fd);
	}
	return TRUE;
}

METHOD(attribute_handler_t, release, void,
	attribute_handler_t *handler, ike_sa_t *ike_sa, configuration_attribute_type_t type, chunk_t data)
{
	/* the helper owns what follows from the attributes (routes) and undoes it itself */
}

typedef struct {
	enumerator_t public;
	size_t i;
	/* the connection asks for an IPv6 address */
	bool v6;
	bool dns;
} attr_enum_t;

METHOD(enumerator_t, attr_enumerate, bool,
	attr_enum_t *this, va_list args)
{
	configuration_attribute_type_t *type;
	chunk_t *data;

	VA_ARGS_VGET(args, type, data);
	while (this->i < countof(wanted) &&
		   ((is_v6(wanted[this->i]) && !this->v6) || (is_dns(wanted[this->i]) && !this->dns)))
	{
		this->i++;
	}
	if (this->i >= countof(wanted))
	{
		return FALSE;
	}
	*type = wanted[this->i++];
	*data = chunk_empty;
	return TRUE;
}

METHOD(attribute_handler_t, create_attribute_enumerator, enumerator_t*,
	attribute_handler_t *handler, ike_sa_t *ike_sa, linked_list_t *vips)
{
	attr_enum_t *e;
	enumerator_t *hosts;
	host_t *host;
	bool v6 = FALSE;

	if (!from_handler(handler)->file)
	{
		return enumerator_create_empty();
	}
	hosts = vips->create_enumerator(vips);
	while (hosts->enumerate(hosts, &host))
	{
		if (host->get_family(host) == AF_INET6)
		{
			v6 = TRUE;
		}
	}
	hosts->destroy(hosts);
	INIT(e,
		.public = {
			.enumerate = enumerator_enumerate_default,
			.venumerate = _attr_enumerate,
			.destroy = (void*)free,
		},
		.v6 = v6,
		.dns = from_handler(handler)->dns,
	);
	return &e->public;
}

static bool plugin_cb(private_fgattr_t *this, plugin_feature_t *feature, bool reg, void *cb_data)
{
	if (reg)
	{
		charon->attributes->add_handler(charon->attributes, &this->handler);
	}
	else
	{
		charon->attributes->remove_handler(charon->attributes, &this->handler);
	}
	return TRUE;
}

METHOD(plugin_t, get_name, char*,
	private_fgattr_t *this)
{
	return "fgattr";
}

METHOD(plugin_t, get_features, int,
	private_fgattr_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_CALLBACK((plugin_feature_callback_t)plugin_cb, NULL),
			PLUGIN_PROVIDE(CUSTOM, "fgattr"),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, destroy, void,
	private_fgattr_t *this)
{
	free(this->file);
	free(this);
}

PLUGIN_DEFINE(fgattr)
{
	private_fgattr_t *this;
	char *file;

	file = lib->settings->get_str(lib->settings, "%s.plugins.fgattr.file", NULL, lib->ns);
	INIT(this,
		.plugin = {
			.get_name = _get_name,
			.get_features = _get_features,
			.destroy = _destroy,
		},
		.handler = {
			.handle = _handle,
			.release = _release,
			.create_attribute_enumerator = _create_attribute_enumerator,
		},
		.file = file ? strdup(file) : NULL,
		.dns = lib->settings->get_bool(lib->settings, "%s.plugins.fgattr.dns", FALSE, lib->ns),
	);
	return &this->plugin;
}
