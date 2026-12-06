/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * socket-tcpencap: strongSwan socket plugin of the FortiGate IPsec client.
 *
 * Carries IKE and ESP in one TCP stream as RFC 9329 describes: the prefix "IKETCP", then each message with a 16-bit
 * length that counts itself. FortiOS: `config system settings` / `set ike-tcp-service enable`, `set ike-tcp-port`.
 *
 * charon puts the non-ESP marker in front of IKE messages itself when neither port is 500, and kernel-libipsec
 * hands ESP packets to the socket without a marker, so this code only frames. It needs kernel-libipsec: the
 * kernel's own ESP never passes through charon's socket. The connection's remote port is the TCP port (not 500).
 *
 * One gateway at a time: the stream is opened by the first packet to send and reopened by the next one after it
 * broke; IKE's retransmits and DPD decide when the peer is gone. NAT keepalives are dropped (TCP keepalive
 * replaces them).
 *
 * Settings (<daemon>.plugins.socket-tcpencap): connect_timeout, seconds, default 10.
 *
 * No IKE or ESP logic here. Build: see ../../README.md.
 */
#include <daemon.h>
#include <plugins/plugin.h>
#include <network/socket.h>
#include <threading/thread.h>
#include <threading/mutex.h>

#include <errno.h>
#include <unistd.h>
#ifndef WIN32	/* on Windows strongSwan's compatibility layer supplies the socket calls */
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#endif

#ifndef MSG_NOSIGNAL	/* macOS: per-socket option instead */
#define MSG_NOSIGNAL 0
#endif

/* port charon believes it sends from; any value but 500 */
#define PSEUDO_PORT 4500
/* without an answer to sent data for this long the stream counts as broken (Linux) */
#define USER_TIMEOUT_MS 30000

typedef struct {
	socket_t public;
	mutex_t *mutex;
	int fd;
	host_t *me;		/* source address charon used last, given back on received packets */
	host_t *local;	/* the address the stream is bound to, for when charon knows none */
	host_t *other;
	int connect_timeout;	/* seconds */
	u_long sent_ike, sent_esp, rcvd_ike, rcvd_esp;
} private_socket_t;

#ifndef TCPENCAP_EMBEDDED
typedef struct {
	plugin_t plugin;
} private_plugin_t;
#endif

static void drop(private_socket_t *this, int fd, char *why)
{
	this->mutex->lock(this->mutex);
	if (this->fd == fd && fd != -1)
	{
		DBG1(DBG_NET, "tcpencap: connection closed (%s); sent %lu IKE / %lu ESP, received %lu IKE / %lu ESP",
			 why, this->sent_ike, this->sent_esp, this->rcvd_ike, this->rcvd_esp);
		close(fd);
		this->fd = -1;
	}
	this->mutex->unlock(this->mutex);
}

static bool write_all(int fd, u_char *buf, size_t len)
{
	while (len)
	{
		ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);

		if (n <= 0)
		{
			if (n < 0 && errno == EINTR)
			{
				continue;
			}
			return FALSE;
		}
		buf += n;
		len -= n;
	}
	return TRUE;
}

static bool read_all(int fd, u_char *buf, size_t len)
{
	while (len)
	{
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		bool old = thread_cancelability(TRUE);
		int r = poll(&pfd, 1, -1);
		ssize_t n;

		thread_cancelability(old);
		if (r < 0 && errno == EINTR)
		{
			continue;
		}
		n = r > 0 ? recv(fd, buf, len, 0) : -1;
		if (n <= 0)
		{
			return FALSE;
		}
		buf += n;
		len -= n;
	}
	return TRUE;
}

/* connect, giving up after `timeout` seconds */
static bool connect_timed(int fd, host_t *dst, int timeout)
{
#ifdef WIN32
	return connect(fd, dst->get_sockaddr(dst), *dst->get_sockaddr_len(dst)) == 0;
#else
	int flags = fcntl(fd, F_GETFL, 0), err = 0;
	socklen_t len = sizeof(err);
	struct pollfd pfd = { .fd = fd, .events = POLLOUT };
	bool ok;

	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
	{
		return FALSE;
	}
	ok = connect(fd, dst->get_sockaddr(dst), *dst->get_sockaddr_len(dst)) == 0;
	if (!ok && errno == EINPROGRESS)
	{
		int r;

		do
		{
			r = poll(&pfd, 1, timeout * 1000);
		}
		while (r < 0 && errno == EINTR);
		if (r == 0)
		{
			errno = ETIMEDOUT;
		}
		else if (r > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0)
		{
			ok = err == 0;
			errno = err;
		}
	}
	if (ok && fcntl(fd, F_SETFL, flags) < 0)
	{
		ok = FALSE;
	}
	return ok;
#endif
}

/* The address the stream is bound to, under the port charon knows as its own; NULL if it can't be read. */
static host_t *stream_address(int fd)
{
	struct sockaddr_storage addr;
	socklen_t len = sizeof(addr);
	host_t *host;

	if (getsockname(fd, (struct sockaddr*)&addr, &len) != 0)
	{
		return NULL;
	}
	host = host_create_from_sockaddr((struct sockaddr*)&addr);
	if (host)
	{
		if (host->is_anyaddr(host))
		{
			host->destroy(host);
			return NULL;
		}
		host->set_port(host, PSEUDO_PORT);
	}
	return host;
}

/* called with the mutex held */
static bool open_stream(private_socket_t *this, host_t *dst)
{
	int fd, on = 1;
#ifdef WIN32	/* milliseconds there */
	DWORD tv = 5000;
#else
	struct timeval tv = { .tv_sec = 5 };
#endif

	fd = socket(dst->get_family(dst), SOCK_STREAM, 0);
	if (fd < 0)
	{
		return FALSE;
	}
#ifdef FD_CLOEXEC
	fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (void*)&tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (void*)&on, sizeof(on));
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (void*)&on, sizeof(on));
#ifdef TCP_USER_TIMEOUT
	{
		unsigned int ms = USER_TIMEOUT_MS;

		setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof(ms));
	}
#endif
#ifdef SO_NOSIGPIPE
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
	if (!connect_timed(fd, dst, this->connect_timeout) ||
		!write_all(fd, (u_char*)"IKETCP", 6))
	{
		DBG1(DBG_NET, "tcpencap: connecting to %#H failed: %s", dst, strerror(errno));
		close(fd);
		return FALSE;
	}
	DBG1(DBG_NET, "tcpencap: connected to %#H, stream prefix sent", dst);
	DESTROY_IF(this->other);
	this->other = dst->clone(dst);
	DESTROY_IF(this->local);
	this->local = stream_address(fd);
	this->fd = fd;
	return TRUE;
}

METHOD(socket_t, sender, status_t,
	private_socket_t *this, packet_t *packet)
{
	chunk_t data = packet->get_data(packet);
	host_t *dst = packet->get_destination(packet);
	u_char hdr[2];
	bool ok = FALSE, ike;
	int fd;

	if (data.len == 1 && data.ptr[0] == 0xFF)
	{	/* NAT keepalive: not used on a stream */
		return SUCCESS;
	}
	if (data.len + 2 > 0xFFFF)
	{
		return FAILED;
	}
	ike = data.len >= 4 && !memcmp(data.ptr, "\0\0\0\0", 4);
	htoun16(hdr, data.len + 2);

	this->mutex->lock(this->mutex);
	DESTROY_IF(this->me);
	this->me = packet->get_source(packet);
	this->me = this->me->clone(this->me);
	if (this->fd != -1 && !dst->equals(dst, this->other))
	{	/* one gateway at a time: a packet for another one moves the stream there */
		DBG1(DBG_NET, "tcpencap: leaving %#H for %#H", this->other, dst);
		close(this->fd);
		this->fd = -1;
	}
	if (this->fd != -1 || open_stream(this, dst))
	{
		if (this->local && this->me->is_anyaddr(this->me))
		{	/* charon found no source address for this gateway (seen with NAT64): without one it can't install
			 * the virtual IP, and the CHILD_SA fails. The answers tell it the address the stream has. */
			this->me->destroy(this->me);
			this->me = this->local->clone(this->local);
		}
		fd = this->fd;
		ok = write_all(fd, hdr, 2) && write_all(fd, data.ptr, data.len);
		if (ok)
		{
			if (ike) this->sent_ike++; else this->sent_esp++;
		}
		else
		{
			DBG1(DBG_NET, "tcpencap: write failed: %s", strerror(errno));
			close(fd);
			this->fd = -1;
		}
	}
	this->mutex->unlock(this->mutex);
	return ok ? SUCCESS : FAILED;
}

METHOD(socket_t, receiver, status_t,
	private_socket_t *this, packet_t **out)
{
	while (TRUE)
	{
		u_char hdr[2];
		uint16_t len;
		chunk_t data;
		packet_t *packet;
		bool old;
		int fd;

		this->mutex->lock(this->mutex);
		fd = this->fd;
		this->mutex->unlock(this->mutex);
		if (fd == -1)
		{	/* nothing to read from until the first send */
			old = thread_cancelability(TRUE);
			usleep(50000);
			thread_cancelability(old);
			continue;
		}
		if (!read_all(fd, hdr, 2))
		{
			drop(this, fd, "read");
			continue;
		}
		len = untoh16(hdr);
		if (len <= 2)
		{
			drop(this, fd, "bad length");
			continue;
		}
		data = chunk_alloc(len - 2);
		if (!read_all(fd, data.ptr, data.len))
		{
			chunk_free(&data);
			drop(this, fd, "read");
			continue;
		}
		packet = packet_create();
		this->mutex->lock(this->mutex);
		if (data.len >= 4 && !memcmp(data.ptr, "\0\0\0\0", 4)) this->rcvd_ike++; else this->rcvd_esp++;
		packet->set_source(packet, this->other->clone(this->other));
		packet->set_destination(packet, this->me->clone(this->me));
		this->mutex->unlock(this->mutex);
		packet->set_data(packet, data);
		*out = packet;
		return SUCCESS;
	}
}

METHOD(socket_t, sock_get_port, uint16_t,
	private_socket_t *this, bool nat_t)
{
	return PSEUDO_PORT;
}

METHOD(socket_t, sock_families, socket_family_t,
	private_socket_t *this)
{
	return SOCKET_FAMILY_BOTH;
}

METHOD(socket_t, sock_destroy, void,
	private_socket_t *this)
{
	if (this->fd != -1)
	{
		DBG1(DBG_NET, "tcpencap: closing; sent %lu IKE / %lu ESP, received %lu IKE / %lu ESP",
			 this->sent_ike, this->sent_esp, this->rcvd_ike, this->rcvd_esp);
		close(this->fd);
	}
	DESTROY_IF(this->me);
	DESTROY_IF(this->local);
	DESTROY_IF(this->other);
	this->mutex->destroy(this->mutex);
	free(this);
}

static socket_t *socket_tcpencap_create()
{
	private_socket_t *this;

	INIT(this,
		.public = {
			.send = _sender,
			.receive = _receiver,
			.get_port = _sock_get_port,
			.supported_families = _sock_families,
			.destroy = _sock_destroy,
		},
		.mutex = mutex_create(MUTEX_TYPE_DEFAULT),
		.fd = -1,
		.connect_timeout = lib->settings->get_int(lib->settings,
							"%s.plugins.socket-tcpencap.connect_timeout", 10, lib->ns),
	);
	if (this->connect_timeout < 1 || this->connect_timeout > 120)
	{
		this->connect_timeout = 10;
	}
	return &this->public;
}

/* monolithic builds (Windows) cannot load extra plugin files: there the socket is registered by kernel-libipsec */
#ifndef TCPENCAP_EMBEDDED

METHOD(plugin_t, get_name, char*,
	private_plugin_t *this)
{
	return "socket-tcpencap";
}

METHOD(plugin_t, get_features, int,
	private_plugin_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_CALLBACK(socket_register, socket_tcpencap_create),
			PLUGIN_PROVIDE(CUSTOM, "socket"),
				PLUGIN_SDEPEND(CUSTOM, "kernel-ipsec"),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, plugin_destroy, void,
	private_plugin_t *this)
{
	free(this);
}

PLUGIN_DEFINE(socket_tcpencap)
{
	private_plugin_t *this;

	INIT(this,
		.plugin = {
			.get_name = _get_name,
			.get_features = _get_features,
			.destroy = _plugin_destroy,
		},
	);
	return &this->plugin;
}

#endif /* TCPENCAP_EMBEDDED */
