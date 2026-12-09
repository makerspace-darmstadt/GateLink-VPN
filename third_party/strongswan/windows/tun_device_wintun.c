/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
* TUN device for strongSwan on Windows, on top of Wintun (wintun.dll next to the executable).
 * One adapter with a fixed GUID, so that kernel-iph finds it by its adapter name. It takes one IPv4 and one IPv6
 * address.
 */
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include "tun_device.h"

#include <utils/debug.h>
#include <threading/thread.h>

typedef void *WINTUN_ADAPTER_HANDLE;
typedef void *WINTUN_SESSION_HANDLE;

static WINTUN_ADAPTER_HANDLE (WINAPI *WintunCreateAdapter)(LPCWSTR name, LPCWSTR type, const GUID *guid);
static void (WINAPI *WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE adapter);
static void (WINAPI *WintunGetAdapterLUID)(WINTUN_ADAPTER_HANDLE adapter, NET_LUID *luid);
static WINTUN_SESSION_HANDLE (WINAPI *WintunStartSession)(WINTUN_ADAPTER_HANDLE adapter, DWORD capacity);
static void (WINAPI *WintunEndSession)(WINTUN_SESSION_HANDLE session);
static HANDLE (WINAPI *WintunGetReadWaitEvent)(WINTUN_SESSION_HANDLE session);
static BYTE *(WINAPI *WintunReceivePacket)(WINTUN_SESSION_HANDLE session, DWORD *size);
static void (WINAPI *WintunReleaseReceivePacket)(WINTUN_SESSION_HANDLE session, const BYTE *packet);
static BYTE *(WINAPI *WintunAllocateSendPacket)(WINTUN_SESSION_HANDLE session, DWORD size);
static void (WINAPI *WintunSendPacket)(WINTUN_SESSION_HANDLE session, const BYTE *packet);

/* {F61B5E0C-5A7D-4C3A-9A1E-0C7E5D2B4A11} */
static const GUID adapter_guid = { 0xF61B5E0C, 0x5A7D, 0x4C3A, { 0x9A, 0x1E, 0x0C, 0x7E, 0x5D, 0x2B, 0x4A, 0x11 } };
#define ADAPTER_NAME "{F61B5E0C-5A7D-4C3A-9A1E-0C7E5D2B4A11}"

typedef struct {
	tun_device_t public;
	WINTUN_ADAPTER_HANDLE adapter;
	WINTUN_SESSION_HANDLE session;
	HANDLE event;
	NET_LUID luid;
	/* the IPv4 address: the one get_address() reports */
	host_t *address;
	uint8_t netmask;
	host_t *address6;
	int mtu;
} private_tun_device_t;

static bool load_wintun()
{
	static HMODULE dll;

	if (dll)
	{
		return TRUE;
	}
	dll = LoadLibraryExW(L"wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
	if (!dll)
	{
		DBG1(DBG_LIB, "loading wintun.dll failed: 0x%08lx", GetLastError());
		return FALSE;
	}
#define W(n) if (!(*(FARPROC*)&n = GetProcAddress(dll, #n))) { DBG1(DBG_LIB, "wintun.dll lacks " #n); return FALSE; }
	W(WintunCreateAdapter) W(WintunCloseAdapter) W(WintunGetAdapterLUID) W(WintunStartSession) W(WintunEndSession)
	W(WintunGetReadWaitEvent) W(WintunReceivePacket) W(WintunReleaseReceivePacket) W(WintunAllocateSendPacket)
	W(WintunSendPacket)
#undef W
	return TRUE;
}

METHOD(tun_device_t, read_packet, bool,
	private_tun_device_t *this, chunk_t *packet)
{
	int tries;

	for (tries = 0; tries < 2; tries++)
	{
		DWORD size;
		BYTE *data = WintunReceivePacket(this->session, &size);

		if (data)
		{
			*packet = chunk_clone(chunk_create(data, size));
			WintunReleaseReceivePacket(this->session, data);
			return TRUE;
		}
		if (GetLastError() != ERROR_NO_MORE_ITEMS)
		{
			DBG1(DBG_LIB, "reading from Wintun failed: 0x%08lx", GetLastError());
			Sleep(250);
			return FALSE;
		}
		/* short waits so the reading job can be cancelled on shutdown */
		WaitForSingleObject(this->event, 250);
		thread_cancellation_point();
	}
	return FALSE;
}

METHOD(tun_device_t, write_packet, bool,
	private_tun_device_t *this, chunk_t packet)
{
	BYTE *data = WintunAllocateSendPacket(this->session, packet.len);

	if (!data)
	{
		return FALSE;
	}
	memcpy(data, packet.ptr, packet.len);
	WintunSendPacket(this->session, data);
	return TRUE;
}

METHOD(tun_device_t, set_address, bool,
	private_tun_device_t *this, host_t *addr, uint8_t netmask)
{
	MIB_UNICASTIPADDRESS_ROW row;
	chunk_t bytes = addr->get_address(addr);
	DWORD ret;

	InitializeUnicastIpAddressEntry(&row);
	row.InterfaceLuid = this->luid;
	if (bytes.len == 4)
	{
		row.Address.Ipv4.sin_family = AF_INET;
		memcpy(&row.Address.Ipv4.sin_addr, bytes.ptr, 4);
	}
	else
	{
		row.Address.Ipv6.sin6_family = AF_INET6;
		memcpy(&row.Address.Ipv6.sin6_addr, bytes.ptr, 16);
	}
	row.OnLinkPrefixLength = netmask;
	/* usable at once: nobody else is on this link, so no duplicate address detection */
	row.DadState = IpDadStatePreferred;
	ret = CreateUnicastIpAddressEntry(&row);
	if (ret != NO_ERROR && ret != ERROR_OBJECT_ALREADY_EXISTS)
	{
		/* IPv6: also when the system has IPv6 turned off */
		DBG1(DBG_LIB, "setting address %H on Wintun adapter failed: 0x%08lx", addr, ret);
		return FALSE;
	}
	if (bytes.len == 4)
	{
		DESTROY_IF(this->address);
		this->address = addr->clone(addr);
		this->netmask = netmask;
	}
	else
	{
		DESTROY_IF(this->address6);
		this->address6 = addr->clone(addr);
	}
	DBG1(DBG_LIB, "address %H/%d set on Wintun adapter", addr, netmask);
	return TRUE;
}

METHOD(tun_device_t, get_address, host_t*,
	private_tun_device_t *this, uint8_t *netmask)
{
	if (netmask && this->address)
	{
		*netmask = this->netmask;
	}
	return this->address;
}

METHOD(tun_device_t, up, bool,
	private_tun_device_t *this)
{
	return TRUE;
}

METHOD(tun_device_t, set_mtu, bool,
	private_tun_device_t *this, int mtu)
{
	MIB_IPINTERFACE_ROW row;
	DWORD ret;

	InitializeIpInterfaceEntry(&row);
	row.Family = AF_INET;
	row.InterfaceLuid = this->luid;
	ret = GetIpInterfaceEntry(&row);
	if (ret == NO_ERROR)
	{
		row.NlMtu = mtu;
		row.SitePrefixLength = 0;
		ret = SetIpInterfaceEntry(&row);
	}
	if (ret != NO_ERROR)
	{
		DBG1(DBG_LIB, "setting MTU on Wintun adapter failed: 0x%08lx", ret);
		return FALSE;
	}
	this->mtu = mtu;
	return TRUE;
}

METHOD(tun_device_t, get_mtu, int,
	private_tun_device_t *this)
{
	return this->mtu;
}

METHOD(tun_device_t, get_name, char*,
	private_tun_device_t *this)
{
	return ADAPTER_NAME;
}

METHOD(tun_device_t, get_fd, int,
	private_tun_device_t *this)
{
	return -1;
}

METHOD(tun_device_t, destroy, void,
	private_tun_device_t *this)
{
	if (this->session)
	{
		WintunEndSession(this->session);
	}
	if (this->adapter)
	{
		WintunCloseAdapter(this->adapter);
	}
	DESTROY_IF(this->address);
	DESTROY_IF(this->address6);
	free(this);
}

tun_device_t *tun_device_create(const char *name_tmpl)
{
	private_tun_device_t *this;

	INIT(this,
		.public = {
			.read_packet = _read_packet,
			.write_packet = _write_packet,
			.get_mtu = _get_mtu,
			.set_mtu = _set_mtu,
			.get_name = _get_name,
			.get_fd = _get_fd,
			.set_address = _set_address,
			.get_address = _get_address,
			.up = _up,
			.destroy = _destroy,
		},
		.mtu = 1400,
	);
	if (!load_wintun())
	{
		free(this);
		return NULL;
	}
	this->adapter = WintunCreateAdapter(L"gatelinkvpn", L"gatelinkvpn", &adapter_guid);
	if (!this->adapter)
	{
		DBG1(DBG_LIB, "creating Wintun adapter failed: 0x%08lx (administrator rights needed)", GetLastError());
		free(this);
		return NULL;
	}
	WintunGetAdapterLUID(this->adapter, &this->luid);
	this->session = WintunStartSession(this->adapter, 0x400000);
	if (!this->session)
	{
		DBG1(DBG_LIB, "starting Wintun session failed: 0x%08lx", GetLastError());
		destroy(this);
		return NULL;
	}
	this->event = WintunGetReadWaitEvent(this->session);
	DBG1(DBG_LIB, "created Wintun adapter %s", ADAPTER_NAME);
	return &this->public;
}
