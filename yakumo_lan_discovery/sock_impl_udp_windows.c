// SPDX-License-Identifier: GPL-3.0-only

#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <windows.h>

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"

static void init_winsock2(){
	static bool initialized = false;
	if (!initialized){
		initialized = true;
		WSADATA data;
		int init_result = WSAStartup(MAKEWORD(2,2), &data);
		if (init_result != 0){
			LOG("%s: warning: WSAStartup seems to have failed, %d\n", __func__, init_result);
		}
	}
}

int native_open_udp_sock(bool ipv6, bool broadcast, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6, struct native_multicast_request *multicast_requests, int num_multicast_requests){
	init_winsock2();

	struct sockaddr_in6 native_addr6 = {0};
	struct sockaddr_in native_addr4 = {0};

	int native_addr_len = 0;
	void *native_addr = NULL;
	int sock_family = 0;

	if (ipv6){
		sock_family = AF_INET6;
	} else {
		sock_family = AF_INET;
	}

	if (ipv6 && addr6 != NULL){
		native_addr_len = sizeof(native_addr6);
		native_addr = &native_addr6;

		native_addr6.sin6_family = AF_INET6;
		memcpy(native_addr6.sin6_addr.s6_addr, addr6->addr, 16);
		native_addr6.sin6_port = addr6->port;
	}

	if (!ipv6 && addr4 != NULL) {
		native_addr_len = sizeof(native_addr4);
		native_addr = &native_addr4;

		native_addr4.sin_family = AF_INET;
		native_addr4.sin_addr.s_addr = addr4->addr;
		native_addr4.sin_port = addr4->port;
	}

	SOCKET win_sock = socket(sock_family, SOCK_DGRAM, 0);

	if (win_sock == INVALID_SOCKET){
		LOG("%s: socket creation failed, 0x%x\n", __func__, WSAGetLastError());
		return -1;
	}

	int fd = win_sock;

	int sockopt = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (char *)&sockopt, sizeof(sockopt));

	if (native_addr != NULL){
		int bind_status = bind(fd, native_addr, native_addr_len);
		if (bind_status < 0){
			LOG("%s: socket bind failed, 0x%x\n", __func__, WSAGetLastError());
			closesocket(fd);
			return -1;
		}
	}

	// set socket options
	sockopt = 2626560;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (char *)&sockopt, sizeof(sockopt));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (char *)&sockopt, sizeof(sockopt));

	if (broadcast){
		sockopt = 1;
		setsockopt(fd, SOL_SOCKET, SO_BROADCAST, (char *)&sockopt, sizeof(sockopt));
	}

	u_long ioctlopt = 1;
	ioctlsocket(fd, FIONBIO, &ioctlopt);

	for (int i = 0;i < num_multicast_requests;i++){
		struct ip_mreq multicast_group_request = {0};
		multicast_group_request.imr_multiaddr.s_addr = multicast_requests[i].group;
		multicast_group_request.imr_interface.s_addr = multicast_requests[i].ifaddr;

		int set_status = setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&multicast_group_request, sizeof(multicast_group_request));

		if (set_status < 0){
			LOG("%s: failed request multicast group, 0x%x\n", __func__, WSAGetLastError());
			closesocket(fd);
			return -1;
		}
	}

	return fd;
}

int native_recvfrom(int fd, char *buf, int size, struct aemu_postoffice_sock_addr *addr4, struct aemu_postoffice_sock6_addr *addr6){
	char native_addr_buf[sizeof(struct sockaddr_in6)] = {0};
	struct sockaddr_in6 *native_addr6 = (struct sockaddr_in6 *)native_addr_buf;
	struct sockaddr_in *native_addr4 = (struct sockaddr_in *)native_addr_buf;

	socklen_t native_addr_size = sizeof(native_addr_buf);
	int recv_status = recvfrom(fd, buf, size, 0, (struct sockaddr *)native_addr_buf, &native_addr_size);

	if (recv_status < 0){
		int err = WSAGetLastError();
		if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed receiving, 0x%x\n", __func__, err);
		return -1;
	}

	if (native_addr4->sin_family == AF_INET && addr4 != NULL){
		addr4->addr = native_addr4->sin_addr.s_addr;
		addr4->port = native_addr4->sin_port;
	}

	if (native_addr6->sin6_family == AF_INET6 && addr6 != NULL){
		memcpy(addr6->addr, native_addr6->sin6_addr.s6_addr, 16);
		addr6->port = native_addr6->sin6_port;
	}

	return recv_status;
}

int native_sendto(int fd, const char *buf, int size, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6){
	struct sockaddr_in6 native_addr6 = {0};
	struct sockaddr_in native_addr4 = {0};

	int native_addr_len = 0;
	void *native_addr = NULL;

	if (addr4 == NULL && addr6 == NULL){
		LOG("%s: panicking over not having an address to send to\n", __func__);
		exit(1);
	}

	if (addr4 != NULL){
		native_addr_len = sizeof(native_addr4);
		native_addr = &native_addr4;

		native_addr4.sin_family = AF_INET;
		native_addr4.sin_addr.s_addr = addr4->addr;
		native_addr4.sin_port = addr4->port;
	}

	if (addr6 != NULL){
		native_addr_len = sizeof(native_addr6);
		native_addr = &native_addr6;

		native_addr6.sin6_family = AF_INET6;
		memcpy(native_addr6.sin6_addr.s6_addr, addr6->addr, 16);
		native_addr6.sin6_port = addr6->port;
	}

	int send_status = sendto(fd, buf, size, 0, native_addr, native_addr_len);
	if (send_status < 0){
		int err = WSAGetLastError();
		if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed sending, 0x%x\n", __func__, err);
		return -1;
	}

	return send_status;
}

int native_close_udp_sock(int fd){
	return closesocket(fd);
}

int native_get_system_ipv4(struct native_adapter_ipv4 *out_buf, int num_addresses){
	IP_ADAPTER_ADDRESSES adapters[256] = {0};
	ULONG adapters_buf_size = sizeof(adapters);
	ULONG get_status = GetAdaptersAddresses(AF_INET, 0, NULL, adapters, &adapters_buf_size);
	if (get_status != ERROR_SUCCESS){
		LOG("%s: GetAdaptersAddresses failed, 0x%x\n", __func__, (int)get_status);
		return -1;
	}

	int offset = 0;
	IP_ADAPTER_ADDRESSES *cur_adapter = adapters;
	while (cur_adapter != NULL && offset < num_addresses){
		IP_ADAPTER_UNICAST_ADDRESS *cur_address = cur_adapter->FirstUnicastAddress;
		while (cur_address != NULL && offset < num_addresses){
			struct sockaddr_in *addr4 = (struct sockaddr_in *)cur_address->Address.lpSockaddr;
			wcstombs(out_buf[offset].adapter_name, cur_adapter->FriendlyName, sizeof(out_buf[offset].adapter_name));
			out_buf[offset].adapter_name[sizeof(out_buf[offset].adapter_name) - 1] = '\0';
			out_buf[offset].addr = addr4->sin_addr.s_addr;
			memcpy(out_buf[offset].mac_addr, cur_adapter->PhysicalAddress, 6);
			offset++;
			cur_address = cur_address->Next;
		}
		cur_adapter = cur_adapter->Next;
	}

	return offset;
}

uint32_t native_get_return_ipv4(uint32_t to_addr){
	init_winsock2();

	SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);

	if (sock == INVALID_SOCKET){
		LOG("%s: failed making udp socket, 0x%x\n", __func__, WSAGetLastError());
		return 0;
	}

	struct sockaddr_in native_to_addr = {0};
	native_to_addr.sin_family = AF_INET;
	native_to_addr.sin_port = 53;
	native_to_addr.sin_addr.s_addr = to_addr;

	int connect_status = connect(sock, (struct sockaddr *)&native_to_addr, sizeof(native_to_addr));
	if (connect_status < 0){
		LOG("%s: failed associating udp socket, 0x%x\n", __func__, WSAGetLastError());
		closesocket(sock);
		return 0;
	}

	struct sockaddr_in native_from_addr = {0};
	socklen_t native_from_addr_len = sizeof(native_from_addr);
	int getaddr_status = getsockname(sock, (struct sockaddr *)&native_from_addr, &native_from_addr_len);
	closesocket(sock);

	if (getaddr_status < 0){
		LOG("%s: failed fetching socket name, 0x%x\n", __func__, WSAGetLastError());
		return 0;
	}

	return native_from_addr.sin_addr.s_addr;
}
