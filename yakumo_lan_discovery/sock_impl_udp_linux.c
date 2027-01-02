// SPDX-License-Identifier: GPL-3.0-only

#include <netinet/in.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <net/if.h>

#ifdef __linux__
#include <linux/if_packet.h>
#endif

#if defined(__APPLE__) || defined(__FreeBSD__)
#include <net/if_dl.h>
#endif

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"

int native_open_udp_sock(bool ipv6, bool broadcast, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6, struct native_multicast_request *multicast_requests, int num_multicast_requests){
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

	int fd = socket(sock_family, SOCK_DGRAM, 0);

	if (fd < 0){
		LOG("%s: socket creation failed, %s\n", __func__, strerror(errno));
		return -1;
	}

	int sockopt = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &sockopt, sizeof(sockopt));

	if (native_addr != NULL){
		int bind_status = bind(fd, native_addr, native_addr_len);
		if (bind_status < 0){
			LOG("%s: socket bind failed, %s\n", __func__, strerror(errno));
			close(fd);
			return -1;
		}
	}

	// set socket options
	sockopt = 2626560;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sockopt, sizeof(sockopt));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sockopt, sizeof(sockopt));

	if (broadcast){
		sockopt = 1;
		setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &sockopt, sizeof(sockopt));
	}

	int flags = fcntl(fd, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(fd, F_SETFL, flags);

	for (int i = 0;i < num_multicast_requests;i++){
		struct ip_mreq multicast_group_request = {0};
		multicast_group_request.imr_multiaddr.s_addr = multicast_requests[i].group;
		multicast_group_request.imr_interface.s_addr = multicast_requests[i].ifaddr;

		int set_status = setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &multicast_group_request, sizeof(multicast_group_request));

		if (set_status < 0){
			LOG("%s: failed request multicast group, %s\n", __func__, strerror(errno));
			close(fd);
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
		if (errno == EAGAIN || errno == EWOULDBLOCK){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed receiving, %s\n", __func__, strerror(errno));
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
		if (errno == EAGAIN || errno == EWOULDBLOCK){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed sending, %s\n", __func__, strerror(errno));
		return -1;
	}

	return send_status;
}

int native_close_udp_sock(int fd){
	return close(fd);
}

int native_get_system_ipv4(struct native_adapter_ipv4 *out_buf, int num_addresses){
	struct ifaddrs *addrs;
	int get_status = getifaddrs(&addrs);
	if (get_status < 0){
		LOG("%s: getifaddrs failed\n", __func__);
		return -1;
	}

	struct ifaddrs *cur = addrs;
	int offset = 0;
	while(cur != NULL && offset < num_addresses){
		struct sockaddr_in *addr4 = (struct sockaddr_in *)cur->ifa_addr;
		if (addr4 != NULL && addr4->sin_family == AF_INET){
			snprintf(out_buf[offset].adapter_name, sizeof(out_buf[offset].adapter_name), "%s", cur->ifa_name);
			out_buf[offset].addr = addr4->sin_addr.s_addr;
			offset++;
		}

		cur = cur->ifa_next;
	}

	cur = addrs;
	while(cur != NULL){
		#ifdef AF_PACKET
		struct sockaddr_ll *addrll = (struct sockaddr_ll *)cur->ifa_addr;
		if (addrll != NULL && addrll->sll_family == AF_PACKET){
			for (int i = 0;i < offset;i++){
				if (strcmp(cur->ifa_name, out_buf[i].adapter_name) == 0){
					memcpy(out_buf[i].mac_addr, addrll->sll_addr, 6);
					// don't break here, there can be more than one
				}
			}
		}
		#endif
		#ifdef AF_LINK
		struct sockaddr_dl *addrdl = (struct sockaddr_dl *)cur->ifa_addr;
		if (addrdl != NULL && addrdl->sdl_family == AF_LINK){
			for (int i = 0;i < offset;i++){
				if (strcmp(cur->ifa_name, out_buf[i].adapter_name) == 0 && addrdl->sdl_alen >= 6){
					memcpy(out_buf[i].mac_addr, &addrdl->sdl_data[addrdl->sdl_nlen], 6);
					// don't break here, there can be more than one
				}
			}
		}
		#endif
		cur = cur->ifa_next;
	}

	freeifaddrs(addrs);

	return offset;
}

uint32_t native_get_return_ipv4(uint32_t to_addr){
	int sock = socket(AF_INET, SOCK_DGRAM, 0);

	if (sock < 0){
		LOG("%s: failed making udp socket, %s\n", __func__, strerror(errno));
		return 0;
	}

	struct sockaddr_in native_to_addr = {0};
	native_to_addr.sin_family = AF_INET;
	native_to_addr.sin_port = 53;
	native_to_addr.sin_addr.s_addr = to_addr;

	int connect_status = connect(sock, (struct sockaddr *)&native_to_addr, sizeof(native_to_addr));
	if (connect_status < 0){
		LOG("%s: failed associating udp socket, %s\n", __func__, strerror(errno));
		close(sock);
		return 0;
	}

	struct sockaddr_in native_from_addr = {0};
	socklen_t native_from_addr_len = sizeof(native_from_addr);
	int getaddr_status = getsockname(sock, (struct sockaddr *)&native_from_addr, &native_from_addr_len);
	close(sock);

	if (getaddr_status < 0){
		LOG("%s: failed fetching socket name, %s\n", __func__, strerror(errno));
		return 0;
	}

	return native_from_addr.sin_addr.s_addr;
}
