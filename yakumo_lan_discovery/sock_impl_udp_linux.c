// SPDX-License-Identifier: GPL-3.0-only

#include <netinet/in.h>
#include <sys/socket.h>

#include <string.h>
#include <stdlib.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"

int native_open_udp_sock(bool ipv6, bool broadcast, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6){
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

	if (native_addr != NULL){
		int bind_status = bind(fd, native_addr, native_addr_len);
		if (bind_status < 0){
			LOG("%s: socket bind failed, %s\n", __func__, strerror(errno));
			close(fd);
			return -1;
		}
	}

	// set socket options
	int sockopt = 2626560;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sockopt, sizeof(sockopt));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sockopt, sizeof(sockopt));

	sockopt = 1
	setsockopt(sock_fd, SOL_SOCKET, SO_REUSEADDR, &sockopt, sizeof(sockopt));

	if (broadcast){
		sockopt = 1;
		setsockopt(sock_fd, SOL_SOCKET, SO_BROADCAST, &sockopt, sizeof(sockopt));
	}

	int flags = fcntl(fd, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(fd, F_SETFL, flags);

	return fd;
}

int native_recvfrom(int fd, char *buf, int size, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6){
	char native_addr_buf[sizeof(struct sockaddr_in6)] = {0};
	struct sockaddr_in6 *native_addr6 = (struct sockaddr_in6 *)native_addr_buf;
	struct sockaddr_in *native_addr4 = (struct sockaddr_in*)native_addr_buf;

	size_t native_addr_size = sizeof(native_addr_buf);
	int recv_status = recvfrom(fd, buf, size, 0, addr_buf, &native_addr_size);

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
	int sock_family = 0;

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
