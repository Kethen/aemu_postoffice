// SPDX-License-Identifier: GPL-3.0-only
#include "native_socket.h"
#include "log.h"

#include <string>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>

#include <stdint.h>
#include <string.h>

// Where it is missing, SO_NOSIGPIPE (set on each socket) has to do the job.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace aemu_postoffice_server {

int native_recv(int fd, void *buf, int buflen){
	return recv(fd, buf, buflen, 0);
}

int native_send(int fd, void *buf, int buflen){
	#ifdef __linux__
	return send(fd, buf, buflen, MSG_NOSIGNAL);
	#else
	return send(fd, buf, buflen, 0);
	#endif
}

int native_get_last_socket_error(){
	return errno;
}

bool native_error_is_would_block(int error){
	return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
}

bool native_error_is_no_mem(int error){
	return error == ENOBUFS || error == ENOMEM;
}

bool native_error_is_emfile(int error){
	return error == EMFILE || error == ENFILE;
}

bool native_error_is_accept_transient(int error){
	// Linux passes pending network errors of the new connection up through accept
	// https://manpages.debian.org/bullseye/manpages-dev/accept.2.en.html
	switch(error){
		case ECONNABORTED:
		case EPROTO:
		case ENOPROTOOPT:
		case ENETDOWN:
		case ENETUNREACH:
		case EHOSTDOWN:
		case EHOSTUNREACH:
		case EOPNOTSUPP:
		#ifdef ENONET
		case ENONET:
		#endif
			return true;
		default:
			return false;
	}
}

AddrFamily get_addr_family(std::string ip){
	struct in6_addr addr6;
	struct in_addr addr4;
	if (inet_pton(AF_INET6, ip.c_str(), (void *)&addr6) == 1){
		return AddrFamily::IPV6;
	}
	if (inet_pton(AF_INET, ip.c_str(), (void *)&addr4) == 1){
		return AddrFamily::IPV4;
	}
	return AddrFamily::UNKNOWN;
}

AddrFamily get_ip6_bytes(const std::string &ip, uint8_t *buf){
	struct in6_addr addr6;
	struct in_addr addr4;
	if (inet_pton(AF_INET6, ip.c_str(), (void *)&addr6) == 1){
		memcpy(buf, addr6.s6_addr, 16);
		return AddrFamily::IPV6;
	}
	if (inet_pton(AF_INET, ip.c_str(), (void *)&addr4) == 1){
		memset(buf, 0, 10);
		buf[10] = 0xff;
		buf[11] = 0xff;
		memcpy(&buf[12], &addr4, 4);
		return AddrFamily::IPV4;
	}
	return AddrFamily::UNKNOWN;
}

uint32_t native_parse_ipv4(std::string ip){
	struct in_addr addr4;
	int parse_result = inet_pton(AF_INET, ip.c_str(), (void *)&addr4);
	if (parse_result != 1){
		return 0xffffffff;
	}
	return addr4.s_addr;
}

int native_tcp_listen(std::string ip, uint16_t port){
	struct sockaddr_in6 addr6 = {0};
	struct sockaddr_in addr4 = {0};

	addr6.sin6_family = AF_INET6;
	addr4.sin_family = AF_INET;

	addr6.sin6_port = htons(port);
	addr4.sin_port = htons(port);

	int family = AF_INET6;

	if (inet_pton(AF_INET6, ip.c_str(), &addr6.sin6_addr) == -1){
		family = AF_INET;
		if (inet_pton(AF_INET, ip.c_str(), &addr4.sin_addr) == -1){
			return -2;
		}
	}

	int sock_fd = socket(family, SOCK_STREAM, 0);
	if (sock_fd == - 1){
		return -1;
	}

	if (family == AF_INET6){
		int opt = 0;
		setsockopt(sock_fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
	}

	int opt = 1;
	setsockopt(sock_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

	void *addr = family == AF_INET6 ? (void *)&addr6 : (void *)&addr4;
	int addr_len = family == AF_INET6 ? sizeof(addr6) : sizeof(addr4);
	int bind_result = bind(sock_fd, (const sockaddr *)addr, addr_len);
	if (bind_result == -1){
		LOG_TS("%s: bind failed, 0x%x\n", __func__, errno);
		close(sock_fd);
		return -1;
	}

	int listen_result = listen(sock_fd, 1000);
	if (listen_result == -1){
		LOG_TS("%s: listen failed, 0x%x\n", __func__, errno);
		close(sock_fd);
		return -1;
	}

	int flags = fcntl(sock_fd, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(sock_fd, F_SETFL, flags);

	return sock_fd;
}

int native_accept(int sock_fd, std::string *peer_addr, uint16_t *peer_port){
	struct sockaddr_in6 addr = {0};

	socklen_t addr_len = sizeof(addr);
	int accept_result = accept(sock_fd, (sockaddr *)&addr, &addr_len);
	if (accept_result == -1){
		return -1;
	}

	int flags = fcntl(accept_result, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(accept_result, F_SETFL, flags);

	int sockopt = 1;
	setsockopt(accept_result, IPPROTO_TCP, TCP_NODELAY, &sockopt, sizeof(sockopt));

	sockopt = 64 * 1024;
	setsockopt(accept_result, SOL_SOCKET, SO_SNDBUF, &sockopt, sizeof(sockopt));
	setsockopt(accept_result, SOL_SOCKET, SO_RCVBUF, &sockopt, sizeof(sockopt));

	#ifdef SO_NOSIGPIPE
	sockopt = 1;
	setsockopt(accept_result, SOL_SOCKET, SO_NOSIGPIPE, &sockopt, sizeof(sockopt));
	#endif

	char addr_buf[128] = {0};
	uint16_t port = 0;
	if (addr.sin6_family == AF_INET6){
		inet_ntop(AF_INET6, &addr.sin6_addr, addr_buf, sizeof(addr_buf));
		port = addr.sin6_port;
	}else{
		struct sockaddr_in *addr4 = (struct sockaddr_in *)&addr;
		inet_ntop(AF_INET, &addr4->sin_addr, addr_buf, sizeof(addr_buf));
		port = addr4->sin_port;
	}

	*peer_addr = std::string(addr_buf);
	*peer_port = port;

	return accept_result;
}

void native_close(int sock_fd){
	close(sock_fd);
}

void native_wait_multiple(const std::vector<int> &read_fds, const std::vector<int> &write_fds, int timeout_ms){
	std::vector<struct pollfd> fds;
	for (int fd : read_fds){
		fds.push_back({fd, POLLIN, 0});
	}
	for (int fd : write_fds){
		fds.push_back({fd, POLLOUT, 0});
	}
	poll(fds.data(), fds.size(), timeout_ms);
}

}
