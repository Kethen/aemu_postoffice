// SPDX-License-Identifier: GPL-3.0-only
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <poll.h>

#include <string.h>
#include <stdio.h>

#include "postoffice_client.h"
#include "sock_impl.h"
#include "log_impl.h"

// Where it is missing, SO_NOSIGPIPE (set on each socket) has to do the job.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct sockaddr_in native_sock_addr;
typedef struct sockaddr_in6 native_sock6_addr;

static void to_native_sock_addr(native_sock_addr *dst, const struct aemu_postoffice_sock_addr *src){
	memset(dst, 0, sizeof(native_sock_addr));
	dst->sin_family = AF_INET;
	dst->sin_addr.s_addr = src->addr;
	dst->sin_port = src->port;
}

static void to_native_sock6_addr(native_sock6_addr *dst, const struct aemu_postoffice_sock6_addr *src){
	memset(dst, 0, sizeof(native_sock6_addr));
	dst->sin6_family = AF_INET6;
	dst->sin6_port = src->port;
	memcpy(dst->sin6_addr.s6_addr, src->addr, 16);
}

// SO_SNDTIMEO can be used on linux, but no idea if it can be used on other unix likes
static int connect_with_timeout(int sock, void *addr, int addrlen, int timeout_ms, int *error, bool (*abort_connection)(void *arg), void *abort_connection_arg){
	int flags = fcntl(sock, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(sock, F_SETFL, flags);

	int ret = 0;

	struct timespec begin = {0};
	clock_gettime(CLOCK_MONOTONIC, &begin);

	while(1){
		int result = connect(sock, (struct sockaddr *)addr, addrlen);
		if (result == 0){
			ret = 0;
			break;
		}
		if (result == -1){
			*error = errno;

			struct timespec now = {0};
			clock_gettime(CLOCK_MONOTONIC, &now);

			int ms_since_begin = (now.tv_sec - begin.tv_sec) * 1000 + (now.tv_nsec - begin.tv_nsec) / 1000000;
			if (ms_since_begin > timeout_ms || (abort_connection != NULL && abort_connection(abort_connection_arg))){
				*error = ETIMEDOUT;
				ret = -1;
				break;
			}

			if (*error == EAGAIN || *error == EALREADY || *error == EINPROGRESS){
				// in progress, wait until it's done, checking the timeout and abort every ms
				struct pollfd pfd = {
					.fd = sock,
					.events = POLLOUT,
				};
				poll(&pfd, 1, 1);
				continue;
			}
			if (*error == EISCONN){
				// connected
				*error = 0;
				ret = 0;
				break;
			}
			ret = -1;
			break;
		}
	}

	// just for completness, NBIO is used on the socket after connection anyway
	flags = fcntl(sock, F_GETFL, 0);
	flags &= ~O_NONBLOCK;
	fcntl(sock, F_SETFL, flags);

	return ret;
}


int native_connect_tcp_sock(const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock_addr *bind_addr4, const struct aemu_postoffice_sock6_addr *addr6, const struct aemu_postoffice_sock6_addr *bind_addr6, bool (*abort_connection)(void *arg), void *abort_connection_arg){
	native_sock_addr native_addr4;
	native_sock6_addr native_addr6;
	int addrlen = 0;
	native_sock_addr *addr = NULL;
	if (addr4 != NULL){
		to_native_sock_addr(&native_addr4, addr4);
		addr = &native_addr4;
		addrlen = sizeof(native_addr4);
	} else {
		to_native_sock6_addr(&native_addr6, addr6);
		addr = (native_sock_addr *)&native_addr6;
		addrlen = sizeof(native_addr6);
	}
	int sock = socket(addr->sin_family, SOCK_STREAM, 0);
	if (sock == -1){
		LOG("%s: failed creating socket, %s\n", __func__, strerror(errno));
		return AEMU_POSTOFFICE_CLIENT_SESSION_NETWORK;
	}

	// the default happens to be v6 only on FreeBSD
	if (addr->sin_family == AF_INET6){
		socklen_t sockopt = 0;
		setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &sockopt, sizeof(sockopt));
	}

	if (bind_addr4 != NULL){
		native_sock_addr bind_addr;
		to_native_sock_addr(&bind_addr, bind_addr4);
		int bind_result = bind(sock, (struct sockaddr*)&bind_addr, sizeof(bind_addr));
		if (bind_result == -1){
			native_close_tcp_sock(sock);
			LOG("%s: failed binding socket, %s\n", __func__, strerror(errno));
			return AEMU_POSTOFFICE_CLIENT_SESSION_NETWORK;
		}
	}

	if (bind_addr6 != NULL){
		native_sock6_addr bind_addr;
		to_native_sock6_addr(&bind_addr, bind_addr6);
		int bind_result = bind(sock, (struct sockaddr*)&bind_addr, sizeof(bind_addr));
		if (bind_result == -1){
			native_close_tcp_sock(sock);
			LOG("%s: failed binding socket, %s\n", __func__, strerror(errno));
			return AEMU_POSTOFFICE_CLIENT_SESSION_NETWORK;
		}
	}

	// XXX this restricts latency to 5000ms, if a server is even further away, connection won't be possible

	// Connect
	int error = 0;
	int connect_status = connect_with_timeout(sock, addr, addrlen, 5000, &error, abort_connection, abort_connection_arg);
	if (connect_status == -1){
		LOG("%s: failed connecting, %s\n", __func__, strerror(error));
		close(sock);
		return AEMU_POSTOFFICE_CLIENT_SESSION_NETWORK;
	}

	// Set socket options
	socklen_t sockopt = 1;
	setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &sockopt, sizeof(sockopt));
	int flags = fcntl(sock, F_GETFL, 0);
	flags |= O_NONBLOCK;
	fcntl(sock, F_SETFL, flags);

	sockopt = 2626560;
	setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sockopt, sizeof(sockopt));
	setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &sockopt, sizeof(sockopt));

	#ifdef SO_NOSIGPIPE
	sockopt = 1;
	setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &sockopt, sizeof(sockopt));
	#endif

	#if 0
	// Show some socket options
	unsigned int opt_len = sizeof(sockopt);
	sockopt = 0;
	int get_ret = getsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &sockopt, &opt_len);
	LOG("%s: TCP_NODELAY is %d (0x%x)\n", __func__, sockopt, get_ret == -1 ? errno : 0);

	opt_len = sizeof(sockopt);
	sockopt = 0;
	get_ret = getsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sockopt, &opt_len);
	LOG("%s: SO_SNDBUF is %d (0x%x)\n", __func__, sockopt, get_ret == -1 ? errno : 0);

	opt_len = sizeof(sockopt);
	sockopt = 0;
	get_ret = getsockopt(sock, SOL_SOCKET, SO_RCVBUF, &sockopt, &opt_len);
	LOG("%s: SO_RCVBUF is %d (0x%x)\n", __func__, sockopt, get_ret == -1 ? errno : 0);

	#ifdef SO_NOSIGPIPE
	opt_len = sizeof(sockopt);
	sockopt = 0;
	get_ret = getsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &sockopt, &opt_len);
	LOG("%s: SO_NOSIGPIPE is %d (0x%x)\n", __func__, sockopt, get_ret == -1 ? errno : 0);
	#endif
	#endif

	return sock;
}

int native_send(int fd, const char *buf, int len){
	int write_status = send(fd, buf, len, MSG_NOSIGNAL);
	if (write_status == -1){
		int err = errno;
		if (err == EAGAIN || err == EWOULDBLOCK){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed sending, %s\n", __func__, strerror(errno));
		return write_status;
	}
	return write_status;
}

int native_recv(int fd, char *buf, int len){
	int recv_status = recv(fd, buf, len, 0);
	if (recv_status == 0){
		return recv_status;
	}
	if (recv_status < 0){
		int err = errno;
		if (err == EAGAIN || err == EWOULDBLOCK){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		// Other errors
		LOG("%s: failed receving, %s\n", __func__, strerror(errno));
		return recv_status;
	}
	return recv_status;
}

int native_close_tcp_sock(int sock){
	return close(sock);
}

int native_peek(int fd, char *buf, int len){
	int read_result = recv(fd, buf, len, MSG_PEEK);
	if (read_result == 0){
		return 0;
	}
	if (read_result == -1){
		int err = errno;
		if (err == EAGAIN || err == EWOULDBLOCK){
			return AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK;
		}
		LOG("%s: failed peeking, %s\n", __func__, strerror(errno));
		return -1;
	}
	return read_result;
}

void native_wait(int fd, bool for_write, int timeout_ms){
	struct pollfd pfd = {
		.fd = fd,
		.events = for_write ? POLLOUT : POLLIN,
	};
	poll(&pfd, 1, timeout_ms);
}

bool native_send_buf_not_full(int fd){
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLWRNORM;
	pfd.revents = 0;
	poll(&pfd, 1, 0);
	if (pfd.revents & POLLHUP){
		return false;
	}
	if (pfd.revents & POLLWRNORM){
		return true;
	}
	return false;
}

bool native_hung_up(int fd){
	uint8_t buf;
	int peek_result = native_peek(fd, (char *)&buf, sizeof(buf));
	if (peek_result == AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK ||
		peek_result == sizeof(buf)
	){
		return false;
	}
	return true;
}
