// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "../client/postoffice_client.h"

int native_open_udp_sock(bool ipv6, bool broadcast, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6);
int native_recvfrom(int fd, char *buf, int size, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6);
int native_sendto(int fd, const char *buf, int size, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6);
int native_close_udp_sock(int fd);
