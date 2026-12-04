// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "yakumo_discovery_packets.h"

struct yakumo_discovery_client{
	bool slot_in_use;
	uint16_t adhocctl_port;
	uint16_t relay_port;
	char product[10];
	char name[32];
	bool is_server;
	uint64_t last_pump_ms;
	bool never_pumped;
	int sock_fd;
	int num_players;
};

extern const int num_slots;
extern struct yakumo_discovery_client *const slots;
