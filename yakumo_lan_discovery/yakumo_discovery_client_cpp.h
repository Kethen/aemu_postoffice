// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <string>
#include <vector>
#include <list>
#include <chrono>

#include <stdint.h>

#include "../server_cpp/config.h"
#include "../adhocctl/server_cpp/snapshot.h"

namespace yakumo_discovery_client{

std::vector<std::string> get_system_addresses();
std::vector<std::string> get_system_local_addresses();

struct announcement{
	std::string name;
	std::string product;
	int adhocctl_port;
	int relay_port;
	int num_players;
	std::string addr;
};

struct announcement_internal{
	struct announcement announcement;
	std::chrono::time_point last_seen;
	uint32_t session_id;
}

enum ClientPumpStatus{
	IDLE,
	KEEP_GOING,
	ERROR
};

class Client{
	public:
		Client(&aemu_postoffice_server::config &config);
		void update_adhocctl_snapshot(const struct aemu_postoffice_adhocctl_server::snapshot &snapshot);
		std::map<uint32_t, struct announcement> get_announcements();
		ClientPumpStatus pump(); // maintain internal list of

	private:
		aemu_postoffice_server::config config;
		void *c_client;
		struct aemu_postoffice_adhocctl_server::snapshot adhocctl_snapshot;
		std::map<uint32_t, struct announcement_internal> incoming_announcements;
		std::map<uint32_t, struct announcement_internal> outgoing_announcements;
		std::map<std::string, uint32_t> outgoing_announcement_lookup; // product_code -> session id
		std::chrono::time_point last_broadcast;
		bool broken;
};

}
