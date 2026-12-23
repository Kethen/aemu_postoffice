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

struct outgoing_announcement_game{
	std::string name;
	std::string product;
	int num_players;
};

struct outgoing_announcement{
	int adhocctl_port;
	int relay_port;
	std::list<struct outgoing_announcement_game> games;
};

struct incoming_annoucement{
	std::string name;
	std::string product;
	int adhocctl_port;
	int relay_port;
	int num_players;
	std::string addr;
};

struct outgoing_announcement_game_internal{
	struct outgoing_announcement_game game;
	uint32_t session_id;
};

struct outgoing_announcement_internal{
	int adhocctl_port;
	int relay_port;
	std::map<std::string, struct outgoing_announcement_game_internal> games; // product code keyed
};

struct incoming_announcement_internal{
	struct incoming_annoucement announcement;
	std::chrono::time_point last_seen;
};

std::vector<std::string> get_system_addresses();
std::vector<std::string> get_system_local_addresses();
struct outgoing_announcement announcements_from_snapshot(const struct aemu_postoffice_adhocctl_server::snapshot &snapshot, const struct aemu_postoffice_adhocctl_server::game_db &game_db, const struct aemu_postoffice_server::config &config);

enum ClientPumpStatus{
	IDLE,
	KEEP_GOING,
	ERROR
};

class Client{
	public:
		Client(struct aemu_postoffice_server::config &config);
		void update_outgoing_announcement(const struct outgoing_announcement &outgoing_announcement); // product ID keyed
		std::map<uint32_t, struct announcement> get_announcements();
		ClientPumpStatus pump();

	private:
		struct aemu_postoffice_server::config config;
		std::list<uint32_t> broadcast_addresses;
		void *c_client = NULL;
		std::map<uint32_t, struct incoming_announcement_internal> incoming_announcements; // session id keyed
		struct outgoing_announcement_internal outgoing_announcement;
		std::map<uint32_t, std::string> outgoing_announcement_lookup; // session id -> product id
		std::chrono::time_point last_broadcast;

		bool dead = false;
};

}
