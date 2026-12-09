// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <string>

#include <stdint.h>

#include <unordered_set>

namespace aemu_postoffice_server {

struct config {
	// -- main --
	// target packet processing tick rate
	uint64_t target_tick_interval_ms = 8;
	uint64_t target_tick_interval_idle_ms = 500;

	// ip address to bind to, will be decoded using OS provided inet_pton
	// if a v4 address is provided, the socket will only listen to v4
	// if a v6 address is provided, the socket will listen in v4 v6 mixed mode
	// used by both realy and adhocctl
	std::string ip_addr = std::string("::FFFF:0.0.0.0");

	// whether enet(udp) should be used for relay and adhocctl
	bool enable_enet = true;

	// -- relay settings --
	// TCP port to listen to for relay
	uint16_t port = 27313;

	// number of workers for parallelized workloads, 0 to do the work on the thread calling pump()
	int num_threads = 4;

	// time from client creating a tcp socket to sending init data
	// in the case of ptp connect, it also includes the window of waiting for ptp listen to show up
	uint64_t session_init_time_limit_ms = 5000;
	// how big queued send can be in userspace buffer until the session is considered as dead
	uint64_t data_queue_size_limit_byte = 512000;
	// how log ptp_connect waits for ptp_listen to respond until ptp_connect times out
	uint64_t connect_time_limit_ms = 5000;

	// maximum number of pending and active sessions before new connections are rejceted, as games tend to use multiple sockets, 4 times adhocctl limit is a good number
	int max_num_sessions = 4000;

	// restrict session creation and data communication based on data from integrated adhocctl server
	bool strict_mode = true;

	// maximum number of sessions per mac address
	int max_num_sessions_per_mac = 20;

	// -- adhocctl settings --
	// enable built-in adhocctl as well as http status server
	bool enable_adhocctl = true;

	// target packet processing tick rate
	uint64_t adhocctl_target_tick_interval_ms = 33;
	uint64_t adhocctl_target_tick_interval_idle_ms = 500;

	// port of adhocctl
	int adhocctl_port = 27312;

	// number of worker threads for adhocctl
	int adhocctl_num_threads = 4;

	// maximum queued send can be in userspace buffer until the adhocctl connection is considered dead
	int adhocctl_data_queue_size_limit_byte = 512000;

	// when relay only, ip addresses of clients will not be disclosed to other clients
	// this breaks p2p, but also works around a adhocctlv1 bug where single ip multiple clients causes issues on disconnect
	bool adhocctl_relay_only = true;

	// flag a client as dead after this amount of time
	uint64_t adhocctl_timeout_ms = 30000;

	// maximum number of pending and active adhocctl sessions before new connections are rejected
	int adhocctl_max_num_sessions = 1000;

	// maximum number of sessions per ip
	int adhocctl_max_num_sessions_per_ip = 16;

	// minimal time interval per chat message send in milli second
	int adhocctl_chat_min_interval_ms = 1000;

	// message sent to client when messages are sent too often
	std::string adhocctl_chat_slow_down_message = "You are sending messages too often, please slow down :)";

	// whether chat messages are relayed to players
	bool adhocctl_enable_chat = false;

	// message sent to client when chat is globally disabled
	std::string adhocctl_chat_disabled_message = "Chat is disabled";

	// -- http status page settings --
	// http port serving the status page
	int http_status_server_port = 8888;

	// metadata for data.json and metadata.json
	std::string metadata_name = "PSP multiplayer server";
	std::string metadata_location = "On the internet";
	std::string metadata_website = "http://website.psp/";
	std::string metadata_admin_email = "admin@website.psp";
	std::string metadata_owner_name = "Admin";

	// -- yakumo lan discovery settings --
	// whether yakumo lan discovery should be on
	bool enable_yakumo_discovery = true;

	// udp port used for yakumo lan discovery
	uint16_t yakumo_discovery_port = 27314;

	// how often should announcements be broadcasted
	uint64_t yakumo_discovery_announcement_interval_ms = 1000;

	// which gamecode should be always broadcasted even when there is no player playing the game
	// normally an announcement of gamecode DEDICATED is made for the whole server, then announcements of individual games were made when there are active players
	std::unordered_set<std::string> yakumo_discovery_force_broadcast_games = {
		"ULJM05800", // this lets yakumo see the server on lan discovery
	};

	// how long it takes for a peer server to be considered gone
	uint64_t yakumo_discovery_server_expire_ms = 5000;
};

bool parse_config_from_json(std::string path, struct config &out, std::unordered_set<std::string> &defaulted_keys, std::unordered_set<std::string> &forced_keys);
void dump_config_to_log(const struct config &config);
bool merge_config(struct config &merge_into, const struct config &merge_from);

}
