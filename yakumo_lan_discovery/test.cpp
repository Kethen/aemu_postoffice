#include "yakumo_discovery_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <unistd.h>
#include <signal.h>

#include <vector>
#include <string>
#include <thread>
#include <chrono>
#include <map>

#include "yakumo_discovery_client_cpp.h"
#include "../server_cpp/config.h"
#include "../adhocctl/server_cpp/snapshot.h"
#include "../adhocctl/server_cpp/game_db.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))

bool should_stop = false;

void sigterm_handler(int signum){
	should_stop = true;
}

uint16_t _htons(uint16_t host){
	uint8_t *host_bytes = (uint8_t *)&host;
	uint16_t ret = 0;
	uint8_t *ret_bytes = (uint8_t *)&ret;
	ret_bytes[0] = host_bytes[1];
	ret_bytes[1] = host_bytes[0];
	return ret;
}

std::string get_address_string(uint32_t addr){
	char buf[128] = {0};
	uint8_t *addr_bytes = (uint8_t *)&addr;
	snprintf(buf, sizeof(buf), "%d.%d.%d.%d", (int)addr_bytes[0], (int)addr_bytes[1], (int)addr_bytes[2], (int)addr_bytes[3]);
	return std::string(buf);
}

std::string get_mac_address_string(uint8_t *mac){
	char buf[128] = {0};
	snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", (int)mac[0], (int)mac[1], (int)mac[2], (int)mac[3], (int)mac[4], (int)mac[5]);
	return std::string(buf);
}

void sleep_ms(uint64_t ms){
	std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void test_c_api(){
	std::vector<struct yakumo_discovery_client_adapter_ipv4> addresses(256);
	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses.data(), addresses.size());
	if (num_addresses <= 0){
		printf("%s, %d: address fetch failed\n", __func__, __LINE__);
		exit(1);
	}

	for (int i = 0;i < num_addresses; i++){
		printf("%s: %s on %s %s\n", __func__, get_address_string(addresses[i].addr).c_str(), addresses[i].adapter_name, get_mac_address_string(addresses[i].mac_addr).c_str());
	}

	std::vector<uint32_t> private_addresses;
	for (int i = 0;i < num_addresses;i++){
		if (private_addresses.size() == 20){
			break;
		}
		if (yakumo_discovery_client_addr_is_local(addresses[i].addr)){
			private_addresses.push_back(addresses[i].addr);
			printf("%s: running testing on %s\n", __func__, get_address_string(addresses[i].addr).c_str());
		}
	}

	if (private_addresses.size() == 0){
		printf("%s, %d: there is no lan address for testing\n", __func__, __LINE__);
		exit(1);
	}

	for (auto const &private_address : private_addresses){
		uint32_t return_addr = yakumo_discovery_client_get_return_addr(private_address);
		if (return_addr != private_address){
			printf("%s, %d: bad return address for %s, got %s\n", __func__, __LINE__, get_address_string(private_address).c_str(), get_address_string(return_addr).c_str());
			exit(1);
		}
	}

	void *client = create_yakumo_discovery_client(private_addresses.data(), private_addresses.size(), 1, _htons(YAKUMO_DISCOVERY_PORT));

	char announcement_buf[sizeof(struct yakumo_discovery_client_announcement) + sizeof(struct yakumo_discovery_client_announcement_game) * 3] = {0};
	struct yakumo_discovery_client_announcement *announcement = (struct yakumo_discovery_client_announcement *)announcement_buf;

	announcement->adhocctl_port = 27312;
	announcement->relay_port = 27313;
	announcement->num_games = 3;

	for (int i = 0;i < 3;i++){
		snprintf(announcement->games[i].name, sizeof(announcement->games[i].name), "aemu %d", i);
		announcement->games[i].num_players = i + 5;
		snprintf(announcement->games[i].product, sizeof(announcement->games[i].product), "AEMU%05d", i);
		announcement->games[i].session_id = i;
	}

	for (auto const &address : private_addresses){
		bool send_status = yakumo_discovery_client_send_announcement(client, announcement, address, _htons(YAKUMO_DISCOVERY_PORT));
		if (!send_status){
			printf("%s, %d: failed sending announcement\n", __func__, __LINE__);
			exit(1);
		}

		sleep_ms(100);

		struct yakumo_discovery_client_event event;
		for (int i = 0;i < 3;i++){
			yakumo_discovery_client_get_event(client, &event);
			if (event.type != YAKUMO_DISCOVERY_CLIENT_EVENT_GAME){
				printf("%s, %d: failed receiving unicasted announcement, got event %d\n", __func__, __LINE__, event.type);
				sleep_ms(20 * 1000);
				exit(1);
			}

			if (strcmp(event.game.product, announcement->games[i].product) != 0){
				printf("%s, %d: bad product name on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (strcmp(event.game.name, announcement->games[i].name) != 0){
				printf("%s, %d: bad server name on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (event.game.adhocctl_port != announcement->adhocctl_port){
				printf("%s, %d: bad adhocctl port on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (event.game.relay_port != announcement->relay_port){
				printf("%s, %d: bad relay port on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (event.game.num_players != announcement->games[i].num_players){
				printf("%s, %d: bad number of players on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (event.game.session_id != announcement->games[i].session_id){
				printf("%s, %d: bad session id on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (event.game.addr != address){
				printf("%s, %d: bad address on received event\n", __func__, __LINE__);
				exit(1);
			}

			if (!event.game.is_unicast){
				printf("%s, %d: event marked as non unicast somehow\n", __func__, __LINE__);
				exit(1);
			}
		}

		send_status = yakumo_discovery_client_query_server(client, address, _htons(YAKUMO_DISCOVERY_PORT));
		if (!send_status){
			printf("%s, %d: failed sending query\n", __func__, __LINE__);
			exit(1);
		}

		sleep_ms(100);

		yakumo_discovery_client_get_event(client, &event);
		if (event.type != YAKUMO_DISCOVERY_CLIENT_EVENT_QUERY){
			printf("%s, %d: expected event type %d, got %d\n", __func__, __LINE__, YAKUMO_DISCOVERY_CLIENT_EVENT_QUERY, event.type);
			exit(1);
		}

		if (event.query.addr != address){
			printf("%s, %d: bad address from query event\n", __func__, __LINE__);
			exit(1);
		}

		if (event.query.port != _htons(YAKUMO_DISCOVERY_PORT)){
			printf("%s, %d: bad port from query event\n", __func__, __LINE__);
			exit(1);
		}
	}

	bool broadcast_status = yakumo_discovery_client_broadcast_announcement(client, announcement);
	if (!broadcast_status){
		printf("%s, %d: broadcast failed\n", __func__, __LINE__);
		exit(1);
	}

	std::map<std::string, int> broadcast_expectation;
	for (auto const &address : private_addresses){
		for (int i = 0;i < 3;i++){
			char key_buf[128] = {0};
			sprintf(key_buf, "%s_%d", get_address_string(address).c_str(), (int)i);
			broadcast_expectation.insert_or_assign(std::string(key_buf), 0);
		}
	}

	sleep_ms(100);

	while(true){
		struct yakumo_discovery_client_event event;
		yakumo_discovery_client_get_event(client, &event);
		if (event.type == YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE){
			break;
		}

		if (event.type != YAKUMO_DISCOVERY_CLIENT_EVENT_GAME){
			printf("%s, %d: bad event %d, expected %d\n", __func__, __LINE__, event.type, YAKUMO_DISCOVERY_CLIENT_EVENT_GAME);
			exit(1);
		}

		if (event.game.session_id < 0 || event.game.session_id > 3){
			printf("%s, %d: bad session id received\n", __func__, __LINE__);
			exit(1);
		}

		if (strcmp(event.game.product, announcement->games[event.game.session_id].product) != 0){
			printf("%s, %d: bad product name on received event\n", __func__, __LINE__);
			exit(1);
		}

		if (strcmp(event.game.name, announcement->games[event.game.session_id].name) != 0){
			printf("%s, %d: bad server name on received event\n", __func__, __LINE__);
			exit(1);
		}

		if (event.game.adhocctl_port != announcement->adhocctl_port){
			printf("%s, %d: bad adhocctl port on received event\n", __func__, __LINE__);
			exit(1);
		}

		if (event.game.relay_port != announcement->relay_port){
			printf("%s, %d: bad relay port on received event\n", __func__, __LINE__);
			exit(1);
		}

		if (event.game.num_players != announcement->games[event.game.session_id].num_players){
			printf("%s, %d: bad number of players on received event\n", __func__, __LINE__);
			exit(1);
		}

		if (event.game.session_id != announcement->games[event.game.session_id].session_id){
			printf("%s, %d: bad session id on received event\n", __func__, __LINE__);
			exit(1);
		}

		// on windows, bound sockets see it's own broadcasts
		// on wine, bound sockets also see it's own multicasts
		// hence this check only really applies to unix
		#ifndef _WIN32
		if (event.game.is_unicast){
			printf("%s, %d: event marked as unicast somehow\n", __func__, __LINE__);
			exit(1);
		}
		#endif

		char key_buf[128] = {0};
		sprintf(key_buf, "%s_%d", get_address_string(event.game.addr).c_str(), (int)event.game.session_id);
		std::string key(key_buf);
		printf("%s, %d: broadcast from %s\n", __func__, __LINE__, key_buf);

		if (broadcast_expectation.find(key) == broadcast_expectation.end()){
			printf("%s, %d: unknown broadcast %s\n", __func__, __LINE__, key.c_str());
			exit(1);
		}

		broadcast_expectation[key] = broadcast_expectation[key] + 1;
	}

	int expected_broadcast_per_address = 0;
	#ifndef _WIN32
	// once broadcast once multicast
	expected_broadcast_per_address = 2;
	#else
	// on windows, bound sockets see it's own broadcasts
	// on wine, bound sockets also see it's own multicasts
	FILE *wineboot_file = fopen("C:\\windows\\syswow64\\wineboot.exe", "r");
	if (wineboot_file == NULL){
		wineboot_file = fopen("C:\\windows\\system32\\wineboot.exe", "r");
	}
	if (wineboot_file != NULL){
		fclose(wineboot_file);
		// 0.0.0.0 and bound socket receiving both multicast and broadcast
		expected_broadcast_per_address = 4;
	} else {
		// 0.0.0.0 receiving multicast and broadcast, bound socket receiving multicast
		expected_broadcast_per_address = 3;
	}

	#endif

	int expected_num_broadcasts = private_addresses.size() * 3 * expected_broadcast_per_address;

	int broadcast_received = 0;
	for (auto const &expectation : broadcast_expectation){
		if (expectation.second != expected_broadcast_per_address){
			printf("%s, %d: unexpected %d of %s received, expected %d, perhaps check firewall settings\n", __func__, __LINE__, expectation.second, expectation.first.c_str(), expected_broadcast_per_address);
		} else {
			broadcast_received += expected_broadcast_per_address;
		}
	}

	if (broadcast_received != expected_num_broadcasts){
		printf("%s, %d: expected %d broadcasts, got %d, perhaps check firewall settings\n", __func__, __LINE__, expected_num_broadcasts, broadcast_received);
		exit(1);
	}

	destroy_yakumo_discovery_client(client);
}

struct announcement_expectation{
	std::string product;
	std::string name;
	int adhocctl_port;
	int relay_port;
	int num_players;
	uint32_t addr;
};

void test_as_client(const std::string &server_ip){
	void *client = create_yakumo_discovery_client(NULL, 0, 1, _htons(27314));
	if (client == NULL){
		printf("%s, %d: failed creating c client\n", __func__, __LINE__);
		exit(1);
	}

	uint32_t ip = 0;
	uint8_t* ip_bytes = (uint8_t *)&ip;
	int ip_components[4] = {0};
	int scan_result = sscanf(server_ip.c_str(), "%d.%d.%d.%d", &ip_components[0], &ip_components[1], &ip_components[2], &ip_components[3]);
	if (scan_result != 4){
		printf("%s, %d: failed parsing %s as ipv4\n", __func__, __LINE__, server_ip.c_str());
		exit(1);
	}

	for (int i =0;i < 4;i++){
		ip_bytes[i] = ip_components[i];
	}

	auto receive_one_announcement_from = [client] (struct yakumo_discovery_client_event_game &out, uint32_t from){
		while(!should_stop){
			struct yakumo_discovery_client_event event = {};
			yakumo_discovery_client_get_event(client, &event);
			if (event.type == YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR){
				printf("%s, %d: client errored\n", __func__, __LINE__);
				exit(1);
			}
			if (event.type != YAKUMO_DISCOVERY_CLIENT_EVENT_GAME){
				sleep_ms(10);
				continue;
			}
			if (event.game.addr != from){
				printf("from address %s != %s\n", get_address_string(event.game.addr).c_str(), get_address_string(from).c_str());
				sleep_ms(10);
				continue;
			}
			out = event.game;
			return;
		}
	};

	aemu_postoffice_server::config config;

	std::list<announcement_expectation> expected_announcements;
	expected_announcements.push_back({
		"ULES01245",
		config.metadata_name,
		config.adhocctl_port,
		config.port,
		2,
		ip
	});
	expected_announcements.push_back({
		"TEST12345",
		config.metadata_name,
		config.adhocctl_port,
		config.port,
		4,
		ip
	});
	expected_announcements.push_back({
		"ULJM05800",
		config.metadata_name,
		config.adhocctl_port,
		config.port,
		0,
		ip
	});
	expected_announcements.push_back({
		"AEMU01234",
		config.metadata_name,
		config.adhocctl_port,
		config.port,
		6,
		ip
	});

	uint32_t main_session_id = 0;

	auto expected_announcements_copy = expected_announcements;
	while(expected_announcements_copy.size() != 0 && !should_stop){
		struct yakumo_discovery_client_event_game announcement;
		receive_one_announcement_from(announcement, ip);

		for (auto itr = expected_announcements_copy.begin(); itr != expected_announcements_copy.end();itr++){
			if (strcmp(itr->product.c_str(), announcement.product) != 0){
				printf("product %s != %s\n", itr->product.c_str(), announcement.product);
				continue;
			}
			if (strcmp(itr->name.c_str(), announcement.name) != 0){
				printf("name %s != %s\n", itr->name.c_str(), announcement.name);
				continue;
			}
			if (itr->adhocctl_port != (int)announcement.adhocctl_port){
				printf("adhocctl port %d != %d\n", itr->adhocctl_port, (int)announcement.adhocctl_port);
				continue;
			}
			if (itr->relay_port != (int)announcement.relay_port){
				printf("relay port %d != %d\n", itr->relay_port, (int)announcement.relay_port);
				continue;
			}
			if (itr->num_players != (int)announcement.num_players){
				printf("num players %d != %d\n", itr->num_players, (int)announcement.num_players);
				continue;
			}
			if (itr->addr != ip){
				printf("addr %s != %s\n", get_address_string(itr->addr).c_str(), get_address_string(ip).c_str());
				continue;
			}
			expected_announcements_copy.erase(itr);

			if (strcmp(announcement.product, "AEMU01234") == 0){
				main_session_id = announcement.session_id;
			}

			break;
		}
	}

	char announcement_buf[sizeof(struct yakumo_discovery_client_announcement) + sizeof(struct yakumo_discovery_client_announcement_game)] = {0};
	struct yakumo_discovery_client_announcement *force_id_change_announcement = (struct yakumo_discovery_client_announcement *)announcement_buf;
	force_id_change_announcement->adhocctl_port = config.adhocctl_port;
	force_id_change_announcement->relay_port = config.port;
	force_id_change_announcement->num_games = 1;
	snprintf(force_id_change_announcement->games[0].name, sizeof(force_id_change_announcement->games[0].name), "%s", "change your session id :)");
	snprintf(force_id_change_announcement->games[0].product, sizeof(force_id_change_announcement->games[0].name), "%s", "AEMU01234");
	force_id_change_announcement->games[0].num_players = 0;
	force_id_change_announcement->games[0].session_id = main_session_id;

	bool send_status = yakumo_discovery_client_send_announcement(client, force_id_change_announcement, ip, _htons(27314));
	if (!send_status){
		printf("%s, %d: failed sending force id change announcement\n", __func__, __LINE__);
		exit(1);
	}

	while(!should_stop){
		struct yakumo_discovery_client_event_game announcement;
		receive_one_announcement_from(announcement, ip);

		if (strcmp(announcement.product, "AEMU01234") == 0 && main_session_id != announcement.session_id){
			break;
		}
	}

	struct yakumo_discovery_client_announcement *finish_announcement = (struct yakumo_discovery_client_announcement *)announcement_buf;
	snprintf(finish_announcement->games[0].name, sizeof(finish_announcement->games[0].name), "%s", "you can stop now :)");

	send_status = yakumo_discovery_client_send_announcement(client, force_id_change_announcement, ip, _htons(27314));
	if (!send_status){
		printf("%s, %d: failed sending stop announcement\n", __func__, __LINE__);
		exit(1);
	}

	destroy_yakumo_discovery_client(client);
}

void test_as_server(const std::string &server_ip){
	std::vector<struct yakumo_discovery_client_adapter_ipv4> addresses(256);
	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses.data(), addresses.size());
	std::set<uint32_t> private_addresses;
	for (int i = 0;i < num_addresses;i++){
		if (yakumo_discovery_client_addr_is_local(addresses[i].addr)){
			private_addresses.insert(addresses[i].addr);
		}
	}

	if (private_addresses.size() == 0){
		printf("%s, %d: there is no address for testing\n", __func__, __LINE__);
		exit(1);
	}

	aemu_postoffice_server::config config;
	config.ip_addr = server_ip;
	yakumo_discovery_client::Client client(config);

	struct aemu_postoffice_adhocctl_server::snapshot adhocctl_snapshot;

	// gran turismo
	struct aemu_postoffice_adhocctl_server::snapshot_group adhocctl_snapshot_group;
	adhocctl_snapshot_group.channel = 11;
	adhocctl_snapshot_group.name = "race1";
	adhocctl_snapshot_group.members.push_back("00:01:02:03:04:05");
	adhocctl_snapshot_group.members.push_back("00:02:03:04:05:06");

	struct aemu_postoffice_adhocctl_server::snapshot_game adhocctl_snapshot_game;
	adhocctl_snapshot_game.game_code = "ULES01245";
	adhocctl_snapshot_game.groups.insert_or_assign("11_race1", adhocctl_snapshot_group);

	adhocctl_snapshot.games.insert_or_assign("ULES01245", adhocctl_snapshot_game);

	// test
	adhocctl_snapshot_group.channel = 11;
	adhocctl_snapshot_group.name = "t";
	adhocctl_snapshot_group.members.clear();
	adhocctl_snapshot_group.members.push_back("00:03:04:05:06:07");
	adhocctl_snapshot_group.members.push_back("00:04:05:06:07:08");

	adhocctl_snapshot_game.game_code = "TEST12345";
	adhocctl_snapshot_game.groups.clear();
	adhocctl_snapshot_game.groups.insert_or_assign("11_t", adhocctl_snapshot_group);

	adhocctl_snapshot_group.name = "e";
	adhocctl_snapshot_group.members.clear();
	adhocctl_snapshot_group.members.push_back("00:05:06:07:08:09");
	adhocctl_snapshot_group.members.push_back("00:06:07:08:09:0a");

	adhocctl_snapshot_game.groups.insert_or_assign("11_e", adhocctl_snapshot_group);

	adhocctl_snapshot.games.insert_or_assign("TEST12345", adhocctl_snapshot_game);

	// game db
	struct aemu_postoffice_adhocctl_server::game_db game_db;
	game_db.names.insert_or_assign("ULES01245", "Gran Turismo");

	struct yakumo_discovery_client::outgoing_announcement outgoing_announcement = yakumo_discovery_client::announcements_from_snapshot(adhocctl_snapshot, game_db, config);

	#if 0
	// currently appended during snapshot -> announcement conversion, not 100% sure if it's a food place to do so
	// append server announcement that we are going to add
	struct yakumo_discovery_client::outgoing_announcement_game outgoing_announcement_game;
	outgoing_announcement_game.name = config.metadata_name;
	outgoing_announcement_game.product = "AEMU01234";
	outgoing_announcement_game.num_players = 4;
	outgoing_announcement_game.channel = 11;
	outgoing_announcement.games.push_back(outgoing_announcement_game);
	#endif

	auto last_tick = std::chrono::high_resolution_clock::now();
	while (!should_stop){
		auto now = std::chrono::high_resolution_clock::now();
		if (now - last_tick < std::chrono::milliseconds(100)){
			sleep_ms(100);
			continue;
		}
		last_tick = now;
		client.update_outgoing_announcement(outgoing_announcement);
		yakumo_discovery_client::ClientPumpStatus pump_status = client.pump();
		if (pump_status != yakumo_discovery_client::ClientPumpStatus::SUCCESS){
			printf("%s, %d: server pump failed\n", __func__, __LINE__);
			exit(1);
		}

		auto incoming_announcements = client.get_announcements();
		for (auto incoming_announcement : incoming_announcements){
			if (incoming_announcement.second.name == std::string("you can stop now :)")){
				printf("%s, %d: stop announcement received\n", __func__, __LINE__);
				return;
			}
		}

		sleep_ms(100);
	}
}

enum class TestMode{
	C_API,
	CLIENT,
	SERVER,
};

void print_usage(std::string program_name){
	printf("usage: %s <option>\n", program_name.c_str());
	printf("  C API self test\n");
	printf("    %s\n", program_name.c_str());
	printf("  run cpp server with a specific broadcast interface\n");
	printf("    %s -s 192.168.1.2\n", program_name.c_str());
	printf("  test against a server by ip address\n");
	printf("    %s -c 192.168.1.2\n", program_name.c_str());
}

int main(int argc, char **argv){
	signal(SIGTERM, sigterm_handler);
	signal(SIGINT, sigterm_handler);

	TestMode mode = TestMode::C_API;

	std::string program_name = std::string(argv[0]);
	std::string server_ip;

	while(true){
		int opt = getopt(argc, argv, "s:c:");
		if (opt == -1){
			break;
		}
		switch(opt){
			case 's':{
				if (mode != TestMode::C_API){
					printf("2\n");
					print_usage(program_name);
					exit(1);
				}
				mode = TestMode::SERVER;
				server_ip = std::string(optarg);
				break;
			}
			case 'c':{
				if (mode != TestMode::C_API){
					printf("3\n");
					print_usage(program_name);
					exit(1);
				}
				mode = TestMode::CLIENT;
				server_ip = std::string(optarg);
				break;
			}
			default:{
				printf("1\n");
				print_usage(program_name);
				exit(1);
			}
		}
	}

	switch(mode){
		case TestMode::C_API:
			test_c_api();
			break;
		case TestMode::CLIENT:
			test_as_client(server_ip);
			break;
		case TestMode::SERVER:
			test_as_server(server_ip);
			break;
		default:
			printf("%s: unknown test mode %d\n", __func__, (int)mode);
			exit(1);
	}

	printf("%s: test ok\n", __func__);

	return 0;
}
