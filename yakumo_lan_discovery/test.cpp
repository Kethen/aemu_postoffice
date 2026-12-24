#include "yakumo_discovery_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <vector>
#include <string>
#include <thread>
#include <chrono>
#include <map>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))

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

void sleep_ms(uint64_t ms){
	std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void test_c_api(){
	uint32_t addresses[256];
	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses, ARRAY_SIZE(addresses));
	if (num_addresses <= 0){
		printf("%s, %d: address fetch failed\n", __func__, __LINE__);
		exit(1);
	}

	std::vector<uint32_t> private_addresses;
	for (int i = 0;i < num_addresses;i++){
		if (private_addresses.size() == 20){
			break;
		}
		if (yakumo_discovery_client_addr_is_local(addresses[i])){
			private_addresses.push_back(addresses[i]);
			printf("%s: running testing on %s\n", __func__, get_address_string(addresses[i]).c_str());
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

int main(){
	test_c_api();

	printf("%s: test ok\n", __func__);

	return 0;
}
