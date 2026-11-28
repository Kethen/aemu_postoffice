// SPDX-License-Identifier: GPL-3.0-only
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// mingw-w64 only on windows, not available in msvc
#include <libgen.h>
#include <unistd.h>

#include <chrono>
#include <thread>
#include <mutex>
#include <vector>

#ifdef __unix__
#include <signal.h>
#include <sys/resource.h>
#include <sys/errno.h>
#endif

#include "server.h"
#include "log.h"
#include "../adhocctl/server_cpp/server.h"
#include "http_status_server.h"
#include "common.h"

#ifdef __unix__
// for naming threads
#include <pthread.h>
#endif

bool should_stop = false;

#ifdef __unix__
void handle_sigterm(int signum){
	aemu_postoffice_server::LOG("%s: terminating\n", __func__);
	should_stop = true;
}
#endif

static const std::string config_path("./config.json");
static const std::string game_db_path("./game_db.json");
static const std::string banlist_path("./banlist.json");
static const std::string social_filter_path("./social_filter.json");

int main(int argc, char **argv){
	#ifdef __unix__
	signal(SIGTERM, handle_sigterm);
	signal(SIGINT, handle_sigterm);
	#endif

	char exe_path[1024] = {0};
	strcpy(exe_path, argv[0]);
	dirname(exe_path);
	chdir(exe_path);

	struct aemu_postoffice_server::config config;
	struct aemu_postoffice_adhocctl_server::game_db game_db;
	struct aemu_postoffice_adhocctl_server::banlist banlist;
	struct aemu_postoffice_adhocctl_server::social_filter social_filter;

	auto parse_config = [&config] () -> bool {
		std::unordered_set<std::string> defaulted_keys;
		std::unordered_set<std::string> forced_keys;
		bool config_parse_result = aemu_postoffice_server::parse_config_from_json(config_path, config, defaulted_keys, forced_keys);
		if (!config_parse_result){
			aemu_postoffice_server::LOG("%s: config parse failed\n", __func__);
			return false;
		}
		return true;
	};

	auto parse_game_db = [&game_db] () -> bool {
		bool game_db_parse_result = aemu_postoffice_adhocctl_server::parse_game_db_from_json(game_db_path, game_db);
		if (!game_db_parse_result){
			aemu_postoffice_server::LOG("%s: game db parsing failed!\n", __func__);
			return false;
		}
		return true;
	};

	auto parse_banlist = [&banlist] () -> bool {
		bool banlist_parse_result = aemu_postoffice_adhocctl_server::parse_banlist_from_json(banlist_path, banlist);
		if (!banlist_parse_result){
			aemu_postoffice_server::LOG("%s: banlist parsing failed\n", __func__);
			return false;
		}
		return true;
	};

	auto parse_social_filter = [&social_filter] () -> bool {
		bool social_filter_parse_result = aemu_postoffice_adhocctl_server::parse_social_filter_from_json(social_filter_path, social_filter);
		if (!social_filter_parse_result){
			aemu_postoffice_server::LOG("%s: social filter parsing failed\n", __func__);
			return false;
		}
		return true;
	};

	if (!parse_config() || !parse_game_db() || !parse_banlist() || !parse_social_filter()){
		aemu_postoffice_server::LOG("%s: please fix configuration issues\n", __func__);
		exit(1);
	}

	#ifdef __unix__
	static const int buffer_fds = 100;
	static const int http_fds = 1000;
	int file_limit = config.max_num_sessions + config.adhocctl_max_num_sessions + buffer_fds + http_fds;
	struct rlimit num_file_limit = {
		(rlim_t)file_limit,
		(rlim_t)file_limit
	};
	int set_limit_status = setrlimit(RLIMIT_NOFILE, &num_file_limit);
	if (set_limit_status == -1){
		aemu_postoffice_server::LOG("%s: failed changing number of opened files (including sockets) limit, 0x%x\n", __func__, errno);
	}
	#endif

	std::vector<std::thread> threads;

	aemu_postoffice_server::Server server(config);
	std::mutex relay_mutex;
	aemu_postoffice_adhocctl_server::Server *adhocctl_server = NULL;
	std::mutex adhocctl_mutex;
	aemu_postoffice_server::HttpStatusServer *http_status_server = NULL;
	std::mutex http_status_server_mutex;

	threads.emplace_back([&config, &server, &relay_mutex, &http_status_server, &http_status_server_mutex] {
		aemu_postoffice_server::set_thread_name("relay main");

		auto last_http_publish = std::chrono::high_resolution_clock::now();
		auto publish_to_http = [&http_status_server, &http_status_server_mutex, &server, &last_http_publish] () {
			if (http_status_server == NULL){
				return;
			}
			auto now = std::chrono::high_resolution_clock::now();
			if ((now - last_http_publish) / std::chrono::seconds(1) >= 5){
				const std::lock_guard<std::mutex> guard(http_status_server_mutex);
				last_http_publish = now;
				http_status_server->update_relay_snapshot(server.get_snapshot());
			}
		};
		while(!should_stop){
			auto begin = std::chrono::high_resolution_clock::now();
			relay_mutex.lock();
			aemu_postoffice_server::ServerPumpStatus pump_status = server.pump();
			relay_mutex.unlock();
			uint64_t interval_ms = config.target_tick_interval_ms;
			if (pump_status == aemu_postoffice_server::ServerPumpStatus::IDLE){
				interval_ms = config.target_tick_interval_idle_ms;
				publish_to_http();
			} else if (pump_status == aemu_postoffice_server::ServerPumpStatus::LISTEN_SOCK_DEAD){
				should_stop = true;
				break;
			} else if (pump_status == aemu_postoffice_server::ServerPumpStatus::SUCCESS) {
				publish_to_http();
			}
			auto timespent = std::chrono::high_resolution_clock::now() - begin;
			int64_t wait_ms = interval_ms - timespent / std::chrono::milliseconds(1);
			if (wait_ms > 0){
				std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
			}
		}
	});

	if (config.enable_adhocctl){
		adhocctl_server = new aemu_postoffice_adhocctl_server::Server(config, game_db, banlist, social_filter);
		http_status_server = new aemu_postoffice_server::HttpStatusServer(config, game_db);

		threads.emplace_back([&config, &adhocctl_server, &relay_mutex, &server, &adhocctl_mutex, &http_status_server, &http_status_server_mutex] {
			aemu_postoffice_server::set_thread_name("adhocctl main");

			auto last_http_publish = std::chrono::high_resolution_clock::now();
			auto last_relay_sync = std::chrono::high_resolution_clock::now();
			auto publish_snapshot = [&adhocctl_server, &server, &relay_mutex, &http_status_server, &http_status_server_mutex, &last_http_publish, &last_relay_sync] () {
				auto now = std::chrono::high_resolution_clock::now();
				bool need_relay_sync = false;
				bool need_http_publish = false;
				if ((now - last_relay_sync) / std::chrono::milliseconds(1) >= 100){
					need_relay_sync = true;
					last_relay_sync = now;
				}
				if (http_status_server != NULL && (now - last_http_publish) / std::chrono::seconds(1) >= 5){
					need_http_publish = true;
					last_http_publish = now;
				}
				if (!need_relay_sync && !need_http_publish){
					return;
				}
				auto snapshot = adhocctl_server->get_snapshot();
				if (need_http_publish){
					const std::lock_guard<std::mutex> guard(http_status_server_mutex);
					http_status_server->update_adhocctl_snapshot(snapshot);
				}
				if (need_relay_sync){
					const std::lock_guard<std::mutex> guard(relay_mutex);
					server.update_adhocctl_data(snapshot);
				}
			};
			while(!should_stop){
				auto begin = std::chrono::high_resolution_clock::now();

				adhocctl_mutex.lock();
				aemu_postoffice_adhocctl_server::ServerPumpStatus pump_status = adhocctl_server->pump();
				adhocctl_mutex.unlock();
				uint64_t interval_ms = config.adhocctl_target_tick_interval_ms;
				if (pump_status == aemu_postoffice_adhocctl_server::ServerPumpStatus::IDLE){
					interval_ms = config.adhocctl_target_tick_interval_idle_ms;
					publish_snapshot();
				} else if (pump_status == aemu_postoffice_adhocctl_server::ServerPumpStatus::ERROR){
					should_stop = true;
					break;
				} else if (pump_status == aemu_postoffice_adhocctl_server::ServerPumpStatus::SUCCESS){
					publish_snapshot();
				}
				auto timespent = std::chrono::high_resolution_clock::now() - begin;
				int64_t wait_ms = interval_ms - timespent / std::chrono::milliseconds(1);
				if (wait_ms > 0){
					std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
				}
			}
		});

		threads.emplace_back([&http_status_server, &http_status_server_mutex] {
			aemu_postoffice_server::set_thread_name("status watchdog");

			while(!should_stop){
				{
					const std::lock_guard<std::mutex> guard(http_status_server_mutex);
					if (!http_status_server->is_server_running()){
						should_stop = true;
						break;
					}
				}
				std::this_thread::sleep_for(std::chrono::milliseconds(250));
			}
		});
	}

	threads.emplace_back([&server, &relay_mutex, &adhocctl_server, &adhocctl_mutex, &http_status_server, &http_status_server_mutex, &config, &game_db, &banlist, &social_filter] () {
		aemu_postoffice_server::set_thread_name("config reload");

		auto last_parse = std::chrono::high_resolution_clock::now();
		while(!should_stop){
			auto now = std::chrono::high_resolution_clock::now();
			if ((now - last_parse) / std::chrono::seconds(1) < 5){
				std::this_thread::sleep_for(std::chrono::milliseconds(250));
				continue;
			}

			std::unordered_set<std::string> defaulted_keys;
			std::unordered_set<std::string> forced_keys;
			struct aemu_postoffice_server::config new_config;
			bool config_parse_result = aemu_postoffice_server::parse_config_from_json(config_path, new_config, defaulted_keys, forced_keys);
			bool config_changed = false;
			if (config_parse_result){
				config_changed = aemu_postoffice_server::merge_config(config, new_config);
			}

			struct aemu_postoffice_adhocctl_server::game_db new_game_db;
			bool game_db_parse_result = aemu_postoffice_adhocctl_server::parse_game_db_from_json(game_db_path, new_game_db);
			bool game_db_changed = false;
			if (game_db_parse_result){
				game_db_changed = !game_db_same(game_db, new_game_db);
			}

			struct aemu_postoffice_adhocctl_server::banlist new_banlist;
			bool banlist_changed = false;
			bool banlist_parse_result = aemu_postoffice_adhocctl_server::parse_banlist_from_json(banlist_path, new_banlist);
			if (game_db_parse_result){
				banlist_changed = !banlist_same(banlist, new_banlist);
			}

			struct aemu_postoffice_adhocctl_server::social_filter new_social_filter;
			bool social_filter_changed = false;
			bool social_filter_parse_result = aemu_postoffice_adhocctl_server::parse_social_filter_from_json(social_filter_path, new_social_filter);
			if (social_filter_parse_result){
				social_filter_changed = !social_filter_same(social_filter, new_social_filter);
			}

			last_parse = now;

			if (config_changed){
				aemu_postoffice_server::LOG_TS("config change detected\n");
				relay_mutex.lock();
				server.set_config(config);
				relay_mutex.unlock();
				if (adhocctl_server != NULL){
					const std::lock_guard<std::mutex> guard(adhocctl_mutex);
					adhocctl_server->set_config(config);
				}
				if (http_status_server != NULL){
					const std::lock_guard<std::mutex> guard(http_status_server_mutex);
					http_status_server->set_config(config);
				}
			}

			if (game_db_changed){
				aemu_postoffice_server::LOG_TS("game_db change detected\n");
				game_db = new_game_db;
				if (adhocctl_server != NULL){
					const std::lock_guard<std::mutex> guard(adhocctl_mutex);
					adhocctl_server->set_game_db(game_db);
				}
				if (http_status_server != NULL){
					const std::lock_guard<std::mutex> guard(http_status_server_mutex);
					http_status_server->set_game_db(game_db);
				}
			}

			if (banlist_changed){
				aemu_postoffice_server::LOG_TS("banlist change detected\n");
				banlist = new_banlist;
				if (adhocctl_server != NULL){
					const std::lock_guard<std::mutex> guard(adhocctl_mutex);
					adhocctl_server->set_banlist(banlist);
				}
			}

			if (social_filter_changed){
				aemu_postoffice_server::LOG_TS("social filter change detected\n");
				social_filter = new_social_filter;
				if (adhocctl_server != NULL){
					const std::lock_guard<std::mutex> guard(adhocctl_mutex);
					adhocctl_server->set_social_filter(social_filter);
				}
			}

			std::this_thread::sleep_for(std::chrono::milliseconds(250));
		}
	});

	for (auto &thread : threads){
		thread.join();
	}
	if (adhocctl_server != NULL){
		delete(adhocctl_server);
	}
	if (http_status_server != NULL){
		delete(http_status_server);
	}

	aemu_postoffice_server::LOG("%s: server stopped\n", __func__);

	return 0;
}
