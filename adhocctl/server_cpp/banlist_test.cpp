// SPDX-License-Identifier: GPL-3.0-only

#include "../../ext/json/json.hpp"

#include "banlist.h"

using namespace aemu_postoffice_adhocctl_server;

bool write_file(const std::string &path, const std::string &data){
	FILE *out_file = fopen(path.c_str(), "w");

	if (out_file == NULL){
		printf("%s: failed opening %s for writing\n", __func__, path.c_str());
		exit(1);
		return false;
	}

	int write_result = fwrite(data.data(), data.size(), 1, out_file);

	fclose(out_file);
	if (write_result != 1){
		printf("%s: failed writing to %s\n", __func__, path.c_str());
		exit(1);
		return false;
	}

	return true;
}

int main(){
	// test list loading
	nlohmann::json test_json;
	struct banlist loaded_list;
	write_file("test_banlist.json", test_json.dump());
	bool load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != false){
		printf("%s, %d: invalid banlist loaded as valid\n", __func__, __LINE__);
		exit(1);
	}

	test_json["chat_mute"] = nlohmann::json::array();
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != false){
		printf("%s, %d: invalid banlist loaded as valid\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/33");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != false){
		printf("%s, %d: invalid banlist loaded as valid\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("2a00:1450:4001:c17::/129");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != false){
		printf("%s, %d: invalid banlist loaded as valid\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("potato");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != false){
		printf("%s, %d: invalid banlist loaded as valid\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}

	// test list comparing
	struct banlist loaded_list_2 = loaded_list;
	if (!banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: same list checked as different list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:131.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("130.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:129.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("128.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}
	if (banlist_same(loaded_list, loaded_list_2)){
		printf("%s, %d: different list checked as same list\n", __func__, __LINE__);
		exit(1);
	}

	// test rule matching
	test_json["ban"] = nlohmann::json::array();
	test_json["ban"].push_back("127.0.0.0/24");
	test_json["ban"].push_back("::ffff:128.0.0.0/120");
	test_json["ban"].push_back("129.0.0.1");
	test_json["ban"].push_back("::ffff:130.0.0.1");
	test_json["ban"].push_back("131.0.0.0/25");
	write_file("test_banlist.json", test_json.dump());
	load_status = parse_banlist_from_json("test_banlist.json", loaded_list);
	if (load_status != true){
		printf("%s, %d: valid banlist loaded as invalid\n", __func__, __LINE__);
		exit(1);
	}

	struct banlist_ip_addr_or_network ip;
	ip.from_string("127.0.0.1");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("128.0.0.1");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("127.0.0.255");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("128.0.0.255");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("129.0.0.1");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("130.0.0.1");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("131.0.0.127");
	if (!loaded_list.ban.is_banned(ip)){
		printf("%s, %d: banned ip is not resolved as banned\n", __func__, __LINE__);
		exit(1);
	}

	ip.from_string("129.0.0.2");
	if (loaded_list.ban.is_banned(ip)){
		printf("%s, %d: non banned ip is resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("130.0.0.2");
	if (loaded_list.ban.is_banned(ip)){
		printf("%s, %d: non banned ip is resolved as banned\n", __func__, __LINE__);
		exit(1);
	}
	ip.from_string("131.0.0.128");
	if (loaded_list.ban.is_banned(ip)){
		printf("%s, %d: non banned ip is resolved as banned\n", __func__, __LINE__);
		exit(1);
	}

	printf("%s: test okay\n", __func__);

	return 0;
}
