// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <string>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))
#define STR(s) #s

namespace aemu_postoffice_server {

class Buffer{
	public:
		Buffer(int size);
		~Buffer();
		int get_size();
		char *get_buf();

	private:
		char *buf;
		int size;
};

std::string mac_bytes_to_mac_string(std::string mac);
void set_thread_name(std::string name);

}
