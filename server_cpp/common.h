// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdio.h>

#include <string>
#include <stdexcept>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))
#define STR(s) #s

#define PANIC(...) { \
	char _panic_msg[256] = {0}; \
	snprintf(_panic_msg, sizeof(_panic_msg), __VA_ARGS__); \
	char _panic_exception[256] = {0}; \
	snprintf(_panic_exception, sizeof(_panic_exception), "%s %s:%d: %s", __func__, __FILE__, __LINE__, _panic_msg); \
	throw std::runtime_error(_panic_exception); \
}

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
