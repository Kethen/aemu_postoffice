// SPDX-License-Identifier: GPL-3.0-only
#include "common.h"
#include "log.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__)
#include <pthread.h>
#endif

#if defined(__FreeBSD__)
#include <pthread_np.h>
#endif

#include <string>

namespace aemu_postoffice_server {

std::string mac_bytes_to_mac_string(std::string mac){
	char buf[128] = {0};
	snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", (uint8_t)mac.data()[0], (uint8_t)mac.data()[1], (uint8_t)mac.data()[2], (uint8_t)mac.data()[3], (uint8_t)mac.data()[4], (uint8_t)mac.data()[5]);
	return std::string(buf);
}

void set_thread_name(std::string name){
	#if defined(__linux__) || defined(__FreeBSD__)
	pthread_t tid = pthread_self();
	pthread_setname_np(tid, name.c_str());
	#elif defined(__APPLE__)
	pthread_setname_np(name.c_str());
	#else
	// hm, what do
	#endif
}

Buffer::Buffer(int size){
	buf = (char *)malloc(size);
	if (buf == NULL){
		LOG("%s: out of memory!\n", __func__);
		exit(1);
	}
	this->size = size;
}

Buffer::~Buffer(){
	free(buf);
}

int Buffer::get_size(){
	return size;
}

char *Buffer::get_buf(){
	return buf;
}

}
