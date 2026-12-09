// SPDX-License-Identifier: GPL-3.0-only

#include <stdlib.h>

#include "../client/log_impl.h"
#include "yakumo_discovery_client_mem.h"

struct yakumo_discovery_client *allocate_yakumo_discovery_client(){
	struct yakumo_discovery_client *ret = (struct yakumo_discovery_client *)malloc(sizeof(struct yakumo_discovery_client));
	if (ret == NULL){
		LOG("%s: failed allocating memory for new client, out of memory\n", __func__);
		exit(1);
	}
	return ret;
}

void free_yakumo_discovery_client(struct yakumo_discovery_client *client){
	free(client);
}
