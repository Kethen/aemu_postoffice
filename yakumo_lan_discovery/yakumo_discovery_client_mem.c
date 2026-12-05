// SPDX-License-Identifier: GPL-3.0-only

#include "yakumo_discovery_client_mem.h"

#define NUM_SLOTS 32

const int num_slots = NUM_SLOTS;
struct yakumo_discovery_client _slots[NUM_SLOTS] = {0};
struct yakumo_discovery_client *const slots = _slots;
