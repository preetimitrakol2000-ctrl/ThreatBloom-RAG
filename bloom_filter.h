#ifndef BLOOM_FILTER_H
#define BLOOM_FILTER_H
#include <stdbool.h>

typedef struct BloomFilter BloomFilter;
BloomFilter* init_bloom();
void register_threat_signature(BloomFilter* filter, const char* signature);
bool assess_threat_presence(BloomFilter* filter, const char* probe);
void destroy_bloom(BloomFilter* filter);

#endif
