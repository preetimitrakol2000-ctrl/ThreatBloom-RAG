#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define FILTER_SIZE 1024

typedef struct {
    unsigned char bits[FILTER_SIZE / 8];
} BloomFilter;

unsigned int fnv1a_hash(const char* str) {
    unsigned int hash = 2166136261u;
    while (*str) {
        hash ^= (unsigned char)*str++;
        hash *= 16777619u;
    }
    return hash % FILTER_SIZE;
}

unsigned int djb2_hash(const char* str) {
    unsigned long hash = 5381;
    int c;
    while ((c = *str++)) hash = ((hash << 5) + hash) + c;
    return hash % FILTER_SIZE;
}

#ifdef _WIN32
    __declspec(dllexport) BloomFilter* init_bloom();
    __declspec(dllexport) void register_threat_signature(BloomFilter* filter, const char* signature);
    __declspec(dllexport) bool assess_threat_presence(BloomFilter* filter, const char* probe);
    __declspec(dllexport) void destroy_bloom(BloomFilter* filter);
#endif

BloomFilter* init_bloom() {
    BloomFilter* filter = (BloomFilter*)malloc(sizeof(BloomFilter));
    memset(filter->bits, 0, sizeof(filter->bits));
    return filter;
}

void register_threat_signature(BloomFilter* filter, const char* signature) {
    unsigned int h1 = fnv1a_hash(signature);
    unsigned int h2 = djb2_hash(signature);
    
    filter->bits[h1 / 8] |= (1 << (h1 % 8));
    filter->bits[h2 / 8] |= (1 << (h2 % 8));
}

bool assess_threat_presence(BloomFilter* filter, const char* probe) {
    unsigned int h1 = fnv1a_hash(probe);
    unsigned int h2 = djb2_hash(probe);
    
    bool b1 = filter->bits[h1 / 8] & (1 << (h1 % 8));
    bool b2 = filter->bits[h2 / 8] & (1 << (h2 % 8));
    return b1 && b2; // Returns true if it might be present, false if definitely clean
}

void destroy_bloom(BloomFilter* filter) { free(filter); }
