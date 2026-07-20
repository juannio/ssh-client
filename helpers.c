#include "helpers.h"
#include <stdio.h> // printf()

void print_hex(const unsigned char *buffer, uint32_t buffer_size) {
    for (uint32_t i = 0; i < buffer_size; i++) {
        printf("%02X ", *(buffer + i));
    }
    printf("\n");
}