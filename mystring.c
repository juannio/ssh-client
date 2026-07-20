

#include "mystring.h"
#include <stdlib.h>

void my_strcpy(char *dest, const char *src) {
    while (*src) {
        *dest = *src;
        dest++;
        src++;
    }
    *dest = '\0';
}

size_t my_strlen(const char *s) {
    size_t len = 0;
    while (*(s + len) != 0) {
        len++;
    }
    return len;
}

size_t line_len(const char *s, size_t limit) {
    size_t len = 0;
    while (len < limit && *(s + len) != '\r' && *(s + len) != '\n' && *(s + len) != 0) {
        len++;
    }
    return len;
}

char *my_strdup(const char *s) {
    size_t len = my_strlen(s);
    char *newStr = malloc(len + 1);
    if (newStr == NULL) {
        return newStr;
    }
    my_strcpy(newStr, s);
    return newStr;
}