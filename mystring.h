#ifndef MYSTRING_H
#define MYSTRING_H

#include <stdbool.h>
#include <stddef.h>

void my_strcpy(char *dest, const char *src);
size_t my_strlen(const char *s);
size_t line_len(const char *s, size_t limit);
char *my_strdup(const char *s);

#endif