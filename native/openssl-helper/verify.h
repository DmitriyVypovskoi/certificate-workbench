#ifndef WORKBENCH_VERIFY_H
#define WORKBENCH_VERIFY_H
#include <stdint.h>
int send_frame(unsigned char type, const void *data, uint32_t size);
int message(unsigned char type, const char *s);
int verify_selected(const unsigned char *input, uint32_t size);
#endif
