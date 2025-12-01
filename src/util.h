#ifndef _UTIL_H_
#define _UTIL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>


#ifdef _DEBUG_VERBOSE

#define DEBUGLOG(...) printf(__VA_ARGS__)
#define DEBUGLOGBIN(val, ...) do { \
        printf(__VA_ARGS__);           \
        fbindump_u64(stdout, val, true);  \
} while (0)

#define DEBUGLOGHEX(val, len, ...) do { \
        printf(__VA_ARGS__);           \
        fhexdump(stdout, val, len, true);  \
} while (0)

#else

#define DEBUGLOG(...)
#define DEBUGLOGBIN(...)
#define DEBUGLOGHEX(...)

#endif // _DEBUG_VERBOSE

#define SIZEOF_ARR(arr) (sizeof(arr) / sizeof(arr[0]))


// print 64-bit values in binary (every 8-bits space delimited)
void fbindump_u64(FILE *fp, uint64_t in_dword, bool add_newline)
{
	size_t i;
	char byte_binary_out[72];
	byte_binary_out[71] = '\0';

	for (i = 0; i < 72; ++i) {
		if (((i + 1) % 9 == 0) && i != 0) {
			byte_binary_out[i] = ' ';
			continue;
		}

		if (in_dword & 0x8000000000000000) {  // if MSB == 1
			byte_binary_out[i] = '1';
		} else {
			byte_binary_out[i] = '0'; // else MSB == 0
		}

		in_dword <<= 1;
	}

	fprintf(fp, "%s", byte_binary_out);

	if (add_newline)
		putchar('\n');
}

void fhexdump(FILE *fp, uint8_t *input, size_t input_len, bool add_newline)
{
	size_t i;

	for (i = 0; i < input_len; ++i) {
		// can optimize with buffering, but not necessary here
		fprintf(fp, "%02x ", input[i]);
	}

	if (add_newline)
		putchar('\n');
}

#endif // _UTIL_H_

