#include <getopt.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "des.h"


#define die(retcode, ...) do { \
	fprintf(stderr, __VA_ARGS__); \
	exit(retcode); \
} while (0);


char *usage_msg = "Usage:\n"
                  "des [-e] [-d] -k KEY_HEX -i INPUT_BLOCK_HEX\n"
                  "\n"
                  "ex. des -d -k 0x0000000000000000 -i 0x89b07b35a1b3f47e\n";


static int hexstr2u64(char *str, uint64_t *val)
{
	char c;
	size_t i, str_len;
	str_len = strlen(str);

	if (str == NULL || val == NULL) {
		die(-1, "error: passed NULL pointer as hex string\n");
	}

	if (str_len == 18) {
		if (str[1] == 'x' || str[1] == 'X') {
			str = &str[2];
		} else {
			die(-2, "invalid hex string '%s': wrong length\n", str);
		}
	} else if (str_len != 16) {
		die(-3, "invalid hex string '%s': wrong length\n", str);
	}

	*val = 0;
	for (i = 0; i < 16; ++i) {
		c = str[i];

		if ('0' <= c && c <= '9') {
			*val |= (((uint64_t)(c - '0') << 60) >> (4 * i));
		} else if ('A' <= c && c <= 'F') {
			*val |= (((uint64_t)(c - 'A' + 10) << 60) >> (4 * i));
		} else if ('a' <= c && c <= 'f') {
			*val |= (((uint64_t)(c - 'a' + 10) << 60) >> (4 * i));
		} else {
			die(-4, "invalid hex string '%s': invalid character "
			        "'%c' encountered\n", str, c);
		}
	}

	return 0;
}

int main(int argc, char *argv[])
{
	int ret, c;
	uint8_t required = 0;
	uint64_t key, input_block, output_block;

	enum operation mode = ENCRYPT;

	if (argc != 5 && argc != 6) {
		die(-1, "%s", usage_msg);
	}

	// process arguments
	while ((c = getopt(argc, argv, "dehk:i:")) != -1) {
		switch (c) {
		case 'd': mode = DECRYPT; break;
		case 'e': // ENCRYPT is already default
		case 'h': die(0, "%s", usage_msg);
		case 'k':
			  ++required;
			  ret = hexstr2u64(optarg, &key);
			  if (ret != 0) return -2;
			  break;
		case 'i':
			  ++required;
			  ret = hexstr2u64(optarg, &input_block);
			  if (ret != 0) return -3;
			  break;
		default:
			  die(-4, "Incorrect argument encountered '%c'\n%s",
			      c, usage_msg);
		}
	}

	if (required != 2) {
		die(-5, "Missing required argument -k or -i\n%s", usage_msg);
	}

	if (mode == ENCRYPT) {
		printf("plaintext block:  0x%016lx\n", input_block);
	} else {
		printf("ciphertext block: 0x%016lx\n", input_block);
	}

	printf("key:              0x%016lx\n", key);
	des(mode, key, &output_block, input_block);

	printf("------------------------------------\n");
	if (mode == ENCRYPT) {
		printf("ciphertext:       0x%016lx\n", output_block);
	} else {
		printf("plaintext:        0x%016lx\n", output_block);
	}

	return 0;
}

