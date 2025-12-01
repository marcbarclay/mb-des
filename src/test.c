#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "des.h"
#include "des_nbs_test_vectors.h"
#include "util.h"


#define DES_TEST_FAIL    (-1)
#define DES_TEST_SUCCESS (0)


int run_des_enc_tests(const uint64_t test_vectors[][3],
                      const size_t test_vectors_len)
{
	int ret = DES_TEST_SUCCESS;
	size_t i;
	uint64_t key, plaintext_block, ciphertext_block = 0,
	         expected_ciphertext_block = 0;

	for (i = 0; i < test_vectors_len; ++i) {
		key = test_vectors[i][0];
		plaintext_block = test_vectors[i][1];
		expected_ciphertext_block = test_vectors[i][2];
		des(ENCRYPT, key, &ciphertext_block, plaintext_block);
		if (ciphertext_block != expected_ciphertext_block) {
			printf("---------------- Test %02lu ----------------\n", i);
			printf("key:                 0x%016lx\n", key);
			printf("plaintext block:     0x%016lx\n", plaintext_block);
			printf("expected ciphertext: 0x%016lx\n", expected_ciphertext_block);
			printf("actual ciphertext:   0x%016lx\n", ciphertext_block);
			ret = DES_TEST_FAIL;
		}
	}

	return ret;
}

int run_des_dec_tests(const uint64_t test_vectors[][3],
                      const size_t test_vectors_len)
{
	int ret = DES_TEST_SUCCESS;
	size_t i;
	uint64_t key, plaintext_block, ciphertext_block = 0,
	         expected_plaintext_block = 0;

	for (i = 0; i < test_vectors_len; ++i) {
		key = test_vectors[i][0];
		ciphertext_block = test_vectors[i][1];
		expected_plaintext_block = test_vectors[i][2];
		des(DECRYPT, key, &plaintext_block, ciphertext_block);
		if (plaintext_block != expected_plaintext_block) {
			printf("---------------- Test %02lu ----------------\n", i);
			printf("key:                0x%016lx\n", key);
			printf("ciphertext block:   0x%016lx\n", ciphertext_block);
			printf("expected plaintext: 0x%016lx\n", expected_plaintext_block);
			printf("actual plaintext:   0x%016lx\n", plaintext_block);
			ret = DES_TEST_FAIL;
		}
	}

	return ret;
}


int main(void)
{
	int ret = DES_FAILURE;

	ret = run_des_enc_tests(encrypt_ip_and_exp_tests,
	                        SIZEOF_ARR(encrypt_ip_and_exp_tests));
	ret = run_des_enc_tests(encrypt_pc1_pc2_tests,
	                        SIZEOF_ARR(encrypt_pc1_pc2_tests));
	ret = run_des_enc_tests(encrypt_permutation_tests,
	                        SIZEOF_ARR(encrypt_permutation_tests));
	ret = run_des_enc_tests(s_box_tests,
	                        SIZEOF_ARR(s_box_tests));

	ret = run_des_dec_tests(decrypt_ip_and_exp_tests,
	                        SIZEOF_ARR(decrypt_ip_and_exp_tests));
	ret = run_des_dec_tests(decrypt_pc1_pc2_tests,
	                        SIZEOF_ARR(decrypt_pc1_pc2_tests));

	return ret;
}

