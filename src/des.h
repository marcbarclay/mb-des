#ifndef _DES_H_
#define _DES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _DEBUG_VERBOSE
#include "util.h"
#endif // _DEBUG_VERBOSE


#define DES_SUCCESS    (0)
#define DES_FAILURE    (-1)

#define DES_KEY_LEN    (8)  // in bytes (64-bit)
#define DES_BLOCK_SIZE (8)  // in bytes (64-bit)

// shlmask_u64: mask a value by masksize number of left-aligned bits
#define leftmask_u64(val, masksize) \
        (val & 0xffffffffffffffff << (64 - masksize))

// left_rotate_u64: rotate a given left-aligned range of bits within a uint64_t
// _should_ be a left-rotate (TODO verify book didn't assume left LSB, right MSB)
#define \
left_rotate_u64(val, bitsize, rot) \
        ((leftmask_u64(val, bitsize) << rot) \
        | leftmask_u64((val >> (bitsize - rot)), bitsize))


enum operation {ENCRYPT = 0, DECRYPT};


/*
// TODO implement
bool is_weak_key(uint64_t key)
{
	return false;
}
*/

/**
 * permute(): // TODO describe
 *        Note: each byte of perm_table stores the bit permutation (i.e. value
 *        is bit source position, index is bit destination position)
 *        Note: data_len is number of bits used in data (multiple of 8 from 8
 *        to 64, 0 == 64)
 */
static uint64_t permute(uint64_t data, uint8_t *perm_table, size_t perm_table_len)
{
	size_t i;
	uint8_t bit_src_pos, bit_dest_pos;
	uint64_t permuted_block = 0;

	for (i = 0; i < perm_table_len; ++i) { // for each bit in the block
		// Note: DES standard indexes from 1; here we index from 0
		bit_src_pos = perm_table[i] - 1;
		bit_dest_pos = i; 

		permuted_block |= ((data << bit_src_pos) & 0x8000000000000000)
		                  >> bit_dest_pos;
	}

	return permuted_block;
}

/**
 * generate_subkeys(): // TODO describe
 * Key parity is not checked; the bits are simply discarded.
 * Note: subkeys assumed to be array holding 16 48-bit subkeys (16 bits unused)
 */
static void generate_subkeys(uint64_t key, uint64_t *subkeys, enum operation op)
{
	size_t i;
	uint8_t subkey_rot;
	uint64_t pc1_key = 0, left_half = 0, right_half = 0, both_halves = 0,
	         subkey = 0;

	// Permuted Choice 1: select/permute 56 key bits of key prior
	uint8_t pc1[56] = {
		57, 49, 41, 33, 25, 17, 9, 1,
		58, 50, 42, 34, 26, 18, 10, 2,
		59, 51, 43, 35, 27, 19, 11, 3,
		60, 52, 44, 36, 63, 55, 47, 39,
		31, 23, 15, 7, 62, 54, 46, 38,
		30, 22, 14, 6, 61, 53, 45, 37,
		29, 21, 13, 5, 28, 20, 12, 4
	};

	// Permuted Choice 1: select/permute 48 key bits to form subkey
	uint8_t pc2[48] = {
		14, 17, 11, 24, 1, 5, 3, 28,
		15, 6, 21, 10, 23, 19, 12, 4,
		26, 8, 16, 7, 27, 20, 13, 2,
		41, 52, 31, 37, 47, 55, 30, 40,
		51, 45, 33, 48, 44, 49, 39, 56,
		34, 53, 46, 42, 50, 36, 29, 32
	};

	uint8_t subkey_round_rotation[16] = {
	    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1
	};

	pc1_key = permute(key, pc1, sizeof(pc1));

	// get 28-bit halves of 56-bit permuted key
	left_half  =  pc1_key & 0xfffffff000000000;
	right_half = (pc1_key & 0x0000000fffffff00) << 28;

	for (i = 0; i < 16; ++i) {
		subkey_rot = subkey_round_rotation[i];

		left_half = left_rotate_u64(left_half, 28, subkey_rot);
		right_half = left_rotate_u64(right_half, 28, subkey_rot);
		both_halves = left_half | (right_half >> 28);

		// do PC-2
		subkey = permute(both_halves, pc2, sizeof(pc2));

		if (op == ENCRYPT) {
			subkeys[i] = subkey;
		} else {
			subkeys[16 - 1 - i] = subkey;
		}
	}
}

/**
 * initial_permutation(): // TODO describe
 * Note: assumes plaintext block is 64-bit (8 bytes)
 */
static uint64_t initial_permutation(uint64_t block)
{
	uint8_t initial_permutation_table[64] = {
		58, 50, 42, 34, 26, 18, 10, 2,
		60, 52, 44, 36, 28, 20, 12, 4,
		62, 54, 46, 38, 30, 22, 14, 6,
		64, 56, 48, 40, 32, 24, 16, 8,
		57, 49, 41, 33, 25, 17, 9, 1,
		59, 51, 43, 35, 27, 19, 11, 3,
		61, 53, 45, 37, 29, 21, 13, 5,
		63, 55, 47, 39, 31, 23, 15, 7
	};

	return permute(block, initial_permutation_table,
	               sizeof(initial_permutation_table));
}

/**
 * final_permutation(): // TODO describe
 * Note: assumes plaintext block is 64-bit (8 bytes)
 */
static uint64_t final_permutation(uint64_t block)
{
	uint8_t final_permutation_table[64] = {
		40, 8, 48, 16, 56, 24, 64, 32,
		39, 7, 47, 15, 55, 23, 63, 31,
		38, 6, 46, 14, 54, 22, 62, 30,
		37, 5, 45, 13, 53, 21, 61, 29,
		36, 4, 44, 12, 52, 20, 60, 28,
		35, 3, 43, 11, 51, 19, 59, 27,
		34, 2, 42, 10, 50, 18, 58, 26,
		33, 1, 41, 9, 49, 17, 57, 25
	};

	return permute(block, final_permutation_table,
	               sizeof(final_permutation_table));
}

static uint64_t sbox(uint64_t exp_half)
{
	size_t i;
	uint64_t sub_half = 0, window = 0, sbox_index = 0;

	uint8_t sbox1[64] = {
		14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
		0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
		4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
		15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13
	};
	uint8_t sbox2[64] = {
		15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
		3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
		0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
		13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9
	};
	uint8_t sbox3[64] = {
		10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
		13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
		13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
		1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12
	};
	uint8_t sbox4[64] = {
		7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
		13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
		10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
		3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14
	};
	uint8_t sbox5[64] = {
		2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
		14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
		4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
		11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3
	};
	uint8_t sbox6[64] = {
		12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
		10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
		9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
		4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13
	};
	uint8_t sbox7[64] = {
		4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
		13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
		1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
		6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12
	};
	uint8_t sbox8[64] = {
		13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
		1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
		7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
		2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
	};
	uint8_t *sboxes[8] = {sbox1, sbox2, sbox3, sbox4, sbox5, sbox6, sbox7, sbox8};

	for (i = 0; i < 8; ++i) {
		window = (exp_half & (0xfc00000000000000 >> (i * 6)))
		         >> (64 - ((i + 1) * 6));

		sbox_index = ((0x3f & (0x20 & window)))       // MSB (row)
		                    | ((0x01 & window) << 4)  // LSB (row)
		                    | ((0x1e & window) >> 1); // column (4 bits)

		// vvv- weird S-Box indexing with sboxes[num][calculation]
		sub_half |= (uint64_t)sboxes[i][sbox_index]
		            << (64 - ((i + 1) * 4));
	}

	return sub_half;
}

static uint64_t f_function(uint64_t right_half, uint64_t subkey)
{
	uint64_t right_half_expanded = 0, pre_substitution = 0,
	         post_substitution = 0;

	uint8_t expansion_table[48] = {
		32, 1, 2, 3, 4, 5, 4, 5,
		6, 7, 8, 9, 8, 9, 10, 11,
		12, 13, 12, 13, 14, 15, 16, 17,
		16, 17, 18, 19, 20, 21, 20, 21,
		22, 23, 24, 25, 24, 25, 26, 27,
		28, 29, 28, 29, 30, 31, 32, 1
	};

	uint8_t p_perm_table[32] = {
		16, 7, 20, 21, 29, 12, 28, 17,
		1, 15, 23, 26, 5, 18, 31, 10,
		2, 8, 24, 14, 32, 27, 3, 9,
		19, 13, 30, 6, 22, 11, 4, 25
	};

	right_half_expanded = permute(right_half, expansion_table,
	                              sizeof(expansion_table));

	pre_substitution = right_half_expanded ^ subkey;
	post_substitution = sbox(pre_substitution);

	// do P-permutation
	return permute(post_substitution, p_perm_table, sizeof(p_perm_table));
}

/**
 * des(): // TODO describe
 * param op     DES operation to do: ENCRYPT or DECRYPT
 * param key    DES key used to encrypt/decrypt des_in
 * param des_in Input to DES function (plaintext if op == ENCRYPT, ciphertext
 *              if op == DECRYPT)
 * param des_out Output parameter for DES-encrypted plaintext (ciphertext if
 *              op == ENCRYPT, plaintext if op == DECRYPT)
 * Note: Ciphertext, plaintext, and key are all 64-bit (8 bytes)
 */
void des(enum operation op, uint64_t key, uint64_t *des_out,
         uint64_t des_in)
{
	size_t i;
	uint64_t left_half, right_half, old_right_half, f_func_result,
	         perm_block;
	uint64_t subkeys[16]; // only 48 out of 64 bits used for each subkey
	
#ifdef _DEBUG_VERBOSE
	if (op == ENCRYPT) {
		DEBUGLOG("mode == ENCRYPT\n");
	} else {
		DEBUGLOG("mode == DECRYPT\n");
	}
#endif // _DEBUG_VERBOSE

	generate_subkeys(key, subkeys, op);

	perm_block = initial_permutation(des_in); // permute plaintext

	left_half = perm_block & 0xffffffff00000000;
	right_half = perm_block << 32;

	// do 16 DES rounds
	for (i = 0; i < 16; ++i) {
		old_right_half = right_half;
		f_func_result = f_function(right_half, subkeys[i]);
		right_half = left_half ^ f_func_result;
		left_half = old_right_half;
	}

	*des_out = final_permutation(right_half | (left_half >> 32));

#ifdef _DEBUG_VERBOSE
	if (op == ENCRYPT) {
		DEBUGLOGBIN(*des_out, "ciphertext block: ");
	} else {
		DEBUGLOGBIN(*des_out, "plaintext block: ");
	}
#endif // _DEBUG_VERBOSE
}
#endif // _DES_H_

