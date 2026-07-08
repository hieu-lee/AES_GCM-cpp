#include "TupleU128.h"

typedef unsigned long long int ulong;
typedef unsigned int uint;

class AES128
{
	static const byte SBox[256];
	static const byte InvSBox[256];
	static const byte RCon[10];

private:
	static byte xTime(byte a);
	static void u128Copy(byte* src, byte* dst);
	static void invSubAndShiftRows(byte* state);
	static void mixColumns(byte* state);
	static void invMixColumns(byte* state);
	static void addRoundKey(byte* state, byte* roundKey);
	static void keyExpansion(byte* roundKey, int round);
	static void invKeyExpansion(byte* roundKey, int round);
	static void printArray(byte* arr, int length);

public:
	// Number of 16-byte round keys for AES-128 (1 initial + 9 middle + 1 final).
	static const int RoundKeyCount = 11;

	static void aes128EncryptPtr(byte* input, byte* key, byte* output);
	static TupleU128 aes128E(byte* input, byte* key);
	static TupleU128 aes128D(byte* cipherText, byte* key);

	// Expands the AES-128 key schedule once into 11 contiguous 16-byte round keys.
	// Call this once per key instead of re-deriving the schedule for every block.
	static void expandKeySchedule(byte* key, byte* roundKeys);
	// Encrypts a single 16-byte block using a schedule produced by expandKeySchedule.
	static void aes128EncryptWithSchedule(byte* input, byte* roundKeys, byte* output);

	static void test();
};

