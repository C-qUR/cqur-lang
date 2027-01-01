C23_PRELUDE = r"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "bcrypt.lib")

typedef struct {
    uint32_t value;
    uint8_t band;
    uint8_t heat;
    bool sealed;
    char intake_sha256[65];
    const char* ir_sha256;
} hopper_sealed_t;

static void hopper_sha256_hex(const uint8_t* data, size_t len, char out[65]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    uint8_t raw[32] = {0};
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, raw, 32, 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    for (int i = 0; i < 32; ++i) snprintf(out + i * 2, 3, "%02x", raw[i]);
    out[64] = '\0';
}

static bool hopper_within_root(const char* path, const char* root) {
    char rp[MAX_PATH] = {0}, rr[MAX_PATH] = {0};
    if (!path || !root || !_fullpath(rp, path, MAX_PATH) || !_fullpath(rr, root, MAX_PATH)) return false;
    size_t rlen = strlen(rr);
    while (rlen > 1 && (rr[rlen - 1] == '\\' || rr[rlen - 1] == '/')) rr[--rlen] = '\0';
    if (_strnicmp(rp, rr, rlen) != 0) return false;
    return rp[rlen] == '\0' || rp[rlen] == '\\' || rp[rlen] == '/';
}
"""
