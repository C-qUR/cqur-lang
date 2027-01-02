C23_PRELUDE = r"""#if !defined(_WIN32)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <fcntl.h>
#include <limits.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t value;
    uint8_t band;
    uint32_t heat;
    bool sealed;
    char intake_sha256[65];
    const char* ir_sha256;
} hopper_sealed_t;

static inline uint32_t hopper_sat_add_u32(uint32_t a, uint32_t b) {
    return (a > 0xFFFFFFFFu - b) ? 0xFFFFFFFFu : (a + b);
}

#if defined(_WIN32)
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
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = hex[(raw[i] >> 4) & 0xFu];
        out[i * 2 + 1] = hex[raw[i] & 0xFu];
    }
    out[64] = '\0';
}

static bool hopper_resolve_win32(const char* in, char out[MAX_PATH]) {
    char tmp[MAX_PATH];
    if (!in || !_fullpath(tmp, in, MAX_PATH)) return false;
    size_t len = strlen(tmp);
    while (len > 3 && (tmp[len - 1] == '\\' || tmp[len - 1] == '/')) tmp[--len] = '\0';

    char cur[MAX_PATH];
    memcpy(cur, tmp, len + 1);
    size_t split = len;
    HANDLE h = INVALID_HANDLE_VALUE;
    while (true) {
        h = CreateFileA(
            cur, 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL
        );
        if (h != INVALID_HANDLE_VALUE) break;
        while (split > 0 && cur[split - 1] != '\\' && cur[split - 1] != '/') split--;
        if (split <= 3) break;
        while (split > 0 && (cur[split - 1] == '\\' || cur[split - 1] == '/')) split--;
        cur[split] = '\0';
    }

    if (h != INVALID_HANDLE_VALUE) {
        char realbuf[MAX_PATH];
        DWORD n = GetFinalPathNameByHandleA(h, realbuf, MAX_PATH, FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (n == 0 || n >= MAX_PATH) return false;
        const char* p = realbuf;
        if (strncmp(p, "\\\\?\\UNC\\", 8) == 0) {
            if (strlen(p + 8) + 3 >= MAX_PATH) return false;
            out[0] = '\\'; out[1] = '\\';
            strcpy(out + 2, p + 8);
        } else if (strncmp(p, "\\\\?\\", 4) == 0) {
            strcpy(out, p + 4);
        } else {
            strcpy(out, p);
        }
        if (split < len) {
            const char* tail = tmp + split;
            if (strstr(tail, "..") != NULL) return false;
            size_t base_len = strlen(out);
            size_t tail_len = strlen(tail);
            if (base_len + tail_len + 2 >= MAX_PATH) return false;
            if (base_len > 0 && out[base_len - 1] != '\\' && tail[0] != '\\' && tail[0] != '/') {
                out[base_len++] = '\\';
                out[base_len] = '\0';
            }
            strcat(out, tail);
        }
    } else {
        if (strstr(tmp, "..") != NULL) return false;
        strcpy(out, tmp);
    }

    size_t olen = strlen(out);
    while (olen > 3 && (out[olen - 1] == '\\' || out[olen - 1] == '/')) out[--olen] = '\0';
    return true;
}

static bool hopper_within_root(const char* path, const char* root) {
    char rp[MAX_PATH] = {0}, rr[MAX_PATH] = {0};
    if (!hopper_resolve_win32(path, rp) || !hopper_resolve_win32(root, rr)) return false;
    size_t rlen = strlen(rr);
    if (_strnicmp(rp, rr, rlen) != 0) return false;
    return rp[rlen] == '\0' || rp[rlen] == '\\' || rp[rlen] == '/';
}

static FILE* hopper_open_confined(const char* path, const char* const* roots, size_t nroots) {
    if (!path) return NULL;
    HANDLE h = CreateFileA(
        path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileType(h) != FILE_TYPE_DISK) { CloseHandle(h); return NULL; }
    char realbuf[MAX_PATH];
    DWORD n = GetFinalPathNameByHandleA(h, realbuf, MAX_PATH, FILE_NAME_NORMALIZED);
    if (n == 0 || n >= MAX_PATH) { CloseHandle(h); return NULL; }
    char rp[MAX_PATH];
    const char* p = realbuf;
    if (strncmp(p, "\\\\?\\UNC\\", 8) == 0) {
        if (strlen(p + 8) + 3 >= MAX_PATH) { CloseHandle(h); return NULL; }
        rp[0] = '\\'; rp[1] = '\\'; strcpy(rp + 2, p + 8);
    } else if (strncmp(p, "\\\\?\\", 4) == 0) {
        strcpy(rp, p + 4);
    } else {
        strcpy(rp, p);
    }
    if (nroots > 0) {
        bool ok = false;
        for (size_t i = 0; i < nroots; ++i) {
            char rr[MAX_PATH];
            if (hopper_resolve_win32(roots[i], rr)) {
                size_t rlen = strlen(rr);
                if (_strnicmp(rp, rr, rlen) == 0 && (rp[rlen] == '\0' || rp[rlen] == '\\' || rp[rlen] == '/')) {
                    ok = true; break;
                }
            }
        }
        if (!ok) { CloseHandle(h); return NULL; }
    }
    int fd = _open_osfhandle((intptr_t)h, _O_RDONLY);
    if (fd == -1) { CloseHandle(h); return NULL; }
    FILE* fp = _fdopen(fd, "rb");
    if (!fp) { _close(fd); return NULL; }
    return fp;
}
#else
static inline uint32_t hopper_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void hopper_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = hopper_rotr32(w[i - 15], 7u) ^ hopper_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = hopper_rotr32(w[i - 2], 17u) ^ hopper_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = hopper_rotr32(e, 6u) ^ hopper_rotr32(e, 11u) ^ hopper_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = hopper_rotr32(a, 2u) ^ hopper_rotr32(a, 13u) ^ hopper_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void hopper_sha256_hex(const uint8_t* data, size_t len, char out[65]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64];
    size_t pos = 0;
    for (size_t i = 0; i < len; ++i) {
        buf[pos++] = data[i];
        if (pos == 64u) {
            hopper_sha256_transform(state, buf);
            pos = 0u;
        }
    }
    buf[pos++] = 0x80u;
    if (pos > 56u) {
        while (pos < 64u) buf[pos++] = 0u;
        hopper_sha256_transform(state, buf);
        pos = 0u;
    }
    while (pos < 56u) buf[pos++] = 0u;
    uint64_t bitlen = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; ++i) {
        buf[56 + i] = (uint8_t)((bitlen >> (56 - i * 8)) & 0xFFu);
    }
    hopper_sha256_transform(state, buf);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 4; ++j) {
            uint8_t byte = (uint8_t)((state[i] >> (24 - j * 8)) & 0xFFu);
            out[(i * 4 + j) * 2] = hex[(byte >> 4) & 0xFu];
            out[(i * 4 + j) * 2 + 1] = hex[byte & 0xFu];
        }
    }
    out[64] = '\0';
}

static bool hopper_resolve_posix(const char* in, char out[PATH_MAX]) {
    if (!in || in[0] == '\0') return false;
    char tmp[PATH_MAX];
    if (in[0] == '/') {
        if (strlen(in) >= PATH_MAX) return false;
        strcpy(tmp, in);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof(cwd))) return false;
        int n = snprintf(tmp, sizeof(tmp), "%s/%s", cwd, in);
        if (n < 0 || (size_t)n >= sizeof(tmp)) return false;
    }

    char cur[PATH_MAX];
    strcpy(cur, tmp);
    size_t len = strlen(cur);
    size_t split = len;
    char real_base[PATH_MAX];
    bool found = false;
    while (true) {
        if (realpath(cur, real_base) != NULL) {
            found = true;
            break;
        }
        while (split > 0 && cur[split - 1] != '/') split--;
        if (split == 0) break;
        if (split == 1) {
            cur[1] = '\0';
            if (realpath(cur, real_base) != NULL) found = true;
            break;
        }
        cur[--split] = '\0';
    }
    if (!found) return false;

    if (split >= len) {
        strcpy(out, real_base);
    } else {
        char tail[PATH_MAX];
        if (strlen(tmp + split) >= PATH_MAX) return false;
        strcpy(tail, tmp + split);
        char* segs[256];
        int nseg = 0;
        char* tok = strtok(tail, "/");
        while (tok) {
            if (strcmp(tok, ".") == 0) {
            } else if (strcmp(tok, "..") == 0) {
                return false;
            } else if (nseg < 256) {
                segs[nseg++] = tok;
            }
            tok = strtok(NULL, "/");
        }
        strcpy(out, real_base);
        size_t pos = strlen(out);
        for (int i = 0; i < nseg; ++i) {
            size_t sl = strlen(segs[i]);
            if (pos + sl + 2 >= PATH_MAX) return false;
            if (pos > 0 && out[pos - 1] != '/') out[pos++] = '/';
            memcpy(out + pos, segs[i], sl);
            pos += sl;
            out[pos] = '\0';
        }
    }

    size_t olen = strlen(out);
    while (olen > 1 && out[olen - 1] == '/') out[--olen] = '\0';
    return true;
}

static bool hopper_within_root(const char* path, const char* root) {
    char rp[PATH_MAX] = {0}, rr[PATH_MAX] = {0};
    if (!hopper_resolve_posix(path, rp) || !hopper_resolve_posix(root, rr)) return false;
    size_t rlen = strlen(rr);
    if (strncmp(rp, rr, rlen) != 0) return false;
    return rp[rlen] == '\0' || rp[rlen] == '/';
}

static FILE* hopper_open_confined(const char* path, const char* const* roots, size_t nroots) {
    if (!path) return NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return NULL; }
    char rp[PATH_MAX];
    if (!realpath(path, rp)) { close(fd); return NULL; }
    struct stat st2;
    if (stat(rp, &st2) != 0 || st.st_dev != st2.st_dev || st.st_ino != st2.st_ino) {
        close(fd); return NULL;
    }
    if (nroots > 0) {
        bool ok = false;
        for (size_t i = 0; i < nroots; ++i) {
            char rr[PATH_MAX];
            if (hopper_resolve_posix(roots[i], rr)) {
                size_t rlen = strlen(rr);
                if (strncmp(rp, rr, rlen) == 0 && (rp[rlen] == '\0' || rp[rlen] == '/')) {
                    ok = true; break;
                }
            }
        }
        if (!ok) { close(fd); return NULL; }
    }
    FILE* fp = fdopen(fd, "rb");
    if (!fp) { close(fd); return NULL; }
    return fp;
}
#endif
"""
