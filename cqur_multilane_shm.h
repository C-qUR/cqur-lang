/* C-qUR Milestone 2: K=4 Non-Bleeding Multi-Lane SHM Matrix ABI (C23)
 *
 * Each lane owns a disjoint, page-aligned OS shared-memory mapping with zero
 * shared mutable cache lines or ring indices. All cross-lane transfers are
 * mediated externally by a HopperGate fulcrum consuming linear tokens.
 */
#ifndef CQUR_MULTILANE_SHM_H
#define CQUR_MULTILANE_SHM_H

#include <stdint.h>

#define CQUR_MATRIX_MAGIC     0x584D5143u /* "CQMX" little-endian */
#define CQUR_MATRIX_VERSION   1u
#define CQUR_LANE_COUNT       4u

#define CQUR_LANE_EXPLORE     0u /* Untrusted intake, band ceiling 0 */
#define CQUR_LANE_VERIFY      1u /* Invariant/schema validation, band ceiling 1 */
#define CQUR_LANE_COMPACT     2u /* High-SNR folding/attenuation, band ceiling 1 */
#define CQUR_LANE_ACTUATE     3u /* External actuation, band ceiling 3 */

#define CQUR_LANE_SHM_BYTES   33152u
#define CQUR_LANE_META_BYTES  128u
#define CQUR_LANE_STRIDE      36864u /* 9 x 4096B OS pages */
#define CQUR_FULCRUM_PAY_MAX  256u

typedef struct {
    uint32_t lane_id;
    uint32_t max_band;
    uint32_t taint_latched;
    uint32_t active_max_band;
    uint64_t sealed_transfers_in;
    uint64_t sealed_transfers_out;
    uint64_t denied_transfers;
    uint8_t  reserved[88];
} cqur_lane_meta_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t lane_count;
    uint32_t lane_stride;
    uint8_t  pad0[48];
    char     lane_ir_sha256[CQUR_LANE_COUNT][64];
} cqur_matrix_header_t;

typedef struct {
    uint64_t token_id;
    uint32_t src_lane;
    uint32_t dst_lane;
    uint32_t band;
    uint32_t heat;
    uint32_t tainted;
    uint32_t consumed;
    uint32_t payload_len;
    uint32_t pad0;
    char     payload[CQUR_FULCRUM_PAY_MAX];
    char     receipt_sha256[64];
} cqur_fulcrum_packet_t;

_Static_assert(sizeof(cqur_lane_meta_t) == CQUR_LANE_META_BYTES, "lane meta must be 128B (2 cache lines)");
_Static_assert(sizeof(cqur_matrix_header_t) == 320u, "matrix header must be 320B (5 cache lines)");
_Static_assert(sizeof(cqur_fulcrum_packet_t) == 360u, "fulcrum packet size mismatch");
_Static_assert((CQUR_LANE_STRIDE % 4096u) == 0u, "lane stride must be page-aligned");

#endif /* CQUR_MULTILANE_SHM_H */
