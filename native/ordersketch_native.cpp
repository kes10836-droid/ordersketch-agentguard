/**
 * OrderSketch AgentGuard v0.3.0 — Native C++20 Order-Invariant Engine (C ABI)
 *
 * Copyright (c) 2026 Oleksandr Kiselov (kes10836@gmail.com)
 *
 * Dual-Licensed under:
 *   1. GNU Affero General Public License v3.0 (AGPL-3.0) — see LICENSE
 *   2. Commercial License for proprietary SaaS, OEM, and enterprise use — see COMMERCIAL_LICENSE.md
 *
 * Self-contained C++20 implementation with zero external dependencies.
 */

#include <cstddef>
#include <cstdint>

#if defined(_WIN32)
  #define OS_API __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
  #define OS_API __attribute__((visibility("default")))
#else
  #define OS_API
#endif

namespace ordersketch_native {

constexpr uint64_t HASH_SEEDS[8] = {
    0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL,
    0x94D049BB133111EBULL, 0xD6E8FEB86659FD93ULL,
    0xA5A3564E27F8862DULL, 0x517CC1B727220A95ULL,
    0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL,
};

inline uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

inline uint64_t comb2_u64(uint64_t n) noexcept {
    if (n < 2ULL) return 0ULL;
    return (n & 1ULL) ? (n * ((n - 1ULL) >> 1)) : ((n >> 1) * (n - 1ULL));
}

inline double ratio_u64_prod2(uint64_t num, uint64_t a, uint64_t b, uint64_t min_support, uint8_t& valid) noexcept {
#if defined(__SIZEOF_INT128__)
    __uint128_t denom = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b);
    if (denom >= static_cast<__uint128_t>(min_support) && denom > 0) {
        valid = 1;
        return static_cast<double>(num) / static_cast<double>(denom);
    }
    valid = 0;
    return 0.0;
#else
    double denom = static_cast<double>(a) * static_cast<double>(b);
    if (a > 0 && b > 0 && denom >= static_cast<double>(min_support)) {
        valid = 1;
        return static_cast<double>(num) / denom;
    }
    valid = 0;
    return 0.0;
#endif
}

inline double ratio_u64_prod3(uint64_t num, uint64_t a, uint64_t b, uint64_t c, uint64_t min_support, uint8_t& valid) noexcept {
#if defined(__SIZEOF_INT128__)
    __uint128_t denom = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b) * static_cast<__uint128_t>(c);
    if (denom >= static_cast<__uint128_t>(min_support) && denom > 0) {
        valid = 1;
        return static_cast<double>(num) / static_cast<double>(denom);
    }
    valid = 0;
    return 0.0;
#else
    double denom = static_cast<double>(a) * static_cast<double>(b) * static_cast<double>(c);
    if (a > 0 && b > 0 && c > 0 && denom >= static_cast<double>(min_support)) {
        valid = 1;
        return static_cast<double>(num) / denom;
    }
    valid = 0;
    return 0.0;
#endif
}

} // namespace ordersketch_native

using ordersketch_native::HASH_SEEDS;
using ordersketch_native::comb2_u64;
using ordersketch_native::ratio_u64_prod2;
using ordersketch_native::ratio_u64_prod3;
using ordersketch_native::splitmix64;

extern "C" {

OS_API void os_update_batch_i32(
    int K,
    int depth,
    uint64_t* n1,
    uint64_t* n2,
    uint64_t* n3,
    const int32_t* events,
    size_t count
) {
    if (K <= 0) return;
    if (depth == 3) {
        const size_t K1 = static_cast<size_t>(K);
        const size_t K2 = K1 * K1;
        for (size_t i = 0; i < count; ++i) {
            int e = events[i];
            if (e < 0 || e >= K) continue;
            for (int a = 0; a < K; ++a) {
                const uint64_t* n2_row = n2 + static_cast<size_t>(a) * K1;
                uint64_t* n3_plane = n3 + static_cast<size_t>(a) * K2;
                for (int b = 0; b < K; ++b) {
                    n3_plane[static_cast<size_t>(b) * K1 + static_cast<size_t>(e)] += n2_row[b];
                }
            }
            for (int a = 0; a < K; ++a) {
                n2[static_cast<size_t>(a) * K1 + static_cast<size_t>(e)] += n1[a];
            }
            n1[e] += 1ULL;
        }
    } else {
        const size_t K1 = static_cast<size_t>(K);
        for (size_t i = 0; i < count; ++i) {
            int e = events[i];
            if (e < 0 || e >= K) continue;
            for (int a = 0; a < K; ++a) {
                n2[static_cast<size_t>(a) * K1 + static_cast<size_t>(e)] += n1[a];
            }
            n1[e] += 1ULL;
        }
    }
}

OS_API void os_merge(
    int K,
    int depth,
    const uint64_t* u1, const uint64_t* u2, const uint64_t* u3,
    const uint64_t* v1, const uint64_t* v2, const uint64_t* v3,
    uint64_t* o1, uint64_t* o2, uint64_t* o3
) {
    if (K <= 0) return;
    const size_t K1 = static_cast<size_t>(K);
    for (int a = 0; a < K; ++a) {
        o1[a] = u1[a] + v1[a];
    }
    for (int a = 0; a < K; ++a) {
        for (int b = 0; b < K; ++b) {
            size_t ab = static_cast<size_t>(a) * K1 + static_cast<size_t>(b);
            o2[ab] = u2[ab] + v2[ab] + u1[a] * v1[b];
        }
    }
    if (depth == 3) {
        const size_t K2 = K1 * K1;
        for (int a = 0; a < K; ++a) {
            for (int b = 0; b < K; ++b) {
                uint64_t u2_ab = u2[static_cast<size_t>(a) * K1 + static_cast<size_t>(b)];
                uint64_t u1_a = u1[a];
                const uint64_t* v2_b = v2 + static_cast<size_t>(b) * K1;
                size_t base = static_cast<size_t>(a) * K2 + static_cast<size_t>(b) * K1;
                for (int c = 0; c < K; ++c) {
                    o3[base + static_cast<size_t>(c)] = u3[base + static_cast<size_t>(c)]
                                                      + v3[base + static_cast<size_t>(c)]
                                                      + u2_ab * v1[c]
                                                      + u1_a * v2_b[c];
                }
            }
        }
    }
}

OS_API void hos_update_batch_u64(
    int R,
    int B,
    int depth,
    uint64_t* n1,
    uint64_t* n2,
    uint64_t* n3,
    const uint64_t* keys,
    size_t count
) {
    if (R <= 0 || B <= 0) return;
    const int R_clamped = (R > 8) ? 8 : R;
    const size_t B1 = static_cast<size_t>(B);
    const size_t B2 = B1 * B1;
    const size_t B3 = B2 * B1;
    const bool is_pow2 = (B & (B - 1)) == 0;
    const uint64_t mask = static_cast<uint64_t>(B - 1);

    if (depth == 3) {
        for (size_t i = 0; i < count; ++i) {
            uint64_t key = keys[i];
            for (int r = 0; r < R_clamped; ++r) {
                uint64_t h = splitmix64(key ^ HASH_SEEDS[r]);
                int e = is_pow2 ? static_cast<int>(h & mask) : static_cast<int>(h % B1);
                uint64_t* r1 = n1 + static_cast<size_t>(r) * B1;
                uint64_t* r2 = n2 + static_cast<size_t>(r) * B2;
                uint64_t* r3 = n3 + static_cast<size_t>(r) * B3;
                for (int a = 0; a < B; ++a) {
                    const uint64_t* r2_row = r2 + static_cast<size_t>(a) * B1;
                    uint64_t* r3_plane = r3 + static_cast<size_t>(a) * B2;
                    for (int b = 0; b < B; ++b) {
                        r3_plane[static_cast<size_t>(b) * B1 + static_cast<size_t>(e)] += r2_row[b];
                    }
                }
                for (int a = 0; a < B; ++a) {
                    r2[static_cast<size_t>(a) * B1 + static_cast<size_t>(e)] += r1[a];
                }
                r1[e] += 1ULL;
            }
        }
    } else {
        for (size_t i = 0; i < count; ++i) {
            uint64_t key = keys[i];
            for (int r = 0; r < R_clamped; ++r) {
                uint64_t h = splitmix64(key ^ HASH_SEEDS[r]);
                int e = is_pow2 ? static_cast<int>(h & mask) : static_cast<int>(h % B1);
                uint64_t* r1 = n1 + static_cast<size_t>(r) * B1;
                uint64_t* r2 = n2 + static_cast<size_t>(r) * B2;
                for (int a = 0; a < B; ++a) {
                    r2[static_cast<size_t>(a) * B1 + static_cast<size_t>(e)] += r1[a];
                }
                r1[e] += 1ULL;
            }
        }
    }
}

OS_API void hos_merge(
    int R,
    int B,
    int depth,
    const uint64_t* u1, const uint64_t* u2, const uint64_t* u3,
    const uint64_t* v1, const uint64_t* v2, const uint64_t* v3,
    uint64_t* o1, uint64_t* o2, uint64_t* o3
) {
    if (R <= 0 || B <= 0) return;
    const size_t B1 = static_cast<size_t>(B);
    const size_t B2 = B1 * B1;
    const size_t B3 = B2 * B1;
    for (int r = 0; r < R; ++r) {
        os_merge(
            B, depth,
            u1 + static_cast<size_t>(r) * B1,
            u2 + static_cast<size_t>(r) * B2,
            depth == 3 ? (u3 + static_cast<size_t>(r) * B3) : nullptr,
            v1 + static_cast<size_t>(r) * B1,
            v2 + static_cast<size_t>(r) * B2,
            depth == 3 ? (v3 + static_cast<size_t>(r) * B3) : nullptr,
            o1 + static_cast<size_t>(r) * B1,
            o2 + static_cast<size_t>(r) * B2,
            depth == 3 ? (o3 + static_cast<size_t>(r) * B3) : nullptr
        );
    }
}

OS_API void os_precedence_matrix(
    int K,
    const uint64_t* n1,
    const uint64_t* n2,
    double* P_out,
    uint8_t* valid_out,
    uint64_t min_support
) {
    if (K <= 0) return;
    const size_t K1 = static_cast<size_t>(K);
    for (int a = 0; a < K; ++a) {
        for (int b = 0; b < K; ++b) {
            size_t idx = static_cast<size_t>(a) * K1 + static_cast<size_t>(b);
            if (a == b) {
                P_out[idx] = 0.0;
                valid_out[idx] = 0;
                continue;
            }
            uint8_t valid = 0;
            P_out[idx] = ratio_u64_prod2(n2[idx], n1[a], n1[b], min_support, valid);
            valid_out[idx] = valid;
        }
    }
}

OS_API void os_depth3_matrix(
    int K,
    const uint64_t* n1,
    const uint64_t* n3,
    double* P3_out,
    uint8_t* valid3_out,
    uint64_t min_support
) {
    if (K <= 0) return;
    const size_t K1 = static_cast<size_t>(K);
    const size_t K2 = K1 * K1;
    for (int a = 0; a < K; ++a) {
        for (int b = 0; b < K; ++b) {
            for (int c = 0; c < K; ++c) {
                size_t idx = static_cast<size_t>(a) * K2 + static_cast<size_t>(b) * K1 + static_cast<size_t>(c);
                if (a == b && b == c) {
                    P3_out[idx] = 0.0;
                    valid3_out[idx] = 0;
                    continue;
                }
                uint8_t valid = 0;
                if (a != b && b != c && a != c) {
                    P3_out[idx] = ratio_u64_prod3(n3[idx], n1[a], n1[b], n1[c], min_support, valid);
                } else if (a == b) {
                    P3_out[idx] = ratio_u64_prod2(n3[idx], comb2_u64(n1[a]), n1[c], min_support, valid);
                } else if (a == c) {
                    P3_out[idx] = ratio_u64_prod2(n3[idx], comb2_u64(n1[a]), n1[b], min_support, valid);
                } else {
                    P3_out[idx] = ratio_u64_prod2(n3[idx], n1[a], comb2_u64(n1[b]), min_support, valid);
                }
                valid3_out[idx] = valid;
            }
        }
    }
}

} // extern "C"
