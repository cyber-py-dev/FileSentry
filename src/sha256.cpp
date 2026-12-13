// FileSentry - SHA-256 module (architecture section 5.4).
// A hand-written FIPS 180-4 SHA-256. Standard library only.
// The file is read in blocks; the whole file is never held in memory.

#include "sha256.h"

#include <array>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace {

// The 64 round constants K: the first 32 bits of the fractional parts of the
// cube roots of the first 64 prime numbers.
const std::array<std::uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

// Right rotation. Bits that fall off the right end come back on the left.
std::uint32_t rotr(std::uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

// Holds the running state and the part-filled block.
struct Sha256 {
    std::array<std::uint32_t, 8> h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                      0xa54ff53a, 0x510e527f, 0x9b05688c,
                                      0x1f83d9ab, 0x5be0cd19};
    std::array<std::uint8_t, 64> block{};
    std::size_t blockLen = 0;     // bytes in block so far
    std::uint64_t totalBits = 0;  // length of all input so far, in bits

    // Processes one full 64-byte block.
    void transform(const std::uint8_t* data) {
        std::array<std::uint32_t, 64> w{};

        // First 16 words come straight from the block, big-endian.
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(data[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(data[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(data[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(data[i * 4 + 3]);
        }
        // The other 48 words are built from earlier words.
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                                     (w[i - 15] >> 3);
            const std::uint32_t s1 =
                rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;  // unsigned wrap is intended
        }

        std::uint32_t a = h[0];
        std::uint32_t b = h[1];
        std::uint32_t c = h[2];
        std::uint32_t d = h[3];
        std::uint32_t e = h[4];
        std::uint32_t f = h[5];
        std::uint32_t g = h[6];
        std::uint32_t hh = h[7];

        // 64 rounds.
        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    // Adds input bytes. Full blocks are processed as soon as they are ready.
    void update(const std::uint8_t* data, std::size_t len) {
        totalBits += static_cast<std::uint64_t>(len) * 8;
        for (std::size_t i = 0; i < len; ++i) {
            block[blockLen++] = data[i];
            if (blockLen == block.size()) {
                transform(block.data());
                blockLen = 0;
            }
        }
    }

    // Applies the padding and returns the final hash as hex.
    std::string finalHex() {
        const std::uint64_t bits = totalBits;

        // Padding: one 0x80 byte, then zeros, then the 64-bit bit length.
        // The length field must end on a block boundary.
        std::array<std::uint8_t, 72> pad{};
        pad[0] = 0x80;
        const std::size_t padLen =
            (blockLen < 56) ? (56 - blockLen) : (120 - blockLen);
        // Put the bit length in big-endian order after the zeros.
        for (std::size_t i = 0; i < 8; ++i) {
            pad[padLen + i] =
                static_cast<std::uint8_t>((bits >> (56 - i * 8)) & 0xFF);
        }
        // totalBits changes here, but we saved the real value above.
        update(pad.data(), padLen + 8);

        // Turn the 8 state words into 64 lowercase hex characters.
        static const char digits[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (const std::uint32_t word : h) {
            for (int shift = 28; shift >= 0; shift -= 4) {
                out.push_back(digits[(word >> shift) & 0xF]);
            }
        }
        return out;
    }
};

}  // namespace

// Opens the file, hashes it in 64 KiB pieces, and returns lowercase hex.
std::string hashFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return "";
    }

    Sha256 ctx;
    std::vector<std::uint8_t> buffer(64 * 1024);  // a larger read, split into blocks
    while (true) {
        file.read(reinterpret_cast<char*>(buffer.data()),
                  static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = file.gcount();
        if (got > 0) {
            ctx.update(buffer.data(), static_cast<std::size_t>(got));
        }
        // A short read means the file ended.
        if (got < static_cast<std::streamsize>(buffer.size())) {
            break;
        }
    }
    return ctx.finalHex();
}
