// FileSentry - PE sanity check module (architecture section 5.3).
// Follows the five steps exactly. Every read is bounds-checked.

#include "pe_check.h"

#include <array>
#include <cstdint>
#include <fstream>

// Runs the five PE checks, with a bounds check on every read.
bool checkPE(std::ifstream& file, std::uintmax_t fileSize) {
    // The header read may have set eof or fail. Clear it before seeking.
    file.clear();

    // Step 1: a PE header cannot fit in less than 64 bytes.
    if (fileSize < 64) {
        return false;
    }

    // Step 2: seek to byte 0x3C (60) and read the 4-byte little-endian
    // e_lfanew value. Little-endian means the first byte is the lowest byte.
    file.seekg(0x3C, std::ios::beg);
    if (!file) {
        return false;
    }
    std::array<std::uint8_t, 4> e_lfanewBytes{};
    file.read(reinterpret_cast<char*>(e_lfanewBytes.data()), 4);
    if (file.gcount() != 4) {
        return false;
    }
    const std::uint32_t e_lfanew =
        static_cast<std::uint32_t>(e_lfanewBytes[0]) |
        (static_cast<std::uint32_t>(e_lfanewBytes[1]) << 8) |
        (static_cast<std::uint32_t>(e_lfanewBytes[2]) << 16) |
        (static_cast<std::uint32_t>(e_lfanewBytes[3]) << 24);

    // Step 3: the PE signature is 4 bytes. It must start inside the file.
    // The value from the file is not trusted: it can point anywhere.
    // Do the addition in 64 bits so a huge e_lfanew cannot wrap around.
    if (static_cast<std::uintmax_t>(e_lfanew) + 4 > fileSize) {
        return false;
    }

    // Step 4: seek to e_lfanew and read the next 4 bytes.
    file.seekg(static_cast<std::streamoff>(e_lfanew), std::ios::beg);
    if (!file) {
        return false;
    }
    std::array<std::uint8_t, 4> signature{};
    file.read(reinterpret_cast<char*>(signature.data()), 4);
    if (file.gcount() != 4) {
        return false;
    }

    // Step 5: pass only for "PE\0\0" (50 45 00 00).
    return signature[0] == 0x50 && signature[1] == 0x45 && signature[2] == 0x00 &&
           signature[3] == 0x00;
}
