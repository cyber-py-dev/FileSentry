// FileSentry - SHA-256 module (architecture section 5.4).
// A hand-written FIPS 180-4 SHA-256. No library.

#pragma once

#include <string>

// Hashes a file and returns 64 lowercase hex characters.
// Returns "" if the file cannot be opened.
std::string hashFile(const std::string& path);
