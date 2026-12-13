// FileSentry - PE sanity check module (architecture section 5.3).
// Tells a real Windows executable header from a file that only starts with "MZ".

#pragma once

#include <cstdint>
#include <fstream>

// Checks the PE structure of an open file. Every read is bounds-checked
// against fileSize, because values inside the file cannot be trusted.
// Returns true only when the file has a valid PE signature.
bool checkPE(std::ifstream& file, std::uintmax_t fileSize);
