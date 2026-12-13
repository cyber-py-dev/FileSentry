// FileSentry - signature module (architecture section 5.1).
// It reads no file. The caller gives it the first bytes.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "types.h"

// Looks at the first bytes and returns the format they belong to.
// Returns Format::Unknown when nothing matches.
Format detectFormat(const std::vector<std::uint8_t>& header);

// Gives a readable name for a format, for example "PDF document".
std::string formatName(Format f);

// Gives the broad group for a format: Document, Image, Archive, Executable, Unknown.
Category categoryOf(Format f);

// Prints a table of every supported format: its name, its magic bytes in hex
// and the file extensions it expects. The data comes from the signature table
// and the extension map, so it is never typed twice.
void printSupportedFormats();
