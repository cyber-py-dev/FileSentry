// FileSentry - scanner module (architecture section 5.6).
// Reads files safely and builds one FileResult for each file.

#pragma once

#include <string>
#include <vector>

#include "types.h"

// Inspects one path: reads up to 16 bytes, detects the format, compares the
// extension, and assigns a risk. It only reads; it never runs the file.
// A symbolic link is reported with skipped = true.
FileResult inspectFile(const std::string& path);

// Walks a folder tree and inspects every regular file.
// Symbolic links are marked skipped and never followed.
// One bad file or folder never stops the scan.
std::vector<FileResult> scanFolder(const std::string& folder);
