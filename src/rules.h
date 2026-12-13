// FileSentry - rules module (architecture section 5.2).
// Compares the real format with the file name extension.

#pragma once

#include <string>

#include "types.h"

// Returns the extension in lowercase, without the dot.
// "Photo.PNG" gives "png". A file with no extension gives "".
std::string getExtension(const std::string& path);

// Compares the real format with the extension, using the decision order
// from architecture 5.2. The extension must already be lowercase
// (getExtension does that).
ExtStatus compareExtension(Format detected, const std::string& extension);

// Gives a short readable label for an extension status, for example "MISMATCH".
std::string extStatusName(ExtStatus status);
