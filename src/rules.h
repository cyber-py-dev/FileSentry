// FileSentry - rules module (architecture section 5.2).
// Compares the real format with the file name extension.

#pragma once

#include <string>
#include <vector>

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

// Tells which group the extension claims to belong to (architecture 5.5).
// Examples: pdf -> Document, png -> Image, zip -> Archive, exe -> Executable.
Category claimedCategoryOf(const std::string& extension);

// Gives every extension in the map that expects this format, in map order.
std::vector<std::string> extensionsForFormat(Format format);

// Gives the container extensions from the container rule (architecture 5.2).
std::vector<std::string> containerExtensions();
