// FileSentry - risk module (architecture section 5.5).
// Turns the facts about a file into a Low, Medium or High label.

#pragma once

#include <string>

#include "types.h"

// Applies rules R1, R2, R3 in this exact order. The first match wins.
// claimedCategory is the group that the file name extension claims.
Risk assignRisk(Format detected, ExtStatus status, Category claimedCategory);

// Gives the label for a risk level, for example "HIGH".
std::string riskName(Risk risk);
