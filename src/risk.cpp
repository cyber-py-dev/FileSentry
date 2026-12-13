// FileSentry - risk module (architecture section 5.5).
// Applies the three risk rules in the fixed order R1, R2, R3.

#include "risk.h"

#include "types.h"

namespace {

// True when the real content is an executable.
bool isExecutableFormat(Format detected) {
    return detected == Format::PE || detected == Format::ELF ||
           detected == Format::MZ_INVALID_PE;
}

// True when the extension pretends to be a document, image or archive.
// An executable with these names is trying to hide.
bool isHarmlessClaim(Category claimedCategory) {
    return claimedCategory == Category::Document || claimedCategory == Category::Image ||
           claimedCategory == Category::Archive;
}

}  // namespace

Risk assignRisk(Format detected, ExtStatus status, Category claimedCategory) {
    // R1: executable content under a document, image or archive name is High.
    // This runs first, so a real format match cannot lower it by mistake.
    if (isExecutableFormat(detected) && isHarmlessClaim(claimedCategory)) {
        return Risk::High;
    }

    // R2: the extension agrees with the real format. Low.
    if (status == ExtStatus::Match || status == ExtStatus::ContainerMatch) {
        return Risk::Low;
    }

    // R3: everything else is Medium: Mismatch, UnknownSignature, NoExtension.
    return Risk::Medium;
}

std::string riskName(Risk risk) {
    switch (risk) {
        case Risk::Low:
            return "LOW";
        case Risk::Medium:
            return "MEDIUM";
        case Risk::High:
            return "HIGH";
    }
    return "MEDIUM";
}
