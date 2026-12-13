// FileSentry - report module (architecture section 5.7).
// Prints results to the console and writes a timestamped report file.

#pragma once

#include <string>
#include <vector>

#include "types.h"

// Prints one result to the console, one field per line.
void printResult(const FileResult& r);

// Builds the default report path: reports/filesentry_report_YYYYMMDD_HHMMSS.txt.
std::string defaultReportPath();

// Writes the report file in the layout from architecture 5.7.
// Creates the reports/ folder if it is missing.
// target is the file or folder the scan was started on; the report shows it
// on the "Target" line. Returns false if the file cannot be written.
bool saveReport(const std::vector<FileResult>& results, const std::string& target,
                const std::string& outPath);
