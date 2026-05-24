#pragma once

#include "AppStatus.h"
#include "ScanTypes.h"

struct ScanRunResult
{
    Status status;
    ViewResult view;
};

ScanRunResult RunScan(ScanMode mode, const ScanCallback& onProgress);
void ShutdownScan();
