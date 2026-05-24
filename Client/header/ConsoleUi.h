#pragma once

#include "AppStatus.h"
#include "ScanService.h"

enum class UiStep
{
    ApplyUpdate,
    InitPaths,
    LoadSettings,
    FetchMetadata,
    ParseReleaseInfo,
    VerifyReleaseSignature,
    CheckUpdates
};

bool InitConsoleUi();
void ShowStartupStep(UiStep step, const char* prefix, const Status& status);
void ShowMenuPage();
void ShowScanPage(const ViewStatus& state);
void ShowResultPage(const ViewResult& view, int index);
void ShowSummaryPage(const ViewResult& view);
void ShowScanErrorPage(const Status& status, const ViewResult& view);

