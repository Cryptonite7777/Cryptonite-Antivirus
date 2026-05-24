#include "ConsoleUi.h"

#include "ConfigData.h"
#include "Renderer.h"
#include "StringConvert.h"

#include <Windows.h>

#include <string>
#include <vector>

namespace
{
    enum class UiPage
    {
        None,
        Startup,
        Menu,
        Scan,
        Result,
        Summary
    };

    UiPage gCurrentPage = UiPage::None;

    constexpr int kHeaderHeight = _countof(ConfigData::Ui::kLogo);
    constexpr int kBodyStartY = kHeaderHeight + 1;
    constexpr int kLabelX = ConfigData::Ui::kLabelX;
    constexpr int kValueX = ConfigData::Ui::kValueX;
    constexpr int kSummaryX = ConfigData::Ui::kSummaryX;
    constexpr int kDotsWidth = ConfigData::Ui::kDotsWidth;
    constexpr int kReportMargin = ConfigData::Ui::kReportMargin;
    constexpr int kStartupErrorY = kBodyStartY + 9;
    constexpr int kResultPathStartY = kBodyStartY + 10;
    constexpr int kResultPathEndY = kBodyStartY + 12;
    constexpr int kResultRuleStartY = kBodyStartY + 14;
    constexpr int kResultRuleEndY = kBodyStartY + 18;

    static bool IsKoreanCell(wchar_t ch)
    {
        return
            (ch >= 0x1100 && ch <= 0x11FF) ||
            (ch >= 0x3131 && ch <= 0x318F) ||
            (ch >= 0xAC00 && ch <= 0xD7A3);
    }

    static int GetTextWidth(const std::wstring& text)
    {
        int width = 0;
        for (wchar_t ch : text)
        {
            width += IsKoreanCell(ch) ? 2 : 1;
        }

        return width;
    }

    static std::wstring FormatLine(const std::wstring& text, int width, bool appendDots)
    {
        if (width <= 0)
        {
            return L"";
        }

        const int limitWidth = width - (appendDots ? kDotsWidth : 0);
        std::wstring result;
        int usedWidth = 0;

        for (wchar_t ch : text)
        {
            const int chWidth = IsKoreanCell(ch) ? 2 : 1;
            if (usedWidth + chWidth > limitWidth)
            {
                break;
            }

            result.push_back(ch);
            usedWidth += chWidth;
        }

        if (appendDots && usedWidth < GetTextWidth(text))
        {
            result += L"...";
            usedWidth += kDotsWidth;
        }

        while (usedWidth < width)
        {
            result.push_back(L' ');
            ++usedWidth;
        }

        return result;
    }

    static std::wstring FormatText(const std::wstring& text, int width)
    {
        return FormatLine(text, width, false);
    }

    static std::wstring FormatPath(const std::wstring& path, int width)
    {
        return FormatLine(path, width, true);
    }

    static std::wstring ClipPath(const std::wstring& path, int width)
    {
        if (width <= 0)
        {
            return L"";
        }

        const int limit = width - kDotsWidth;
        std::wstring result;
        int usedWidth = 0;

        for (wchar_t ch : path)
        {
            const int chWidth = IsKoreanCell(ch) ? 2 : 1;
            if (usedWidth + chWidth > limit)
            {
                break;
            }

            result.push_back(ch);
            usedWidth += chWidth;
        }

        if (usedWidth < GetTextWidth(path))
        {
            result += L"...";
        }

        return result;
    }

    /*
    * 최대 width 기준 잘라서 아래 lines 로 넘어가서 나머지 출력
    lines[0] = C:\Windows\Sys
    lines[1] = tem32
    */
    static std::vector<std::wstring> WrapText(const std::wstring& text, int width, int maxLines)
    {
        std::vector<std::wstring> lines;
        if (width <= 0 || maxLines <= 0)
        {
            return lines;
        }

        size_t index = 0;

        // 최대 출력 줄 수만큼 path를 나눔
        for (int lineCount = 0; lineCount < maxLines && index < text.size(); lineCount++)
        {
            std::wstring line;
            int usedWidth = 0;

            // 한 줄에 들어갈 수 있는 너비까지만 글자를 담음
            while (index < text.size())
            {
                const wchar_t ch = text[index];
                const int chWidth = IsKoreanCell(ch) ? 2 : 1;

                if (usedWidth + chWidth > width)
                {
                    break;
                }

                line.push_back(ch);
                usedWidth += chWidth;
                index++;
            }

            if (line.empty())
            {
                break;
            }

            lines.push_back(line);
        }

        return lines;
    }



    static std::wstring FormatTime(uint64_t durationMs)
    {
        const uint64_t totalSeconds = durationMs / 1000;
        const uint64_t hours = totalSeconds / 3600;
        const uint64_t minutes = (totalSeconds % 3600) / 60;
        const uint64_t seconds = totalSeconds % 60;

        wchar_t buffer[32] = {};
        swprintf_s(buffer, L"%02llu:%02llu:%02llu", hours, minutes, seconds);
        return buffer;
    }

    static std::wstring FormatElapsedTime(uint64_t startTick)
    {
        const uint64_t durationMs = (startTick == 0) ? 0 : (GetTickCount64() - startTick);
        return FormatTime(durationMs);
    }

    static int GetValueWidth()
    {
        const int width = Renderer_GetWidth() - kValueX - 1;
        return (width > 0) ? width : 0;
    }

    static std::wstring GetModeText(ScanMode mode)
    {
        switch (mode)
        {
        case ScanMode::None: return L"None";
        case ScanMode::Quick: return ConfigData::Ui::kModeTexts[0];
        case ScanMode::Basic: return ConfigData::Ui::kModeTexts[1];
        case ScanMode::Full: return ConfigData::Ui::kModeTexts[2];
        default: return L"Unknown";
        }
    }

    static std::wstring GetLevelText(ResultLevel level)
    {
        return level == ResultLevel::Detected ? L"Detected" : L"Suspicious";
    }

    static std::wstring GetFileNameText(const std::wstring& path)
    {
        if (path.empty())
        {
            return L"Unknown";
        }

        const size_t pos = path.find_last_of(L"\\/");
        if (pos == std::wstring::npos || pos + 1 >= path.size())
        {
            return path;
        }

        return path.substr(pos + 1);
    }

    static void DrawResultFrame()
    {
        TextEntry entries[] =
        {
            { kLabelX, kBodyStartY + 1, L"Mode      :" },
            { kLabelX, kBodyStartY + 2, L"Detected  :" },
            { kLabelX, kBodyStartY + 3, L"Suspicious:" },
            { kLabelX, kBodyStartY + 4, L"Cleaned   :" },
            { kLabelX, kBodyStartY + 6, L"Level     :" },
            { kLabelX, kBodyStartY + 7, L"Score     :" },
            { kLabelX, kBodyStartY + 8, L"Threat    :" },
            { kLabelX, kBodyStartY + 9, L"File      :" },
            { kLabelX, kResultPathStartY, L"Path      :" },
            { kLabelX, kResultRuleStartY - 1, L"Matched Rules" },
            { -1, kBodyStartY + 19, L"[Y] Delete    [N] Skip    [Q] Quit" }
        };

        Renderer_Clear(kBodyStartY, Renderer_GetBottom());
        Renderer_Write(entries, _countof(entries));
        gCurrentPage = UiPage::Result;
    }

    static void DrawResultHeader(const ViewResult& view, const ViewItem& item, int index)
    {
        const int valueWidth = GetValueWidth();
        const int total = static_cast<int>(view.items.size());
        const std::wstring fileText = std::wstring(L"[") + std::to_wstring(index + 1) + L" / " + std::to_wstring(total) + L"] " + GetFileNameText(item.path);

        TextEntry entries[] =
        {
            { kValueX, kBodyStartY + 1, FormatText(GetModeText(view.mode), 12) },
            { kValueX, kBodyStartY + 2, FormatText(std::to_wstring(view.count.detected), 12) },
            { kValueX, kBodyStartY + 3, FormatText(std::to_wstring(view.count.suspicious), 12) },
            { kValueX, kBodyStartY + 4, FormatText(std::to_wstring(view.cleaned), 12) },
            { kValueX, kBodyStartY + 6, FormatText(GetLevelText(item.level), 12) },
            { kValueX, kBodyStartY + 7, FormatText(std::to_wstring(item.score), 12) },
            { kValueX, kBodyStartY + 8, FormatText(item.name, valueWidth) },
            { kValueX, kBodyStartY + 9, FormatText(fileText, valueWidth) }
        };

        Renderer_Write(entries, _countof(entries));
    }

    static void DrawResultPath(const std::wstring& path)
    {
        const int pathWidth = Renderer_GetWidth() - kValueX - 1;
        const int maxLines = kResultPathEndY - kResultPathStartY + 1;

        Renderer_Clear(kResultPathStartY, kResultPathEndY);

        const std::vector<std::wstring> lines = WrapText(path, pathWidth, maxLines);

        for (int i = 0; i < static_cast<int>(lines.size()); i++)
        {
            TextEntry entry = { kValueX, kResultPathStartY + i, lines[i] };
            Renderer_Write(&entry, 1);
        }
    }

    static void DrawResultRules(const std::vector<std::wstring>& rules)
    {
        const int valueWidth = GetValueWidth();
        const int maxLines = kResultRuleEndY - kResultRuleStartY + 1;
        const int total = static_cast<int>(rules.size());

        Renderer_Clear(kResultRuleStartY, kResultRuleEndY);

        for (int i = 0; i < maxLines && i < total; i++)
        {
            const bool lastLine = (i == maxLines - 1);
            const bool hasMore = (total > maxLines);

            std::wstring text;
            if (lastLine && hasMore)
            {
                text = L"+" + std::to_wstring(total - i) + L" more";
            }
            else
            {
                text = L"- " + rules[i];
            }

            TextEntry entry = { kValueX, kResultRuleStartY + i, FormatLine(text, valueWidth, true) };
            Renderer_Write(&entry, 1);
        }
    }
}

bool InitConsoleUi()
{
    SetConsoleOutputCP(65001);
    SetConsoleTitleW(L"CryptoniteAV");
    system("cls");

    if (!Renderer_Init())
    {
        return false;
    }

    CONSOLE_CURSOR_INFO cursorInfo = {};
    cursorInfo.dwSize = 1;
    cursorInfo.bVisible = FALSE;
    SetConsoleCursorInfo(GetStdHandle(STD_OUTPUT_HANDLE), &cursorInfo);

    std::vector<TextEntry> logoEntries;
    logoEntries.reserve(kHeaderHeight);
    for (int i = 0; i < kHeaderHeight; ++i)
    {
        logoEntries.push_back({ -1, i, ConfigData::Ui::kLogo[i] });
    }

    Renderer_Write(logoEntries.data(), logoEntries.size());
    Renderer_Clear(kBodyStartY, Renderer_GetBottom());
    gCurrentPage = UiPage::Startup;
    return true;
}

void ShowStartupStep(UiStep step, const char* prefix, const Status& status)
{
    if (gCurrentPage != UiPage::Startup)
    {
        Renderer_Clear(kBodyStartY, Renderer_GetBottom());
        gCurrentPage = UiPage::Startup;
    }

    const wchar_t* mark = status.ok ? L"[v] " : L"[x] ";
    TextEntry stepEntry[] =
    {
        { -1, kBodyStartY + static_cast<int>(step), std::wstring(mark) + ConfigData::Ui::kStepTexts[static_cast<int>(step)] }
    };
    Renderer_Write(stepEntry, _countof(stepEntry));

    Renderer_Clear(kStartupErrorY, kStartupErrorY);
    if (!status.ok)
    {
        std::string errorText = prefix ? prefix : "status";
        errorText += " error: ";
        errorText += status.message;

        TextEntry errorEntry[] =
        {
            { -1, kStartupErrorY, Utf8ToWString(errorText) }
        };
        Renderer_Write(errorEntry, _countof(errorEntry));
    }
}

void ShowMenuPage()
{
    TextEntry entries[] =
    {
        { -1, kBodyStartY + 1, L"[1] Quick Scan" },
        { -1, kBodyStartY + 2, L"[2] Basic Scan" },
        { -1, kBodyStartY + 3, L"[3] Full Scan" },
        { -1, kBodyStartY + 5, L"[0] Exit" },
        { -1, kBodyStartY + 14, L"Select scan mode" }
    };

    Renderer_Clear(kBodyStartY, Renderer_GetBottom());
    Renderer_Write(entries, _countof(entries));
    gCurrentPage = UiPage::Menu;
}

void ShowScanPage(const ViewStatus& state)
{
    if (gCurrentPage != UiPage::Scan)
    {
        Renderer_Clear(kBodyStartY, Renderer_GetBottom());
        gCurrentPage = UiPage::Scan;
    }

    const int valueWidth = GetValueWidth();

    TextEntry entries[] =
    {
        { kLabelX, kBodyStartY + 1, std::wstring(L"Mode      : ") + FormatText(GetModeText(state.mode), valueWidth) },
        { kLabelX, kBodyStartY + 2, std::wstring(L"Phase     : ") + FormatText(state.phase.empty() ? L"Preparing" : state.phase, valueWidth) },
        { kLabelX, kBodyStartY + 3, std::wstring(L"Path      : ") + FormatPath(state.currentPath, valueWidth) },
        { kLabelX, kBodyStartY + 5, std::wstring(L"Scanned   : ") + FormatText(std::to_wstring(state.count.scanned), 12) },
        { kLabelX, kBodyStartY + 6, std::wstring(L"Detected  : ") + FormatText(std::to_wstring(state.count.detected), 12) },
        { kLabelX, kBodyStartY + 7, std::wstring(L"Suspicious: ") + FormatText(std::to_wstring(state.count.suspicious), 12) },
        { kLabelX, kBodyStartY + 8, std::wstring(L"Time      : ") + FormatText(FormatElapsedTime(state.startTick), 12) }
    };
    Renderer_Write(entries, _countof(entries));
}

void ShowResultPage(const ViewResult& view, int index)
{
    const ViewItem& item = view.items[index];

    if (gCurrentPage != UiPage::Result)
    {
        DrawResultFrame();
    }

    DrawResultHeader(view, item, index);
    DrawResultPath(item.path);
    DrawResultRules(item.rules);
}

void ShowSummaryPage(const ViewResult& view)
{
    const int reportWidth = Renderer_GetWidth() - kReportMargin;
    const size_t totalFindings = view.count.detected + view.count.suspicious;
    const wchar_t* note = (totalFindings == 0) ? L"No threats were found." : L"Scan completed.";
    const std::wstring reportLine = std::wstring(L"Report    : ") + ClipPath(view.reportPath, reportWidth);

    TextEntry entries[] =
    {
        { -1, kBodyStartY + 1, L"Scan Summary" },
        { kSummaryX, kBodyStartY + 3, L"Scanned     : " + std::to_wstring(view.count.scanned) },
        { kSummaryX, kBodyStartY + 4, L"Detected    : " + std::to_wstring(view.count.detected) },
        { kSummaryX, kBodyStartY + 5, L"Suspicious  : " + std::to_wstring(view.count.suspicious) },
        { kSummaryX, kBodyStartY + 6, L"Cleaned     : " + std::to_wstring(view.cleaned) },
        { kSummaryX, kBodyStartY + 7, L"Time        : " + FormatTime(view.durationMs) },
        { -1, kBodyStartY + 10, reportLine },
        { -1, kBodyStartY + 13, note },
        { -1, kBodyStartY + 15, L"Press any key to return to menu..." }
    };

    Renderer_Clear(kBodyStartY, Renderer_GetBottom());
    Renderer_Write(entries, _countof(entries));
    gCurrentPage = UiPage::Summary;
}

void ShowScanErrorPage(const Status& status, const ViewResult& view)
{
    const int reportWidth = Renderer_GetWidth() - kReportMargin;
    const std::wstring message = Utf8ToWString(status.message.empty() ? "scan failed" : status.message);
    const std::wstring reportLine = view.reportPath.empty()
        ? L"Report    : -"
        : std::wstring(L"Report    : ") + ClipPath(view.reportPath, reportWidth);

    TextEntry entries[] =
    {
        { -1, kBodyStartY + 1, L"Scan Error" },
        { kSummaryX, kBodyStartY + 3, L"Message    : " + message },
        { kSummaryX, kBodyStartY + 5, L"Scanned    : " + std::to_wstring(view.count.scanned) },
        { kSummaryX, kBodyStartY + 6, L"Detected   : " + std::to_wstring(view.count.detected) },
        { kSummaryX, kBodyStartY + 7, L"Suspicious : " + std::to_wstring(view.count.suspicious) },
        { kSummaryX, kBodyStartY + 8, L"Time       : " + FormatTime(view.durationMs) },
        { -1, kBodyStartY + 11, reportLine },
        { -1, kBodyStartY + 15, L"Press any key to return to menu..." }
    };

    Renderer_Clear(kBodyStartY, Renderer_GetBottom());
    Renderer_Write(entries, _countof(entries));
    gCurrentPage = UiPage::Summary;
}
