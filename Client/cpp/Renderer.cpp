#include "Renderer.h"

namespace
{
    static HANDLE gOutput = NULL;
    static int gBottom = 40;
    static int gWidth = 120;
    constexpr int kDefaultConsoleWidth = 120;
}

bool Renderer_Init()
{
    gOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    if (gOutput == INVALID_HANDLE_VALUE)
    {
        gOutput = NULL;
        return false;
    }

    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (GetConsoleScreenBufferInfo(gOutput, &info))
    {
        gBottom = info.srWindow.Bottom;
        gWidth = info.srWindow.Right - info.srWindow.Left + 1;
    }
    else
    {
        gWidth = kDefaultConsoleWidth;
    }

    return true;
}

void Renderer_Write(const TextEntry* entries, size_t count)
{
    if (!gOutput || !entries || count == 0)
    {
        return;
    }

    const int width = gWidth;

    for (size_t i = 0; i < count; ++i)
    {
        int x = entries[i].x;
        if (x == -1) // center 처리
        {
            const int textWidth = static_cast<int>(entries[i].text.size());
            x = (width > textWidth) ? (width - textWidth) / 2 : 0;
        }

        COORD pos{ static_cast<SHORT>(x), static_cast<SHORT>(entries[i].y) };
        SetConsoleCursorPosition(gOutput, pos);
        WriteConsoleW(gOutput, entries[i].text.c_str(), static_cast<DWORD>(entries[i].text.size()), nullptr, nullptr);
    }
}

void Renderer_Clear(int fromY, int toY)
{
    if (!gOutput || toY < fromY)
    {
        return;
    }

    const DWORD width = static_cast<DWORD>(gWidth);
    DWORD written = 0;

    for (int y = fromY; y <= toY; ++y)
    {
        COORD pos{ 0, static_cast<SHORT>(y) };
        FillConsoleOutputCharacterW(gOutput, L' ', width, pos, &written);
    }
}

int Renderer_GetWidth()
{
    if (!gOutput)
    {
        return kDefaultConsoleWidth;
    }

    return gWidth;
}

int Renderer_GetBottom()
{
    return gBottom;
}


