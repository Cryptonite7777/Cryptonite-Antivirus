#pragma once

#include <cstddef>
#include <Windows.h>
#include <string>

struct TextEntry
{
    int x;
    int y;
    std::wstring text;
};

bool Renderer_Init();
void Renderer_Write(const TextEntry* entries, size_t count);
void Renderer_Clear(int fromY, int toY);
int Renderer_GetWidth();
int Renderer_GetBottom();

