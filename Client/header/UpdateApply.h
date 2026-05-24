#pragma once

#include "AppStatus.h"

namespace UpdateApply
{
    bool IsUpdateMode(int argc, wchar_t* argv[]);
    Status Execute(int argc, wchar_t* argv[]);
}

