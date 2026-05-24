#include "UpdateStorage.h"

#include <Windows.h>
#include <ShlObj.h>
#include <shellapi.h>

#include <filesystem>

#pragma comment(lib, "Shell32.lib")

enum PathFlag
{
    None = 0,
    Dir,
    File,
};

static PathFlag GetPathFlag(const std::wstring& path)
{
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES)
    {
        return None;
    }

    if (attr & FILE_ATTRIBUTE_DIRECTORY)
    {
        return Dir;
    }

    return File;
}

static bool DirExists(const std::wstring& dirPath)
{
    return GetPathFlag(dirPath) == Dir;
}

static bool IsYarFile(const std::filesystem::directory_entry& entry)
{
    std::error_code error;
    return entry.is_regular_file(error) && !error && entry.path().extension() == L".yar";
}

namespace UpdateStorage
{
    bool FileExists(const std::wstring& filePath)
    {
        return GetPathFlag(filePath) == File;
    }

    bool HasYarFile(const std::wstring& dirPath)
    {
        std::error_code error;
        const std::filesystem::path dir(dirPath);
        if (!std::filesystem::exists(dir, error) || !std::filesystem::is_directory(dir, error))
        {
            return false;
        }

        for (const auto& entry : std::filesystem::recursive_directory_iterator(dir, std::filesystem::directory_options::skip_permission_denied, error))
        {
            if (error)
            {
                error.clear();
                continue;
            }

            if (IsYarFile(entry))
            {
                return true;
            }
        }

        return false;
    }

    Status DeleteDir(const std::wstring& dirPath)
    {
        if (!DirExists(dirPath))
        {
            return OkStatus();
        }

        std::wstring doubleNullPath = dirPath;
        doubleNullPath.append(2, L'\0');

        SHFILEOPSTRUCTW fileOperation = {};
        fileOperation.wFunc = FO_DELETE;
        fileOperation.pFrom = doubleNullPath.c_str();
        fileOperation.fFlags = FOF_NO_UI | FOF_NOCONFIRMATION | FOF_SILENT;

        if (SHFileOperationW(&fileOperation) != 0 || fileOperation.fAnyOperationsAborted)
        {
            return ErrorStatus(ErrorCode::DirectoryDeleteFailed, "directory delete failed");
        }

        return OkStatus();
    }

    // 디렉토리가 존재하지 않으면 생성, 이미 존재하면 성공 반환 
    Status CreateDir(const std::wstring& dirPath)
    {
        int result = SHCreateDirectoryExW(NULL, dirPath.c_str(), NULL);
        if (result == ERROR_SUCCESS || result == ERROR_FILE_EXISTS || result == ERROR_ALREADY_EXISTS)
        {
            return OkStatus();
        }

        return ErrorStatus(ErrorCode::DirectoryCreateFailed, "directory create failed");
    }

    Status UnzipFile(const std::wstring& zipPath, const std::wstring& destDir)
    {
        std::wstring command =
            L"powershell -NoProfile -Command Expand-Archive -Force '" +
            zipPath +
            L"' '" +
            destDir +
            L"'";

        STARTUPINFOW startupInfo = {};
        PROCESS_INFORMATION processInfo = {};
        startupInfo.cb = sizeof(startupInfo);

        LPWSTR commandLine = &command[0];
        if (!CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startupInfo, &processInfo))
        {
            return ErrorStatus(ErrorCode::ExtractFailed, "extract start failed");
        }

        WaitForSingleObject(processInfo.hProcess, INFINITE);

        DWORD exitCode = 0;
        GetExitCodeProcess(processInfo.hProcess, &exitCode);

        CloseHandle(processInfo.hProcess);
        CloseHandle(processInfo.hThread);

        if (exitCode != 0)
        {
            return ErrorStatus(ErrorCode::ExtractFailed, "extract failed");
        }

        return OkStatus();
    }

    Status ReplaceDir(const std::wstring& sourceDir, const std::wstring& destDir)
    {
        Status status = DeleteDir(destDir);
        if (!status.ok)
        {
            return status;
        }

        if (!MoveFileExW(sourceDir.c_str(), destDir.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH))
        {
            return ErrorStatus(ErrorCode::DirectoryMoveFailed, "directory move failed");
        }

        return OkStatus();
    }

    Status CopyDir(const std::wstring& sourceDir, const std::wstring& destDir)
    {
        Status status = CreateDir(destDir);
        if (!status.ok)
        {
            return status;
        }

        std::wstring searchPattern = sourceDir + L"\\*";
        WIN32_FIND_DATAW findData = {};
        HANDLE findHandle = FindFirstFileW(searchPattern.c_str(), &findData);
        if (findHandle == INVALID_HANDLE_VALUE)
        {
            return ErrorStatus(ErrorCode::FileReadFailed, "directory read failed");
        }

        do
        {
            const wchar_t* fileName = findData.cFileName;
            if (wcscmp(fileName, L".") == 0 || wcscmp(fileName, L"..") == 0)
            {
                continue;
            }

            std::wstring sourcePath = sourceDir + L"\\" + fileName;
            std::wstring targetPath = destDir + L"\\" + fileName;

            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            {
                status = CopyDir(sourcePath, targetPath);
                if (!status.ok)
                {
                    FindClose(findHandle);
                    return status;
                }
            }
            else
            {
                if (!CopyFileW(sourcePath.c_str(), targetPath.c_str(), FALSE))
                {
                    FindClose(findHandle);
                    return ErrorStatus(ErrorCode::FileCopyFailed, "file copy failed");
                }
            }
        } while (FindNextFileW(findHandle, &findData));

        FindClose(findHandle);
        return OkStatus();
    }

}





