@echo off
set GPP=%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\g++.exe
set SRC=main.cpp
set OUT=%TEMP%\cs2esp_new.exe
set DEST=cs2esp.exe

echo [wqlete] Derleniyor...
"%GPP%" -std=c++17 -O2 -mwindows -static -static-libgcc -static-libstdc++ ^
    %SRC% -o %OUT% -ldwmapi -lpsapi -lmsimg32

if %ERRORLEVEL% == 0 (
    copy /Y %OUT% %DEST% > nul
    echo [wqlete] BUILD OK -- %DEST% hazir
) else (
    echo [wqlete] BUILD FAIL
)
pause
