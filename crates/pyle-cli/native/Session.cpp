// Build with MSVC, Windows SDK 10.0.22000 or newer and C++/WinRT.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wtsapi32.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.UI.h>
#include <userconsentverifierinterop.h>
#include <cstdio>
#include <string_view>

#pragma comment(lib, "windowsapp.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "user32.lib")
using namespace winrt::Windows::Security::Credentials::UI;

static bool active() {
    LPWSTR buffer = nullptr;
    DWORD size = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                     WTSSessionInfoEx, &buffer, &size)) return false;
    auto info = reinterpret_cast<WTSINFOEXW*>(buffer);
    bool ok = size >= sizeof(WTSINFOEXW) && info->Level == 1 &&
              info->Data.WTSInfoExLevel1.SessionState == WTSActive &&
              info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
    WTSFreeMemory(buffer);
    return ok;
}

static LRESULT CALLBACK events(HWND window, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_CLOSE || msg == WM_ENDSESSION ||
        (msg == WM_POWERBROADCAST && w == PBT_APMSUSPEND) ||
        (msg == WM_WTSSESSION_CHANGE &&
         (w == WTS_SESSION_LOCK || w == WTS_SESSION_LOGOFF ||
          w == WTS_CONSOLE_DISCONNECT || w == WTS_REMOTE_DISCONNECT))) ExitProcess(1);
    return DefWindowProcW(window, msg, w, l);
}

static bool pump() {
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        if (msg.message == WM_QUIT) return false;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return active();
}

int main(int argc, char** argv) try {
    if (argc != 3 && argc != 4) return 2;
    std::string_view mode(argv[1]), watch(argv[2]);
    if ((mode != "verify" && mode != "skip") || (watch != "watch" && watch != "once")) return 2;
    winrt::init_apartment();
    WNDCLASSW cls{};
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.lpfnWndProc = events;
    cls.lpszClassName = L"PyleSession";
    if (!RegisterClassW(&cls)) return 1;
    auto window = CreateWindowW(cls.lpszClassName, L"Unlock pyle-agent for database access",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 420, 100,
        nullptr, nullptr, cls.hInstance, nullptr);
    if (!window || !WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) || !active()) return 1;
    if (mode == "verify") {
        ShowWindow(window, SW_SHOW);
        SetForegroundWindow(window);
        auto factory = winrt::get_activation_factory<UserConsentVerifier, IUserConsentVerifierInterop>();
        winrt::Windows::Foundation::IAsyncOperation<UserConsentVerificationResult> operation{nullptr};
        auto prompt = argc == 4 ? winrt::to_hstring(std::string_view(argv[3]))
                                : winrt::hstring(L"Unlock pyle-agent for database access");
        winrt::check_hresult(factory->RequestVerificationForWindowAsync(window,
            static_cast<HSTRING>(winrt::get_abi(prompt)), winrt::guid_of<decltype(operation)>(),
            winrt::put_abi(operation)));
        while (operation.Status() == winrt::Windows::Foundation::AsyncStatus::Started) {
            if (!pump()) return 1;
            MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
        }
        if (operation.GetResults() != UserConsentVerificationResult::Verified) return 1;
        ShowWindow(window, SW_HIDE);
    }
    if (!pump() || std::fwrite("READY", 1, 5, stdout) != 5 || std::fflush(stdout)) return 1;
    if (watch == "once") return 0;
    while (pump()) MsgWaitForMultipleObjects(0, nullptr, FALSE, 1000, QS_ALLINPUT);
    return 1;
} catch (...) {
    return 1;
}
