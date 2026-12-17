#include "win32_window.h"

#include <dwmapi.h>
#include <flutter_windows.h>
#include <shellapi.h>
#include <shobjidl_core.h>

#include "resource.h"

#include <cstdlib> // for getenv and _putenv
#include <cstring> // for strcmp
#include <string> // for std::wstring

namespace {

constexpr const wchar_t kWindowClassName[] = L"FLUTTER_RUNNER_WIN32_WINDOW";

// The number of Win32Window objects that currently exist.
static int g_active_window_count = 0;

// Static variable to hold the custom icon (needs cleanup on exit)
static HICON g_custom_icon_ = nullptr;

// Try to load icon from data\flutter_assets\assets\icon.ico if it exists.
// Returns nullptr if the file doesn't exist or can't be loaded.
HICON LoadCustomIcon() {
  if (g_custom_icon_ != nullptr) {
    return g_custom_icon_;
  }
  wchar_t exe_path[MAX_PATH];
  if (!GetModuleFileNameW(nullptr, exe_path, MAX_PATH)) {
    return nullptr;
  }

  std::wstring icon_path = exe_path;
  size_t last_slash = icon_path.find_last_of(L"\\/");
  if (last_slash == std::wstring::npos) {
    return nullptr;
  }

  icon_path = icon_path.substr(0, last_slash + 1);
  icon_path += L"data\\flutter_assets\\assets\\icon.ico";

  // Check file attributes - reject if missing, directory, or reparse point (symlink/junction)
  DWORD file_attr = GetFileAttributesW(icon_path.c_str());
  if (file_attr == INVALID_FILE_ATTRIBUTES ||
      (file_attr & FILE_ATTRIBUTE_DIRECTORY) ||
      (file_attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
    return nullptr;
  }

  g_custom_icon_ = (HICON)LoadImageW(
      nullptr, icon_path.c_str(), IMAGE_ICON, 0, 0,
      LR_LOADFROMFILE | LR_DEFAULTSIZE);
  return g_custom_icon_;
}

// The frame the title bar draws, at the size it actually draws it.
//
// A window class only carries hIcon, which is the 32 px frame, so with nothing
// else set Windows shrinks that down to 16 px by itself - and that scaling is
// what used to wash the logo's thin blue outer ring away, leaving a plain
// orange blob in the title bar. Loading the icon group's own 16 px frame keeps
// the design intact.
HICON LoadSmallIcon() {
  HICON custom_icon = LoadCustomIcon();
  if (custom_icon != nullptr) {
    return custom_icon;
  }
  return (HICON)LoadImage(GetModuleHandle(nullptr),
                          MAKEINTRESOURCE(IDI_APP_ICON), IMAGE_ICON,
                          GetSystemMetrics(SM_CXSMICON),
                          GetSystemMetrics(SM_CYSMICON), 0);
}

using EnableNonClientDpiScaling = BOOL __stdcall(HWND hwnd);

// Scale helper to convert logical scaler values to physical using passed in
// scale factor
int Scale(int source, double scale_factor) {
  return static_cast<int>(source * scale_factor);
}

// Dynamically loads the |EnableNonClientDpiScaling| from the User32 module.
// This API is only needed for PerMonitor V1 awareness mode.
void EnableFullDpiSupportIfAvailable(HWND hwnd) {
  HMODULE user32_module = LoadLibraryA("User32.dll");
  if (!user32_module) {
    return;
  }
  auto enable_non_client_dpi_scaling =
      reinterpret_cast<EnableNonClientDpiScaling*>(
          GetProcAddress(user32_module, "EnableNonClientDpiScaling"));
  if (enable_non_client_dpi_scaling != nullptr) {
    enable_non_client_dpi_scaling(hwnd);
    FreeLibrary(user32_module);
  }
}

// Ask DWM for the Windows 11 rounded window corners. The attribute and its
// values only exist from Windows 11 build 22000 on, so define them locally and
// let the call fail harmlessly (E_INVALIDARG) on older systems, where the
// window simply keeps its square corners.
void EnableRoundedCornersIfAvailable(HWND window) {
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
  // DWM_WINDOW_CORNER_PREFERENCE: 0 default, 1 do not round, 2 round,
  // 3 round small. A normal top level window wants 2.
  const DWORD preference = 2;
  DwmSetWindowAttribute(window, DWMWA_WINDOW_CORNER_PREFERENCE, &preference,
                        sizeof(preference));
}

// ---------------------------------------------------------------------------
// ScanRDP: close-to-tray for the main window.
//
// The window manager plugin can swallow WM_CLOSE before it reaches
// Win32Window::MessageHandler, and its prevent-close flag is not reliably in
// effect here, so the behaviour is implemented at this level instead. The quit
// path deliberately uses DestroyWindow rather than WM_CLOSE so no plugin can
// intercept it.
//
// Menu labels are written with \u escapes: this file is compiled with /WX under
// code page 936, where a literal non-ASCII character is a hard error.
// ---------------------------------------------------------------------------

constexpr UINT kTrayCallbackMessage = WM_APP + 1;
constexpr UINT kTrayCmdShow = 40001;
constexpr UINT kTrayCmdQuit = 40002;
constexpr UINT kTrayIconId = 1;

HWND g_tray_window = nullptr;
UINT g_taskbar_created = 0;

void AddTrayIcon(HWND window) {
  NOTIFYICONDATAW nid = {};
  nid.cbSize = sizeof(nid);
  nid.hWnd = window;
  nid.uID = kTrayIconId;
  nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  nid.uCallbackMessage = kTrayCallbackMessage;
  nid.hIcon = LoadIconW(GetModuleHandleW(nullptr),
                        MAKEINTRESOURCEW(IDI_APP_ICON));
  wcscpy_s(nid.szTip, L"ScanRDP");
  Shell_NotifyIconW(NIM_ADD, &nid);
}

void RemoveTrayIcon(HWND window) {
  NOTIFYICONDATAW nid = {};
  nid.cbSize = sizeof(nid);
  nid.hWnd = window;
  nid.uID = kTrayIconId;
  Shell_NotifyIconW(NIM_DELETE, &nid);
}

void ShowMainWindow(HWND window) {
  ShowWindow(window, SW_RESTORE);
  SetForegroundWindow(window);
}

void ShowTrayMenu(HWND window) {
  HMENU menu = CreatePopupMenu();
  if (menu == nullptr) {
    return;
  }
  // "Show main window"
  AppendMenuW(menu, MF_STRING, kTrayCmdShow, L"\u663E\u793A\u4E3B\u7A97\u53E3");
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  // "Quit"
  AppendMenuW(menu, MF_STRING, kTrayCmdQuit, L"\u9000\u51FA");

  POINT pt;
  GetCursorPos(&pt);
  // Required, otherwise the menu stays up after the user clicks elsewhere.
  SetForegroundWindow(window);
  TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, window, nullptr);
  DestroyMenu(menu);
  PostMessageW(window, WM_NULL, 0, 0);
}

// WM_COMMAND from the tray menu. Split out so the same path can be exercised
// without a mouse.
void HandleTrayCommand(HWND window, UINT command) {
  if (command == kTrayCmdShow) {
    ShowMainWindow(window);
  } else if (command == kTrayCmdQuit) {
    RemoveTrayIcon(window);
    g_tray_window = nullptr;
    // DestroyWindow, not WM_CLOSE: a plugin delegate could swallow WM_CLOSE
    // and the app would never exit.
    DestroyWindow(window);
  }
}

}  // namespace

// Manages the Win32Window's window class registration.
class WindowClassRegistrar {
 public:
  ~WindowClassRegistrar() = default;

  // Returns the singleton registrar instance.
  static WindowClassRegistrar* GetInstance() {
    if (!instance_) {
      instance_ = new WindowClassRegistrar();
    }
    return instance_;
  }

  // Returns the name of the window class, registering the class if it hasn't
  // previously been registered.
  const wchar_t* GetWindowClass();

  // Unregisters the window class. Should only be called if there are no
  // instances of the window.
  void UnregisterWindowClass();

 private:
  WindowClassRegistrar() = default;

  static WindowClassRegistrar* instance_;

  bool class_registered_ = false;
};

WindowClassRegistrar* WindowClassRegistrar::instance_ = nullptr;

const wchar_t* WindowClassRegistrar::GetWindowClass() {
  if (!class_registered_) {
    WNDCLASS window_class{};
    window_class.hCursor = LoadCursor(nullptr, IDC_ARROW);
    window_class.lpszClassName = kWindowClassName;
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.cbClsExtra = 0;
    window_class.cbWndExtra = 0;
    window_class.hInstance = GetModuleHandle(nullptr);
    
    // Try to load icon from data\flutter_assets\assets\icon.ico if it exists
    HICON custom_icon = LoadCustomIcon();
    if (custom_icon != nullptr) {
      window_class.hIcon = custom_icon;
    } else {
      window_class.hIcon =
          LoadIcon(window_class.hInstance, MAKEINTRESOURCE(IDI_APP_ICON));
    }
    
    window_class.hbrBackground = 0;
    window_class.lpszMenuName = nullptr;
    window_class.lpfnWndProc = Win32Window::WndProc;
    RegisterClass(&window_class);
    class_registered_ = true;
  }
  return kWindowClassName;
}

void WindowClassRegistrar::UnregisterWindowClass() {
  UnregisterClass(kWindowClassName, nullptr);
  class_registered_ = false;
  
  // Clean up the custom icon if it was loaded
  if (g_custom_icon_ != nullptr) {
    DestroyIcon(g_custom_icon_);
    g_custom_icon_ = nullptr;
  }
}

Win32Window::Win32Window() {
  ++g_active_window_count;
}

Win32Window::~Win32Window() {
  --g_active_window_count;
  Destroy();
}

bool Win32Window::CreateAndShow(const std::wstring& title,
                                const Point& origin,
                                const Size& size, bool showOnTaskBar) {
  Destroy();

  const wchar_t* window_class =
      WindowClassRegistrar::GetInstance()->GetWindowClass();

  const POINT target_point = {static_cast<LONG>(origin.x),
                              static_cast<LONG>(origin.y)};
  HMONITOR monitor = MonitorFromPoint(target_point, MONITOR_DEFAULTTONEAREST);
  UINT dpi = FlutterDesktopGetDpiForMonitor(monitor);
  double scale_factor = dpi / 96.0;

  HWND window = CreateWindow(
      window_class, title.c_str(), WS_OVERLAPPEDWINDOW,
      Scale(origin.x, scale_factor), Scale(origin.y, scale_factor),
      Scale(size.width, scale_factor), Scale(size.height, scale_factor),
      nullptr, nullptr, GetModuleHandle(nullptr), this);

  if (!window) {
    return false;
  }

  // The title bar draws the small icon; hand it the 16 px frame explicitly.
  HICON small_icon = LoadSmallIcon();
  if (small_icon != nullptr) {
    SendMessage(window, WM_SETICON, ICON_SMALL, (LPARAM)small_icon);
  }

  EnableRoundedCornersIfAvailable(window);

  if (close_to_tray_) {
    // Explorer broadcasts this when the taskbar is recreated; the icon has to
    // be added again or it is gone until the app restarts.
    g_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    AddTrayIcon(window);
    g_tray_window = window;
  }

  if (!showOnTaskBar) {
    // hide from taskbar
    HRESULT hr;
    ITaskbarList* pTaskbarList;
    hr = CoCreateInstance(CLSID_TaskbarList, NULL, CLSCTX_INPROC_SERVER,IID_ITaskbarList,(void**)&pTaskbarList);
    if (FAILED(hr)) {
        return false;
    }
    hr = pTaskbarList->HrInit();
    hr = pTaskbarList->DeleteTab(window);
    hr = pTaskbarList->Release();
  }

  return OnCreate();
}

static void trySetWindowForeground(HWND window) {
    char* value = nullptr;
    size_t size = 0;
    // Use _dupenv_s to safely get the environment variable
    _dupenv_s(&value, &size, "SET_FOREGROUND_WINDOW");

    if (value != nullptr) {
        // Correctly compare the value with "1"
        if (strcmp(value, "1") == 0) {
            // Clear the environment variable
            _putenv("SET_FOREGROUND_WINDOW=");
            // Set the window to foreground
            SetForegroundWindow(window);
        }
        // Free the duplicated string
        free(value);
    }
}

// static
LRESULT CALLBACK Win32Window::WndProc(HWND const window,
                                      UINT const message,
                                      WPARAM const wparam,
                                      LPARAM const lparam) noexcept {
  if (message == WM_NCCREATE) {
    auto window_struct = reinterpret_cast<CREATESTRUCT*>(lparam);
    SetWindowLongPtr(window, GWLP_USERDATA,
                     reinterpret_cast<LONG_PTR>(window_struct->lpCreateParams));

    auto that = static_cast<Win32Window*>(window_struct->lpCreateParams);
    EnableFullDpiSupportIfAvailable(window);
    that->window_handle_ = window;
    trySetWindowForeground(window);
  } else if (Win32Window* that = GetThisFromHandle(window)) {
    return that->MessageHandler(window, message, wparam, lparam);
  }

  return DefWindowProc(window, message, wparam, lparam);
}

LRESULT
Win32Window::MessageHandler(HWND hwnd,
                            UINT const message,
                            WPARAM const wparam,
                            LPARAM const lparam) noexcept {
  switch (message) {
    case WM_DESTROY:
      if (g_tray_window == hwnd) {
        RemoveTrayIcon(hwnd);
        g_tray_window = nullptr;
      }
      window_handle_ = nullptr;
      Destroy();
      if (quit_on_close_) {
        PostQuitMessage(0);
      }
      return 0;

    // ScanRDP: closing the main window hides it; the process keeps running and
    // the tray icon brings it back. Alt+F4 and the self-drawn close button
    // (window_manager posts WM_SYSCOMMAND / SC_CLOSE) both land here.
    case WM_CLOSE:
      if (close_to_tray_) {
        ShowWindow(hwnd, SW_HIDE);
        return 0;
      }
      break;

    case WM_SYSCOMMAND:
      if (close_to_tray_ && (wparam & 0xFFF0) == SC_CLOSE) {
        ShowWindow(hwnd, SW_HIDE);
        return 0;
      }
      break;

    case WM_COMMAND:
      if (close_to_tray_ && lparam == 0 &&
          (LOWORD(wparam) == kTrayCmdShow || LOWORD(wparam) == kTrayCmdQuit)) {
        HandleTrayCommand(hwnd, LOWORD(wparam));
        return 0;
      }
      break;

    case WM_DPICHANGED: {
      auto newRectSize = reinterpret_cast<RECT*>(lparam);
      LONG newWidth = newRectSize->right - newRectSize->left;
      LONG newHeight = newRectSize->bottom - newRectSize->top;

      SetWindowPos(hwnd, nullptr, newRectSize->left, newRectSize->top, newWidth,
                   newHeight, SWP_NOZORDER | SWP_NOACTIVATE);

      return 0;
    }
    case WM_SIZE: {
      RECT rect = GetClientArea();
      if (child_content_ != nullptr) {
        // Size and position the child window.
        MoveWindow(child_content_, rect.left, rect.top, rect.right - rect.left,
                   rect.bottom - rect.top, TRUE);
      }
      return 0;
    }

    case WM_ACTIVATE:
      if (child_content_ != nullptr) {
        SetFocus(child_content_);
      }
      return 0;

    default:
      if (close_to_tray_ && message == kTrayCallbackMessage) {
        // Default (pre NOTIFYICON_VERSION_4) layout: lParam is the mouse
        // message itself.
        switch (static_cast<UINT>(lparam)) {
          case WM_LBUTTONUP:
          case WM_LBUTTONDBLCLK:
            ShowMainWindow(hwnd);
            return 0;
          case WM_RBUTTONUP:
            ShowTrayMenu(hwnd);
            return 0;
          default:
            return 0;
        }
      }
      if (close_to_tray_ && g_taskbar_created != 0 &&
          message == g_taskbar_created) {
        AddTrayIcon(hwnd);
        return 0;
      }
      break;
  }

  return DefWindowProc(window_handle_, message, wparam, lparam);
}

void Win32Window::Destroy() {
  OnDestroy();

  if (window_handle_) {
    DestroyWindow(window_handle_);
    window_handle_ = nullptr;
  }
  if (g_active_window_count == 0) {
    WindowClassRegistrar::GetInstance()->UnregisterWindowClass();
  }
}

Win32Window* Win32Window::GetThisFromHandle(HWND const window) noexcept {
  return reinterpret_cast<Win32Window*>(
      GetWindowLongPtr(window, GWLP_USERDATA));
}

void Win32Window::SetChildContent(HWND content) {
  child_content_ = content;
  SetParent(content, window_handle_);
  RECT frame = GetClientArea();

  MoveWindow(content, frame.left, frame.top, frame.right - frame.left,
             frame.bottom - frame.top, true);

  SetFocus(child_content_);
}

RECT Win32Window::GetClientArea() {
  RECT frame;
  GetClientRect(window_handle_, &frame);
  return frame;
}

HWND Win32Window::GetHandle() {
  return window_handle_;
}

void Win32Window::SetQuitOnClose(bool quit_on_close) {
  quit_on_close_ = quit_on_close;
}

void Win32Window::SetCloseToTray(bool enable) {
  close_to_tray_ = enable;
}

bool Win32Window::OnCreate() {
  // No-op; provided for subclasses.
  return true;
}

void Win32Window::OnDestroy() {
  // No-op; provided for subclasses.
}

const wchar_t* getWindowClassName() {
  return kWindowClassName;
}
