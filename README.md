# WinAuth 3 — Authenticator cho Windows (không cần điện thoại)

## Build 3 file installer
Cần Windows + Python 3.10+ (python.org). Mỗi bản phải build bằng Python **cùng kiến trúc**:

| Bấm file                | Tạo ra                              | Python cần có                           |
|-------------------------|-------------------------------------|-----------------------------------------|
| `build_x64.bat`         | `dist\winauth_installer_x64.exe`    | Python 64-bit (Intel/AMD)               |
| `build_x86.bat`         | `dist\winauth_installer_x86.exe`    | Python **32-bit** (dùng PyQt5)          |
| `build_AMD64.bat`       | `dist\winauth_installer_AMD64.exe`  | Python 64-bit (giống x64, khác tên file)|
| `build_ARM64.bat`       | `dist\winauth_installer_ARM64.exe`  | Python ARM64 (máy Windows ARM)          |

Thiếu Python đúng kiến trúc thì file .bat hỏi và tự cài bằng `winget`.

* `build_all.bat` – build x64, x86, ARM64 một lượt (bản nào thiếu Python thì bỏ qua).
* Hoặc từng bản: `py -3-64 build.py x64`, `py -3-32 build.py x86`, `py -3-arm64 build.py arm64`.
* Hoặc đẩy lên GitHub và chạy workflow **Build installers** (x64, x86, ARM64 tự build, tải về).
* Các DLL/Launcher/uninstall viết bằng C và build bằng Zig (`pip install ziglang`, tự cài). Nếu Zig lỗi,
  `build.py` dùng bản dựng sẵn trong `prebuilt\`.

## Sau khi cài: `C:\Program Files\WinAuth`
```
uninstall.exe   (icon thùng rác)   gỡ cài đặt, hỏi có giữ tài khoản + backup không
WinAuth.exe     (icon khiên)       ứng dụng
Launcher.exe                        mục "WinAuth" trong Settings > Apps > Startup (chạy ẩn dưới khay)
Structure.txt                       mô tả cấu trúc
bin\  Authenticator.dll Security.dll bypass.dll realtime.dll integrity.sha256 assets\
backup\   tự lưu một bản mã hóa mỗi khi có tài khoản Authenticator MỚI (giữ 30 bản mới nhất)
bypass\   thả file .json / .conf / .authwin vào đây -> tự thêm
```
* **Authenticator.dll** tạo/kiểm tra mã TOTP · **Security.dll** SHA-256, random, xóa bộ nhớ, kiểm tra các DLL khác
  · **bypass.dll** kiểm tra tài khoản từ file · **realtime.dll** đồng bộ giờ mạng (NTP).
* Thiếu DLL thì WinAuth vẫn chạy bằng code Python dự phòng và báo trong Settings. DLL bị sửa (sai checksum) thì không nạp.

## Thư mục bypass / file .authwin
Bắt buộc: **Issuer**, **Secret Key**. Tùy chọn: Account, Algorithm (mặc định SHA1; SHA256/SHA512), Digits (6, 7, 8),
Code lifetime (mặc định 30 s, 5–60 s). Xem `bypass\_example.json` và `_example.conf`.

* Thiếu Issuer/Secret, secret không phải Base32, Algorithm lạ (MD5…), Digits/lifetime ngoài khoảng → **cả file không
  được nhập**, WinAuth báo từng lỗi và ghi `bypass\errors.txt`. Sửa file là tự thử lại.
* File nhập thành công bị xóa (đổi trong Settings nếu muốn giữ lại).
* **Export .authwin** (menu ⋮): file JSON chữ thường, bạn sửa bằng Notepad rồi nhập lại (⋮ → Import file, kéo thả
  vào cửa sổ, bấm đúp file .authwin, hoặc bỏ vào bypass). **Chứa secret không mã hóa** – giữ kín.

## Khác
* Dữ liệu (đã mã hóa bằng master password): `%APPDATA%\WinAuth\vault.bin`. Quên master password = mất dữ liệu.
* Khôi phục: ⋮ → *Restore from automatic backup* (nhập master password của thời điểm backup).
* Chạy thử từ mã nguồn: `run.bat`. Server xác thực mẫu: `server_example.py`.
* Gỡ cài đặt im lặng: `uninstall.exe /S`  ·  Cài im lặng: `winauth_installer_x64.exe --silent --dir "D:\WinAuth"`.
