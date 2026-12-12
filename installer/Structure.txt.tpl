WinAuth {version} ({arch})   -   installed {date}
==========================================================================

{dir}
|
+-- uninstall.exe      Removes WinAuth (asks whether to keep your accounts and backups).
+-- WinAuth.exe        The Authenticator app (tray icon, codes, import/export).
+-- Launcher.exe       Starts WinAuth hidden in the tray when Windows starts. This is the entry
|                      shown in  Settings > Apps > Startup  (turn it on/off there or in WinAuth).
+-- Structure.txt      This file.
|
+-- bin\               Native modules loaded by WinAuth.exe (checked against integrity.sha256).
|   +-- Authenticator.dll   Generates and verifies one-time codes (TOTP: SHA1/SHA256/SHA512).
|   +-- Security.dll        SHA-256, secure random and secure wipe; verifies the other DLLs.
|   +-- bypass.dll          Validates accounts that arrive through the bypass folder / files.
|   +-- realtime.dll        Network time (SNTP) so codes stay correct if the PC clock is off.
|   +-- integrity.sha256    Checksums written by the installer.
|   +-- assets\             Icons (.ico / .png).
|
+-- backup\            Automatic backups: a new vault_<date>_<time>.winbak is saved every time
|                      a NEW authenticator account is added (newest 30 are kept). The files are
|                      encrypted with your master password. Restore: WinAuth > ... > Restore.
|
+-- bypass\            Drop account files here and WinAuth adds them automatically (when unlocked).
                       Supported: .json  .conf  .authwin     (see README.txt and _example.* inside)
                       - Required: Issuer, Secret Key.  Optional: Account.
                       - Defaults: Algorithm SHA1, Digits 6, Code lifetime 30 s (5-60 s allowed).
                       - Missing/invalid fields or a wrong secret/algorithm/digits => the file is
                         NOT imported, the problems are shown and written to errors.txt.
                       - Imported files are deleted afterwards (Settings can keep them instead).

Your accounts (encrypted vault) live in  %APPDATA%\WinAuth\vault.bin
