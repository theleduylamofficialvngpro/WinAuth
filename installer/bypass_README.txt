BYPASS FOLDER
=============
Put account files in this folder. WinAuth imports them automatically while it is unlocked
(or the next time you unlock it). Files whose name starts with "_" are ignored (examples).

Fields
  Issuer        REQUIRED   e.g. GitHub
  Account       optional   e.g. you@example.com
  Secret Key    REQUIRED   Base32 text from the service (A-Z, 2-7), spaces are fine
  Algorithm     optional   SHA1 (default), SHA256 or SHA512
  Digits        optional   6 (default), 7 or 8
  Code lifetime optional   30 s (default), 5-60 s

If something is missing or wrong (no issuer, bad secret, unknown algorithm, digits out of range ...)
the file is left here, WinAuth shows what is wrong and writes errors.txt. Nothing from that file is
imported until it is fixed. Fix the file and WinAuth tries again automatically.

Plain-text secrets: delete files after use. WinAuth deletes them for you after a successful import.
