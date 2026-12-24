SCAM SNIFFER 4
For Cyber Guardian volunteers in Singapore. Runs on Windows 10 and 11 (64-bit).
Nothing to install.


START
  1. Extract the WHOLE ZIP to a folder you can write to, such as Documents
     or a USB drive. Do not run it from inside the ZIP.
  2. Double-click "Start Scam Sniffer.cmd".
     If Windows shows "Windows protected your PC", choose More info, then
     Run anyway. This appears because the file is not commercially signed.
  3. The first time, create the administrator account and WRITE DOWN THE
     RECOVERY CODE. Without it, forgotten passwords cannot be recovered.
  4. Open Accounts and add each volunteer. Each gets a temporary password.
  5. When finished, choose "Exit program" before unplugging a USB drive.


WHAT IT DOES
  Check a message   Paste text, a link, a number or e-mail headers. Or drop in
                    a screenshot, QR code, .eml, PDF, Office or APK file. It
                    finds warning signs, names the scam type, looks up links
                    and writes a reply in English, Chinese, Malay or Tamil.
  Dashboard         Case numbers, losses, scam types, follow-ups, scam news.
  Cases             Notes, status, owner, evidence fingerprints and reports.
                    Open a report in a browser and press Ctrl+P for a PDF.
  Scam registry     Your team's list of scam numbers, sites, accounts and
                    wallets. Every check is compared with it.
  OSINT scanner     Searches news, police advisories, forums and posts. Can
                    repeat by itself while the app is open (Settings).
  Tools             Website check, short-link expander, lookalike sites,
                    phone, crypto wallet, QR code, bulk check, hide personal
                    data, make links safe.
  Help a victim     First steps for each situation, and who to call.
  Accounts          Roles, password resets, lockout and activity log.


ROLES
  Viewer            Runs checks and searches the registry. No cases.
  Volunteer         Also opens cases. Sees only own or assigned cases.
  Team lead         Also sees all cases, confirms registry entries, shares.
  Administrator     Also manages accounts, settings, backups and the log.


GOOD TO KNOW
  - The result is guidance, not proof. "No known signs found" does not mean
    safe. If unsure, call the ScamShield Helpline at 1799.
  - Message text stays on this PC. If online look-up is ticked, site names go
    to Google DNS, rdap.org and urlscan.io. "Also visit the links", and the
    Website and Short link tools, contact the site itself, which then sees
    your internet address. Untick both boxes to keep a check offline.
  - Cases, registry and keys are encrypted (AES-256). Usernames, names and
    roles are not. Exported reports and CSV files are not encrypted either.
  - Anyone with a password and a copy of the data folder has the means to
    decrypt it with other software. Roles limit what the app shows. Give
    accounts only to people you trust, and protect the folder.
  - Each copy has its own data. Two PCs do not sync. Team leads can swap
    encrypted files with Cases > Share and Import shared.
  - Record only what you need about a victim. Initials are enough.
  - This tool is independent. It is not run or endorsed by the Singapore
    Police Force, ScamShield or any bank. Saving a case does not report it.
  - Ask fluent speakers to review the Chinese, Malay and Tamil replies.


PROBLEMS
  Does not start      Extract the whole ZIP first. Some company PCs block
                      programs that are not approved. Ask your IT team.
  Screenshot unread   Crop closer, or add the language in Windows Settings >
                      Time and language > Language and region.
  Forgot password     An administrator can reset it in Accounts.
  Move to a new PC    Exit the program, then copy the whole folder.
  Other errors        See data\error.log.


FOR DEVELOPERS
  app\main.py      web server and API (127.0.0.1 only)
  app\vault.py     encryption, accounts, activity log
  app\engine.py    offline rules. Add or tune scam patterns in list R.
  app\net.py       online look-ups          app\osint.py    OSINT sources
  app\tools.py     files, e-mail, OCR       app\content.py  hotlines, replies
  app\web\         interface
  Tests:  runtime\python.exe tests\run_tests.py

CREDITS
  Python (PSF licence, runtime\LICENSE.txt). jsQR (Apache 2.0, licenses\).
  Root certificates from Mozilla via curl.se (MPL 2.0). Phishing lists from
  OpenPhish and Phishing Army, which are for non-commercial use.
