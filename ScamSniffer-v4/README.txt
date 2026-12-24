SCAM SNIFFER 4.2
For Cyber Guardian volunteers in Singapore: search for scams, record the
evidence, then report to your group and the SPF form.
Runs on Windows 10 and 11 (64-bit).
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


A PATROL, STEP BY STEP
  1. Search > Start patrol. It keeps a record of where you looked.
  2. Search by hand on Facebook ads, TikTok, Carousell, Telegram and others,
     or run the automatic scan for fake Singapore bank and agency sites.
  3. Record a finding. Paste screenshots with Ctrl+V. For a website, Capture
     saves the picture, source, certificate and time for you.
  4. Report. Copy the prepared answers into the Cyber Guardian Plus form,
     one form for each finding, and submit it yourself with Singpass. Then copy the message to your group. Links in the group
     message are made unclickable.
  5. End patrol, and copy the patrol report for your team lead.

  Observe only. Never message, join, buy from or test a suspected scammer.


FIRST SET-UP FOR THE TEAM (administrator)
  Settings > Where volunteers report. Enter your group chat link. The Cyber
  Guardian Plus Reporting Form is already set. Change it if SPF gives you
  another form.
  The app never submits a form or posts a message by itself.


THE PAGES
  Search            Patrols, platform searches, automatic scan, results.
  Findings          What you found, with encrypted screenshots and files.
  Report            SPF form answers, group message, platform take-down,
                    evidence pack (ZIP) and activity summary.
  Check an item     Not sure? Paste text, a link, a screenshot or a file.
  Forensic tools    Websites: investigate, capture, page identifiers, short
                    links, lookalikes, hosting, web archive.
                    Accounts: Telegram channel, phone, crypto wallet.
                    Files: hidden details (camera, GPS, author), earlier
                    use in findings, reverse image links, editing check, QR.
                    Text: compare wording, decode, bulk check, hide personal
                    data, make links safe.
  Scam registry     Your team's list of numbers, sites, accounts, wallets.
  Handy info        Hotlines, first steps and replies, if someone asks you
                    for help.


ROLES
  Viewer            Searches, checks and uses the tools. No findings.
  Volunteer         Also patrols, records and reports. Sees own findings.
  Team lead         Also sees all findings, confirms registry, shares.
  Administrator     Also manages accounts, settings, backups and the log.


GOOD TO KNOW
  - The result is guidance, not proof. "No known signs found" does not mean
    safe. If unsure, call the ScamShield Helpline at 1799.
  - Message text stays on this PC. If online look-up is ticked, site names go
    to Google DNS, rdap.org and urlscan.io. "Also visit the links", Capture
    and the website tools contact the site itself, which then sees your
    internet address. Other tools ask rdap.org, archive.org or t.me.
    Untick both boxes to keep a check offline.
  - Findings, evidence, registry and keys are encrypted (AES-256).
    Usernames, names and roles are not. Exported packs and CSV files are not encrypted either.
  - Anyone with a password and a copy of the data folder has the means to
    decrypt it with other software. Roles limit what the app shows. Give
    accounts only to people you trust, and protect the folder.
  - Each copy has its own data. Two PCs do not sync. Team leads can swap
    encrypted files with Findings > Share and Import shared.
  - Scan results marked High are leads, not proof. Investigate first.
  - Hide the faces and details of innocent people before you share pictures.
  - This tool is independent. It is not run or endorsed by the Singapore
    Police Force, ScamShield or any bank. Saving a finding does not report it.
  - Ask fluent speakers to review the Chinese, Malay and Tamil replies.


UPGRADING FROM 4.0 OR 4.1
  Exit the old program. Extract 4.2 to a new folder, then copy the "data"
  folder from the old ScamSniffer-v4 folder into the new one. Sign in as
  usual. A backup is made first, in data\backups. Victim details from 4.0
  cases stay visible on screen, but are left out of reports and shared files.
  Notes from 4.0 cases are left out of reports, but are in shared files.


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
  app\forensics.py metadata, capture        app\reporting.py  form, group text
  app\tools.py     files, e-mail, OCR       app\content.py  hotlines, replies
  app\web\         interface
  Tests:  runtime\python.exe tests\run_tests.py

CREDITS
  Python (PSF licence, runtime\LICENSE.txt). jsQR (Apache 2.0, licenses\).
  Root certificates from Mozilla via curl.se (MPL 2.0). Phishing lists from
  OpenPhish and Phishing Army, which are for non-commercial use.
