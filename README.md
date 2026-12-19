# Privacy

A privacy helper for your PC, run as a MyHub module (or on its own).

## What it does

- **Personal files finder.** It searches your Documents, Downloads and Desktop folders, or folders you choose, weekly.
  - It reads text files, Word, Excel and PowerPoint files and PDFs.
  - It looks for UK National Insurance numbers, card numbers (Luhn-checked), IBANs (checksum-checked), sort codes with account numbers, passwords, API keys and private keys.
  - It also flags key files, `.env` files, and documents named like passports, payslips, P60s or statements.
  - Files that are synced to the cloud, inside a git repository or in the Public folder rank higher.

  Only masked hints are kept, for example "card ending 4242". From the list you can show a file in its folder, move it to a private folder (on this PC only, refused if the folder is synced, public or in a git repo), delete it to the Recycle Bin, or mark it as fine.
- **Metadata cleaner.** It shows what's hidden in a file and saves a clean copy to Downloads. Your original isn't changed.
  - Photos: GPS location, camera serial number, owner name, dates and software.
  - PDFs: author, creator, producer, dates and XMP.
  - Office files: author, last modified by, company, manager, template, editing time and custom properties. Comments are flagged but left in place.
- **Permissions report.** It shows which apps can use your camera, microphone, location, screen capture, contacts and more, when each last used it, and which are using it right now.
  - It also checks Windows' privacy settings: advertising ID, tailored experiences, adverts in Start, Settings and the lock screen, online speech, inking and typing, web results in search, and more. Your own settings can be turned off with one click.
  - It checks daily and alerts you through MyHub when an app gets new access or a setting switches back on.
- **Breach check.** Passwords are checked with Have I Been Pwned's k-anonymity API. The page hashes the password, and only the first 5 characters of the SHA-1 hash leave it. Responses are padded.
  - Email addresses can be checked if you add your own HIBP API key.

## Running

```powershell
uv sync
uv run privacy-api --port 8772       # prints a link with a session token
uv run -q python -m pytest           # tests
```

Data lives in `.privacy_data/`. MyHub's automatic backups include it.
