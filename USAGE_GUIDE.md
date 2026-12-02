# Library Issue & Reservation System: Usage Guide

How to build, start, and operate `library.c` (v2, hardened). For a description of what the program can do and how it protects data, see `FEATURES.md`.

---

## 1. Building the program

### Linux / macOS / WSL
```bash
gcc -std=c11 -Wall -Wextra -O2 -o library library.c
```

### Windows
- **MinGW-w64 (gcc):** the same command works and produces `library.exe`.
- **Visual Studio Developer Prompt:** `cl /O2 library.c`

The code has Windows-specific branches (`rand_s`, `_getch`, `MoveFileEx`), so no extra libraries are needed.

### Verify the cryptography (recommended once)
```bash
./library --selftest
```
This checks the built-in SHA-256 and PBKDF2 code against known test vectors. Expected output:
```
Self-test passed
```
If you see `FAILED`, do not use the build. Recompile and check your compiler.

---

## 2. Files the program creates

Everything lives in a `data/` folder created next to where you **run** the program (so always run it from the same directory).

| File | Purpose |
|---|---|
| `data/library.dat` | All books, loans, holds, student and staff accounts (binary, checksummed) |
| `data/library.dat.tmp` | Temporary file used while saving; removed automatically |
| `data/audit.log` | Plain-text log of every sensitive action |
| `data/.lock` | Prevents two copies of the program running at once |

Do not edit `library.dat` by hand. Any change breaks the checksum and the program will refuse to start.

---

## 3. First run

1. Start the program: `./library`
2. Because no staff account exists, you are asked to create one:
   - **Staff name**: any printable text (max 79 characters).
   - **Choose a staff password**: at least 10 characters, entered twice. Typing is hidden.
3. The program prints your **staff ID** (the first account is `1`).
4. A **recovery code** is shown **once**, in the format `XXXXX-XXXXX-XXXXX-XXXXX`.
   - Write it on paper and store it offline.
   - It is stored only as a hash, so it cannot be shown again.
   - Press Enter after you have stored it.

You then arrive at the main menu.

---

## 4. Recommended first-time walkthrough (with demo data)

1. Choose **4. Staff login**, enter staff ID `1` and your password.
2. Choose **15. Load demo data** (works only while the catalogue and student list are empty). Set a temporary password (min 6 characters) for the three demo students.
   - Students: **1001 Aarav, 1002 Diya, 1003 Kabir**
   - Books: **101** "Data Structures in C" (2 copies), **102** "Programming in C" (1 copy)
3. Try the hold lifecycle:
   1. **3. Issue book** to student 1001, book 101.
   2. **3. Issue book** to student 1002, book 101. Both copies are now out.
   3. **5. Reserve for a student**: student 1003, book 101 (queue position 1).
   4. **4. Return book**: student 1001 returns 101. The copy is automatically set aside for 1003 (status READY, collect within 3 days).
   5. **3. Issue book** to 1003, book 101. This hands over the held copy.
4. Choose **0. Log out**, then log in as a student (**3. Student login**, ID `1001`). You must set a new password on first login.

---

## 5. Logging in and out

| Account type | Menu option | ID range (auto-assigned) | Minimum password |
|---|---|---|---|
| Student | 3. Student login | starts at 1001 | 6 characters |
| Staff | 4. Staff login | starts at 1 | 10 characters |

- Passwords are hidden while typing. Maximum length is 71 characters.
- **Temporary passwords** (set by staff when registering or resetting) force you to choose a new password immediately after login. The new password must differ from the temporary one.
- **Idle timeout:** after 300 seconds (5 min) without activity you are logged out. The check happens when you next enter a menu choice, so you will need to log in again.
- **Lockout:** 5 wrong passwords on one account locks it for 5 minutes.
- **Global limit:** 10 failed logins or recovery attempts in a row closes the program. A successful login resets the counter.

---

## 6. Anonymous (not logged in) menu

| Option | Action |
|---|---|
| 1 | Browse all books (ID, title, author, total copies, copies on shelf, number waiting) |
| 2 | Search by title, author (case-insensitive partial match) or exact book ID |
| 3 | Student login |
| 4 | Staff login |
| 5 | Forgot staff password (recovery code) |
| 0 | Exit |

---

## 7. Student menu

| Option | Action | Notes |
|---|---|---|
| 1 | Browse books | |
| 2 | Search books | |
| 3 | Reserve a book | Only when **no copy is on the shelf**. Shows your queue position |
| 4 | Cancel my reservation | Works for both waiting and READY holds; a READY copy is passed to the next student |
| 5 | My loans and reservations | Shows due dates, overdue days and fines, hold status and queue position |
| 6 | Renew a loan | See renewal rules in section 9 |
| 7 | Change password | Needs your current password |
| 0 | Log out | |

Students always act on their **own** account. They cannot see or affect other students.

---

## 8. Staff menu

| # | Action | What it asks for |
|---|---|---|
| 1 | Browse books | |
| 2 | Search books | search text |
| 3 | Issue book / hand over held copy | student ID, book ID |
| 4 | Return book | student ID, book ID. Shows the fine if overdue |
| 5 | Reserve for a student | student ID, book ID |
| 6 | Cancel a reservation or hold | student ID, book ID |
| 7 | View a book's queue | book ID. Shows READY and numbered waiting entries with expiry dates |
| 8 | Issued books and overdue | Lists all loans with due dates and fines |
| 9 | Add book | title, author, number of copies (1 to 10000). Book IDs start at 101 |
| 10 | Register student | name, temporary password. Student ID is assigned automatically |
| 11 | Reset student password | student ID, new temporary password |
| 12 | List students | |
| 13 | Add staff account | name, temporary password (min 10) |
| 14 | Change my password | current password, new password |
| 15 | Load demo data | only when the catalogue and student list are empty |
| 16 | Regenerate my recovery code | current password. The old code stops working immediately |
| 17 | Reset another staff member's password | staff ID, temporary password. Not available for your own account |
| 0 | Log out | |

---

## 9. Lending rules (defaults)

| Rule | Value |
|---|---|
| Loan period | 14 days |
| Maximum loans per student | 3 |
| Renewals per loan | 2 (each adds 14 days) |
| Renewal blocked if | the loan is overdue, the renewal limit is reached, or other students are waiting for the book |
| Fine | 2 currency units per overdue day (rounded up to whole days) |
| Hold collection window | 3 days from when the copy becomes READY |
| A student can hold the same book | only once (no duplicate loan or reservation) |

The loan and hold periods can be changed at compile time, for example:
```bash
gcc -std=c11 -O2 -DLOAN_SECONDS=60L -DHOLD_SECONDS=30L -o library library.c
```
This is handy for testing expiry and overdue behaviour quickly. Other values (`MAX_LOANS_PER_STUDENT`, `FINE_PER_DAY`, and so on) are `#define`s near the top of the file.

**Important:** fines are calculated and displayed only. The program does not record payments or block anyone because of unpaid fines.

---

## 10. How reservations work, step by step

1. A student can reserve a book only if every copy is out or held. Otherwise staff should simply issue it.
2. The reservation joins a first-in-first-out queue (status **waiting**, with a position number).
3. When a copy is returned, or a hold is cancelled or expires, the first waiting student's hold becomes **READY** and the copy is set aside for 3 days. The message "Copy of ... is now on hold for student ..." is printed on the staff screen.
4. The student must visit staff, who use **Issue book** to convert the READY hold into a loan.
5. If nobody collects it in time, the hold **expires** automatically and the copy goes to the next person in the queue, or back on the shelf.

Expiry is checked every time a menu is shown and every time a choice is entered, so it works even if the program is left open.

---

## 11. Forgotten staff password

### Using the recovery code (from the main menu)
1. Choose **5. Forgot staff password**.
2. Enter your **staff ID** and your **recovery code**. Dashes, spaces and lower-case are accepted.
3. Choose a new password (min 10 characters).
4. The used code is voided and a **new recovery code is shown once**. Record it.

Five wrong codes on one account lock recovery for 15 minutes.

### Using another staff member
Any logged-in staff member can use **17. Reset another staff member's password**. You then log in with the temporary password and are forced to change it.

### If you have lost both the password and the recovery code and no other staff exists
There is no backdoor by design. The only way back in is to delete `data/library.dat`, which **erases all library data** and restarts first-run setup. Restore from a backup instead if you have one.

---

## 12. Backups and maintenance

- **Back up** by copying the whole `data/` folder while the program is **not running**.
- **Restore** by putting the folder back in place.
- **Audit log** (`data/audit.log`) is plain text, one action per line:
  ```
  2026-12-02T10:15:42 | staff:1 | ISSUE | book=101 student=1001 due=1790000000
  ```
  Logged actions include logins and failures, lockouts, issue, return, reserve, cancel, renew, expiry, password changes, account creation, recovery use, and denied actions. The log is append-only text. Archive or rotate it yourself if it grows large.
- **Single instance:** if you see "Another instance is already running", close the other copy. If none is open, check that `data/` is writable.

---

## 13. Troubleshooting

| Message | Meaning and fix |
|---|---|
| `Refusing to start so the existing data is not overwritten` | The data file failed validation. Do not delete it. Restore from backup, or inspect the earlier "Data error" line for the reason. |
| `Data error: checksum mismatch` | The file was edited or damaged. Restore from backup. |
| `Data error: copy counts do not add up` | Inconsistent data in the file. Restore from backup. |
| `Another instance is already running` | Only one copy may run per `data/` folder. |
| `WARNING: could not save data to disk!` | Disk full or no write permission. Fix it before doing anything else, as changes are not saved. |
| `WARNING: cannot write the audit log` | `data/` is not writable. |
| `Invalid ID or password (or the account is temporarily locked)` | Deliberately vague so attackers cannot tell which part was wrong. Wait 5 minutes if locked. |
| `Input too long.` | The line exceeded the field size. Re-enter a shorter value. |
| `Input closed. Exiting.` | Standard input ended (Ctrl+D / Ctrl+Z or end of piped input). The program exits cleanly. |

Pressing **Ctrl+C** at a password prompt exits and restores terminal echo.

---

## 14. Limits and field sizes

| Item | Limit |
|---|---|
| Book title | 99 characters |
| Author | 59 characters |
| Person name | 79 characters |
| Password | up to 71 characters |
| Copies per title | 1 to 10000 |
| Number of books, loans, accounts | limited only by memory (dynamic arrays) |
| Data file | up to 256 MB |

All text fields must be non-empty and contain printable characters only.

---

## 15. Security reminder

This is a single-machine console program. Anyone with access to the computer's files or the ability to replace the program is outside what it can defend against. For a real multi-user deployment, move the logic behind a server with a proper database.
