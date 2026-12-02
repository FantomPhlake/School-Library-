# Library Issue & Reservation System: Features

A description of what the application does and the design reasoning behind each feature. For step-by-step operating instructions, see `USAGE_GUIDE.md`.

**Program:** single-file C11 console application (`library.c`, v2 hardened), no external dependencies.
**Platforms:** Linux, macOS, Windows.

---

## 1. Catalogue management

- **Add books** with title, author and number of copies (1 to 10000). Book IDs are assigned automatically from 101.
- **Browse** the full catalogue: ID, title, author, total copies, copies currently on the shelf, number of students waiting.
- **Search** by case-insensitive partial title, partial author, or exact book ID. Available without logging in.
- **Per-copy accounting:** every book keeps the invariant `on shelf + on loan + held (READY) = total`. This is checked every time the data file is loaded.

## 2. Roles and access control

Three roles are enforced **inside every action**, not only in the menus:

| Role | Can do |
|---|---|
| **Anonymous** | Browse, search, log in, use staff password recovery |
| **Student** | Reserve and cancel own holds, view own loans/reservations/fines, renew own loans, change own password |
| **Staff** | Everything above on behalf of any student, plus issue/return, catalogue and account administration, queue and loan reports |

Unauthorised attempts print "Not permitted" and are written to the audit log as `DENIED`.

## 3. Lending

- **Issue** a book to a student (staff only). Blocked if the student already has that title, has reached the loan limit, is still waiting in the queue, or no copy is free.
- **Return** a book. Overdue days and the fine are calculated and shown, and the freed copy is passed on automatically (see section 4).
- **Loan period:** 14 days (configurable at compile time).
- **Loan limit:** 3 books per student.
- **Renewals:** up to 2 renewals, each adding another loan period. Renewal is refused when the loan is overdue, the limit is reached, or another student is waiting.
- **Fines:** 2 units per overdue day, rounded up. Shown on returns, in the staff loan report and in the student's own account view. Payment tracking is not included.

## 4. Reservations and the hold lifecycle

Reservations use a **first-in-first-out queue** per book, implemented as a linked list.

```
WAITING  -->  READY (copy set aside, 3-day expiry)  -->  collected (becomes a loan)
                                  \-->  expired or cancelled  -->  next in queue, or back on shelf
```

- Students can reserve only when no copy is on the shelf, so the queue is never used to jump ahead of a free copy.
- When a copy becomes free (return, cancellation of a READY hold, or expiry), it goes to the first **waiting** student, who becomes **READY** with a collection deadline.
- READY holds are always at the front of the queue, so the order of fairness is preserved.
- **Automatic expiry:** uncollected holds expire and are handed to the next student. This runs on every menu display and every choice entry, so it works even if the program stays open for hours.
- Students see their queue position, or READY status with the collect-by date. Staff can view any book's full queue.
- Duplicate protection: no second reservation on the same book, and no reserving a book you already have on loan.

## 5. Account and password security

- **Per-user salted PBKDF2-HMAC-SHA256** with 200,000 iterations. Each account stores its own salt and iteration count, so the cost can be raised later without breaking old accounts.
- **Self-contained SHA-256, HMAC and PBKDF2** implementations, with a built-in test (`--selftest`) against published test vectors.
- **Cryptographically secure randomness** (`/dev/urandom` on Unix, `rand_s` on Windows) for salts and recovery codes.
- **Constant-time comparison** of hashes.
- **Uniform login timing:** a hash is always computed, even for unknown IDs, so response time does not reveal which IDs exist. Error messages are deliberately generic.
- **Hidden password entry** (terminal echo disabled; restored on Ctrl+C).
- **Password policy:** minimum 6 characters (students), 10 (staff); entered twice when set.
- **Temporary passwords:** accounts created or reset by staff force a password change at next login, and the new password must differ.
- **Lockout:** 5 failures locks the account for 5 minutes. After 10 failures in a row across the program, it exits.
- **Idle session timeout:** 5 minutes.
- **Secrets are wiped from memory** after use (`secureZero`).
- **No hard-coded admin password.** The first staff account is created by the person running the program for the first time.

## 6. Staff recovery

- Every staff account gets a **one-time recovery code** (20 symbols from a 32-character alphabet, which is 100 bits of randomness; confusing characters I, O, 0, 1 excluded).
- Shown **once**, stored only as a salted PBKDF2 hash.
- Used from the main menu without logging in; resets the password, then **immediately issues a replacement code**.
- Recovery attempts are rate-limited (5 failures locks it for 15 minutes) and counted towards the global failure limit.
- Staff can **regenerate** their own code (password required) or **reset another staff member's password** (forced change at next login).

## 7. Audit log

Every sensitive event is appended to `data/audit.log` with timestamp, actor (`anon`, `student:ID`, `staff:ID`), action and details. This covers logins, failures, lockouts, issue, return, reserve, cancel, renew, hold ready/expired, account creation, password changes and resets, recovery use, denied actions and demo data loading. Input fields reject control characters, which prevents log injection through typed names.

## 8. Data storage and integrity

- **One data file** (`data/library.dat`) holding all state.
- **Atomic saves:** write to a temp file, flush, `fsync`, then rename over the original (with directory sync on Unix). A crash mid-save cannot leave a half-written data file.
- **Saved after every change** (commit pattern), with a visible warning if saving fails.
- **Versioned format:** version 3 is written; version 2 files are still readable.
- **Endian-independent** serialisation (explicit little-endian field encoding), so files are portable between machines.
- **Checksummed** (SHA-256 over the contents) to detect corruption or tampering.
- **Strict validation on load:** unique IDs, loans reference real students and books, no loan that is also a hold, copy counts add up, no free copies while a waiting list exists, no trailing data. On any failure, the program **refuses to start** rather than overwrite data.
- **Single-instance lock** (file lock) prevents two copies from corrupting the file.
- Data directory is created with owner-only permissions on Unix (`0700`, files `0600`).

## 9. Robustness and code quality

- **Dynamic arrays** for books, loans and accounts, with no fixed caps (v1 had 100 books / 500 loans).
- **Checked allocation and I/O** everywhere; "Out of memory" is handled, not ignored.
- **Safe input handling:** `fgets`-based, overflow-safe, discards over-long lines so they cannot leak into the next prompt, handles EOF cleanly, strict integer parsing with range checks.
- **No `system()` calls**, no unbounded string functions, bounded `snprintf`/`copyStr` copies.
- **Clean shutdown:** memory freed at exit; SIGINT handler restores terminal state.
- Compiles cleanly with `-std=c11 -Wall -Wextra`.

## 10. Configurable parameters

Set at the top of `library.c` or via `-D` flags at compile time:

| Setting | Default |
|---|---|
| `LOAN_SECONDS` | 14 days |
| `HOLD_SECONDS` | 3 days |
| `MAX_LOANS_PER_STUDENT` | 3 |
| `MAX_RENEWALS` | 2 |
| `FINE_PER_DAY` | 2 |
| `MIN_STUDENT_SECRET` / `MIN_STAFF_SECRET` | 6 / 10 |
| `MAX_FAILED` / `LOCK_SECONDS` | 5 / 300 |
| `MAX_GLOBAL_FAILS` | 10 |
| `SESSION_TIMEOUT` | 300 s |
| `PBKDF_ITER` | 200,000 |
| `RECOVERY_LOCK_SECONDS` | 900 |

## 11. Known limitations

- Single-machine console program. Anyone who can read or replace files in the data directory or the binary is outside its defence.
- Fines are informational only (no payment records, no borrowing blocks).
- Students cannot self-register; staff must create student accounts.
- No editing or deleting of books once added, and no removal of student or staff accounts.
- No concurrent multi-user access (the single-instance lock prevents it deliberately).
- PBKDF2 is acceptable but Argon2id (for example via libsodium) would be stronger if a dependency is allowed.
- Time-based features rely on the system clock; changing the clock affects due dates and expiries.
