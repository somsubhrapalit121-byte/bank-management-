# Ledgerline: a bank management website in C

A small bank written in C. The server is a single file (`bank.c`) with no
dependencies beyond a C compiler. The browser interface is one page
(`public/index.html`) that the server serves.

## Run it

```
gcc -O2 -Wall -Wextra -o bank bank.c
./bank                 # http://127.0.0.1:8080
./bank 9000            # use another port
./bank 8080 0.0.0.0    # listen on all network interfaces
```

Then open http://127.0.0.1:8080. Run the server from this folder, because it
looks for `public/index.html` and creates a `data/` folder next to it.

## What it does

- Open an account (you get an account number, starting at 1001)
- Log in and log out; sessions last 30 minutes of inactivity
- Deposit, withdraw, and send money to another account number
- Statement of the latest 100 transactions, with running balance
- Balances are stored in whole cents, so there are no rounding errors
- Data survives restarts: `data/accounts.db` and `data/transactions.db`
- Five wrong passwords lock an account's login for 30 seconds

## API

All bodies are JSON. After login, send `Authorization: Bearer <token>`.

| Method | Path | Body |
| --- | --- | --- |
| POST | /api/register | name, password, deposit (optional) |
| POST | /api/login | account, password |
| POST | /api/logout | none |
| GET | /api/me | none |
| POST | /api/deposit | amount |
| POST | /api/withdraw | amount |
| POST | /api/transfer | to, amount |
| GET | /api/transactions | none |

## Change the currency

Edit the `CURRENCY` line near the top of the script in `public/index.html`
(for example `'EUR'`, `'GBP'` or `'INR'`).

## Limits of this demo

This is a learning project, not something to hold real money or real passwords.

- Passwords use a salted, iterated FNV-1a hash. A real bank needs bcrypt or argon2.
- Traffic is plain HTTP. A real deployment needs HTTPS (for example behind nginx or Caddy).
- The server handles one request at a time and keeps data in flat files.
  A real system would use a database with transactions.
- There is no admin role, no interest, and no account closing.

Good next steps: a database such as SQLite, an admin view, account closing,
and a CSV export of the statement.
