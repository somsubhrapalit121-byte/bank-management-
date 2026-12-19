/*
 * bank.c - a small bank management web server written in C.
 *
 * Features: open account, login/logout, deposit, withdraw, transfer,
 *           transaction statement, file-based persistence.
 *
 * Build:  gcc -O2 -Wall -Wextra -o bank bank.c
 * Run:    ./bank [port] [bind-address]      (default 8080, 127.0.0.1)
 * Open:   http://127.0.0.1:8080
 *
 * NOTE: This is a learning/demo project. Password hashing is a salted,
 * iterated FNV-1a (NOT bcrypt/argon2) and the server speaks plain HTTP.
 * Do not use it as-is to hold real money or real credentials.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define MAX_ACCOUNTS   1000
#define MAX_TX         100000
#define MAX_SESSIONS   256
#define REQ_MAX        65536
#define FIRST_ACCT_ID  1001
#define SESSION_TTL    1800            /* seconds, sliding */
#define MAX_CENTS      100000000000LL  /* 1 billion units */
#define STATEMENT_ROWS 100
#define LOCK_FAILS     5
#define LOCK_SECONDS   30

#define ACCOUNTS_FILE  "data/accounts.db"
#define ACCOUNTS_TMP   "data/accounts.tmp"
#define TX_FILE        "data/transactions.db"

typedef struct {
    int id;
    char name[48];
    char salt[17];
    char hash[17];
    long long bal;              /* balance in cents */
    int fails;
    time_t locked_until;
} Account;

typedef struct {
    int id;
    int acct;
    char type[16];              /* deposit | withdraw | transfer_out | transfer_in */
    long long amt;
    long long bal_after;
    int other;                  /* counterparty account id, 0 if none */
    long long ts;
} Tx;

typedef struct {
    char token[33];
    int acct;                   /* 0 = unused slot */
    time_t expires;
} Session;

static Account accts[MAX_ACCOUNTS];
static int naccts = 0;
static Tx *txs;
static int ntx = 0;
static int next_tx_id = 1;
static Session sessions[MAX_SESSIONS];

/* ------------------------------------------------------------------ */
/* Persistence                                                         */
/* ------------------------------------------------------------------ */

static int save_accounts(void) {
    FILE *f = fopen(ACCOUNTS_TMP, "w");
    if (!f) return -1;
    for (int i = 0; i < naccts; i++) {
        Account *a = &accts[i];
        if (fprintf(f, "%d|%s|%s|%s|%lld\n", a->id, a->name, a->salt, a->hash, a->bal) < 0) {
            fclose(f);
            return -1;
        }
    }
    if (fflush(f) != 0) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;
    return rename(ACCOUNTS_TMP, ACCOUNTS_FILE);
}

static void load_data(void) {
    char line[512];
    FILE *f = fopen(ACCOUNTS_FILE, "r");
    if (f) {
        while (fgets(line, sizeof line, f) && naccts < MAX_ACCOUNTS) {
            Account a;
            memset(&a, 0, sizeof a);
            if (sscanf(line, "%d|%47[^|]|%16[^|]|%16[^|]|%lld",
                       &a.id, a.name, a.salt, a.hash, &a.bal) == 5)
                accts[naccts++] = a;
        }
        fclose(f);
    }
    f = fopen(TX_FILE, "r");
    if (f) {
        while (fgets(line, sizeof line, f) && ntx < MAX_TX) {
            Tx t;
            memset(&t, 0, sizeof t);
            if (sscanf(line, "%d|%d|%15[^|]|%lld|%lld|%d|%lld",
                       &t.id, &t.acct, t.type, &t.amt, &t.bal_after, &t.other, &t.ts) == 7) {
                txs[ntx++] = t;
                if (t.id >= next_tx_id) next_tx_id = t.id + 1;
            }
        }
        fclose(f);
    }
}

static void add_tx(int acct, const char *type, long long amt, long long bal_after, int other) {
    Tx *t = &txs[ntx++];
    t->id = next_tx_id++;
    t->acct = acct;
    snprintf(t->type, sizeof t->type, "%s", type);
    t->amt = amt;
    t->bal_after = bal_after;
    t->other = other;
    t->ts = (long long)time(NULL);
    FILE *f = fopen(TX_FILE, "a");
    if (!f) { perror("transactions file"); return; }
    fprintf(f, "%d|%d|%s|%lld|%lld|%d|%lld\n",
            t->id, t->acct, t->type, t->amt, t->bal_after, t->other, t->ts);
    fclose(f);
}

/* ------------------------------------------------------------------ */
/* Helpers: accounts, hashing, sessions                                */
/* ------------------------------------------------------------------ */

static Account *find_account(int id) {
    for (int i = 0; i < naccts; i++)
        if (accts[i].id == id) return &accts[i];
    return NULL;
}

static void random_hex(char *out, size_t nbytes) {
    unsigned char buf[32];
    if (nbytes > sizeof buf) nbytes = sizeof buf;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(buf, 1, nbytes, f) != nbytes) {
        fprintf(stderr, "cannot read /dev/urandom\n");
        exit(1);
    }
    fclose(f);
    for (size_t i = 0; i < nbytes; i++) sprintf(out + 2 * i, "%02x", buf[i]);
}

static void hash_password(const char *salt, const char *pw, char out[17]) {
    uint64_t h = 1469598103934665603ULL;
    for (int r = 0; r < 20000; r++) {
        for (const char *p = salt; *p; p++) { h ^= (uint8_t)*p; h *= 1099511628211ULL; }
        for (const char *p = pw;   *p; p++) { h ^= (uint8_t)*p; h *= 1099511628211ULL; }
        h ^= (uint64_t)r;
        h *= 1099511628211ULL;
    }
    snprintf(out, 17, "%016llx", (unsigned long long)h);
}

static const char *new_session(int acct) {
    time_t now = time(NULL);
    int slot = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].acct == 0 || sessions[i].expires < now) { slot = i; break; }
    }
    if (slot < 0) {                       /* evict the soonest-expiring */
        slot = 0;
        for (int i = 1; i < MAX_SESSIONS; i++)
            if (sessions[i].expires < sessions[slot].expires) slot = i;
    }
    random_hex(sessions[slot].token, 16);
    sessions[slot].acct = acct;
    sessions[slot].expires = now + SESSION_TTL;
    return sessions[slot].token;
}

/* ------------------------------------------------------------------ */
/* HTTP helpers                                                        */
/* ------------------------------------------------------------------ */

static void send_all(int fd, const char *buf, size_t len) {
    while (len) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n <= 0) return;
        buf += n;
        len -= (size_t)n;
    }
}

static void respond(int fd, int status, const char *ctype, const char *body, size_t len) {
    const char *msg =
        status == 200 ? "OK" : status == 201 ? "Created" :
        status == 400 ? "Bad Request" : status == 401 ? "Unauthorized" :
        status == 404 ? "Not Found" : status == 405 ? "Method Not Allowed" :
        status == 413 ? "Payload Too Large" : status == 429 ? "Too Many Requests" :
        "Internal Server Error";
    char head[512];
    int n = snprintf(head, sizeof head,
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n\r\n", status, msg, ctype, len);
    send_all(fd, head, (size_t)n);
    if (len) send_all(fd, body, len);
}

static void respond_json(int fd, int status, const char *json) {
    respond(fd, status, "application/json", json, strlen(json));
}

static void respond_err(int fd, int status, const char *msg) {
    char b[256];
    snprintf(b, sizeof b, "{\"error\":\"%s\"}", msg);   /* msg is always a fixed string */
    respond_json(fd, status, b);
}

static int find_header(const char *req, const char *name, char *out, size_t outsz) {
    size_t nl = strlen(name);
    const char *p = strstr(req, "\r\n");
    while (p) {
        p += 2;
        if (p[0] == '\r' && p[1] == '\n') break;
        if (strncasecmp(p, name, nl) == 0 && p[nl] == ':') {
            p += nl + 1;
            while (*p == ' ' || *p == '\t') p++;
            const char *e = strstr(p, "\r\n");
            if (!e) return 0;
            size_t l = (size_t)(e - p);
            if (l >= outsz) l = outsz - 1;
            memcpy(out, p, l);
            out[l] = 0;
            return 1;
        }
        p = strstr(p, "\r\n");
    }
    return 0;
}

/* returns 0 ok, -1 connection problem, -2 too large */
static int read_request(int fd, char *buf, size_t cap, char **body, size_t *blen) {
    size_t got = 0;
    char *hend = NULL;
    while (!hend) {
        if (got >= cap - 1) return -2;
        ssize_t n = recv(fd, buf + got, cap - 1 - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
        buf[got] = 0;
        hend = strstr(buf, "\r\n\r\n");
    }
    size_t hlen = (size_t)(hend + 4 - buf);
    long cl = 0;
    char v[32];
    if (find_header(buf, "Content-Length", v, sizeof v)) cl = atol(v);
    if (cl < 0 || (size_t)cl > cap - 1 - hlen) return -2;
    while (got < hlen + (size_t)cl) {
        ssize_t n = recv(fd, buf + got, hlen + (size_t)cl - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    buf[got] = 0;
    *body = buf + hlen;
    *blen = (size_t)cl;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Tiny JSON field extraction (flat objects only)                      */
/* ------------------------------------------------------------------ */

static const char *json_find(const char *body, const char *key) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static int json_str(const char *body, const char *key, char *out, size_t outsz) {
    const char *p = json_find(body, key);
    if (!p || *p != '"') return 0;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char e = *p++;
            c = e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e;
        }
        if (n + 1 >= outsz) return 0;
        out[n++] = c;
    }
    if (*p != '"') return 0;
    out[n] = 0;
    return 1;
}

/* accepts a bare number or a quoted number */
static int json_num(const char *body, const char *key, char *out, size_t outsz) {
    const char *p = json_find(body, key);
    if (!p) return 0;
    int quoted = 0;
    if (*p == '"') { quoted = 1; p++; }
    size_t n = 0;
    while (*p && (isdigit((unsigned char)*p) || *p == '.' || *p == '-' || *p == '+')) {
        if (n + 1 >= outsz) return 0;
        out[n++] = *p++;
    }
    out[n] = 0;
    if (n == 0) return 0;
    /* the number must end cleanly, so "1,000" or "12abc" is rejected, not read as 1 or 12 */
    if (quoted) return *p == '"';
    return *p == 0 || *p == ',' || *p == '}' || isspace((unsigned char)*p);
}

/* "12", "12.5", "12.50" -> cents. Rejects signs, >2 decimals, > MAX_CENTS. */
static int parse_cents(const char *s, long long *out) {
    long long whole = 0, frac = 0;
    int digits = 0, fd = 0, seen_dot = 0;
    for (; *s; s++) {
        if (*s == '.') {
            if (seen_dot) return -1;
            seen_dot = 1;
        } else if (isdigit((unsigned char)*s)) {
            if (seen_dot) {
                if (++fd > 2) return -1;
                frac = frac * 10 + (*s - '0');
            } else {
                whole = whole * 10 + (*s - '0');
                if (whole > MAX_CENTS) return -1;
            }
            digits++;
        } else {
            return -1;
        }
    }
    if (!digits) return -1;
    if (fd == 1) frac *= 10;
    long long c = whole * 100 + frac;
    if (c > MAX_CENTS) return -1;
    *out = c;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */

static Session *session_from_request(const char *req) {
    char v[128];
    if (!find_header(req, "Authorization", v, sizeof v)) return NULL;
    if (strncmp(v, "Bearer ", 7) != 0) return NULL;
    const char *tok = v + 7;
    time_t now = time(NULL);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].acct && strcmp(sessions[i].token, tok) == 0) {
            if (sessions[i].expires < now) { sessions[i].acct = 0; return NULL; }
            sessions[i].expires = now + SESSION_TTL;
            return &sessions[i];
        }
    }
    return NULL;
}

static Account *auth(const char *req) {
    Session *s = session_from_request(req);
    return s ? find_account(s->acct) : NULL;
}

/* ------------------------------------------------------------------ */
/* Handlers                                                            */
/* ------------------------------------------------------------------ */

static void account_json(char *out, size_t sz, const Account *a) {
    snprintf(out, sz, "{\"id\":%d,\"name\":\"%s\",\"balance_cents\":%lld}", a->id, a->name, a->bal);
}

static void h_register(int fd, const char *body) {
    char name[64], pw[96], dep[32];
    if (!json_str(body, "name", name, sizeof name) || !json_str(body, "password", pw, sizeof pw)) {
        respond_err(fd, 400, "Name and password are required"); return;
    }
    size_t nl = strlen(name), pl = strlen(pw);
    if (nl < 2 || nl > 40) { respond_err(fd, 400, "Name must be 2 to 40 characters"); return; }
    for (size_t i = 0; i < nl; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == ' ' || c == '.' || c == '-' || c == '_')) {
            respond_err(fd, 400, "Name may contain letters, digits, spaces and . - _ only"); return;
        }
    }
    if (pl < 6 || pl > 64) { respond_err(fd, 400, "Password must be 6 to 64 characters"); return; }

    long long opening = 0;
    if (json_num(body, "deposit", dep, sizeof dep) && parse_cents(dep, &opening) != 0) {
        respond_err(fd, 400, "Invalid opening deposit"); return;
    }
    if (naccts >= MAX_ACCOUNTS || ntx + 2 >= MAX_TX) { respond_err(fd, 500, "Bank is full"); return; }

    Account a;
    memset(&a, 0, sizeof a);
    a.id = naccts ? accts[naccts - 1].id + 1 : FIRST_ACCT_ID;
    snprintf(a.name, sizeof a.name, "%s", name);
    random_hex(a.salt, 8);
    hash_password(a.salt, pw, a.hash);
    a.bal = opening;
    accts[naccts++] = a;
    if (save_accounts() != 0) {
        naccts--;
        respond_err(fd, 500, "Could not save account"); return;
    }
    if (opening > 0) add_tx(a.id, "deposit", opening, opening, 0);

    const char *tok = new_session(a.id);
    char acc[160], out[320];
    account_json(acc, sizeof acc, &accts[naccts - 1]);
    snprintf(out, sizeof out, "{\"token\":\"%s\",\"account\":%s}", tok, acc);
    respond_json(fd, 201, out);
}

static void h_login(int fd, const char *body) {
    char num[24], pw[96];
    if (!json_num(body, "account", num, sizeof num) || !json_str(body, "password", pw, sizeof pw)) {
        respond_err(fd, 400, "Account number and password are required"); return;
    }
    Account *a = find_account(atoi(num));
    time_t now = time(NULL);
    if (a && a->locked_until > now) {
        respond_err(fd, 429, "Too many failed attempts. Try again in a few seconds"); return;
    }
    char h[17];
    if (a) hash_password(a->salt, pw, h);
    if (!a || strcmp(h, a->hash) != 0) {
        if (a && ++a->fails >= LOCK_FAILS) { a->fails = 0; a->locked_until = now + LOCK_SECONDS; }
        respond_err(fd, 401, "Invalid account number or password"); return;
    }
    a->fails = 0;
    const char *tok = new_session(a->id);
    char acc[160], out[320];
    account_json(acc, sizeof acc, a);
    snprintf(out, sizeof out, "{\"token\":\"%s\",\"account\":%s}", tok, acc);
    respond_json(fd, 200, out);
}

static void h_logout(int fd, const char *req) {
    Session *s = session_from_request(req);
    if (s) s->acct = 0;
    respond_json(fd, 200, "{\"ok\":true}");
}

static void h_me(int fd, Account *a) {
    char out[200];
    account_json(out, sizeof out, a);
    respond_json(fd, 200, out);
}

/* amount > 0 required */
static int read_amount(int fd, const char *body, long long *cents) {
    char s[32];
    if (!json_num(body, "amount", s, sizeof s) || parse_cents(s, cents) != 0 || *cents <= 0) {
        respond_err(fd, 400, "Enter a valid amount greater than zero (max 2 decimals)");
        return -1;
    }
    return 0;
}

static void h_deposit(int fd, Account *a, const char *body) {
    long long amt;
    if (read_amount(fd, body, &amt) != 0) return;
    if (a->bal + amt > MAX_CENTS) { respond_err(fd, 400, "Balance limit exceeded"); return; }
    if (ntx + 1 >= MAX_TX) { respond_err(fd, 500, "Ledger is full"); return; }
    long long old = a->bal;
    a->bal += amt;
    if (save_accounts() != 0) { a->bal = old; respond_err(fd, 500, "Could not save"); return; }
    add_tx(a->id, "deposit", amt, a->bal, 0);
    h_me(fd, a);
}

static void h_withdraw(int fd, Account *a, const char *body) {
    long long amt;
    if (read_amount(fd, body, &amt) != 0) return;
    if (amt > a->bal) { respond_err(fd, 400, "Insufficient funds"); return; }
    if (ntx + 1 >= MAX_TX) { respond_err(fd, 500, "Ledger is full"); return; }
    long long old = a->bal;
    a->bal -= amt;
    if (save_accounts() != 0) { a->bal = old; respond_err(fd, 500, "Could not save"); return; }
    add_tx(a->id, "withdraw", amt, a->bal, 0);
    h_me(fd, a);
}

static void h_transfer(int fd, Account *a, const char *body) {
    char to[24];
    long long amt;
    if (!json_num(body, "to", to, sizeof to)) { respond_err(fd, 400, "Recipient account number is required"); return; }
    if (read_amount(fd, body, &amt) != 0) return;
    Account *b = find_account(atoi(to));
    if (!b) { respond_err(fd, 400, "Recipient account not found"); return; }
    if (b == a) { respond_err(fd, 400, "You cannot transfer to your own account"); return; }
    if (amt > a->bal) { respond_err(fd, 400, "Insufficient funds"); return; }
    if (b->bal + amt > MAX_CENTS) { respond_err(fd, 400, "Recipient balance limit exceeded"); return; }
    if (ntx + 2 >= MAX_TX) { respond_err(fd, 500, "Ledger is full"); return; }
    long long oa = a->bal, ob = b->bal;
    a->bal -= amt;
    b->bal += amt;
    if (save_accounts() != 0) { a->bal = oa; b->bal = ob; respond_err(fd, 500, "Could not save"); return; }
    add_tx(a->id, "transfer_out", amt, a->bal, b->id);
    add_tx(b->id, "transfer_in", amt, b->bal, a->id);
    char out[256];
    snprintf(out, sizeof out,
        "{\"id\":%d,\"name\":\"%s\",\"balance_cents\":%lld,\"sent_to\":\"%s\"}",
        a->id, a->name, a->bal, b->name);
    respond_json(fd, 200, out);
}

static void h_transactions(int fd, Account *a) {
    static char out[STATEMENT_ROWS * 160 + 64];
    size_t n = (size_t)snprintf(out, sizeof out, "{\"transactions\":[");
    int rows = 0;
    for (int i = ntx - 1; i >= 0 && rows < STATEMENT_ROWS; i--) {
        if (txs[i].acct != a->id) continue;
        n += (size_t)snprintf(out + n, sizeof out - n,
            "%s{\"id\":%d,\"type\":\"%s\",\"amount_cents\":%lld,\"balance_cents\":%lld,\"other\":%d,\"ts\":%lld}",
            rows ? "," : "", txs[i].id, txs[i].type, txs[i].amt, txs[i].bal_after, txs[i].other, txs[i].ts);
        rows++;
    }
    snprintf(out + n, sizeof out - n, "]}");
    respond_json(fd, 200, out);
}

static void serve_index(int fd) {
    FILE *f = fopen("public/index.html", "rb");
    if (!f) { respond_err(fd, 404, "public/index.html not found"); return; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); respond_err(fd, 500, "Out of memory"); return; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    respond(fd, 200, "text/html; charset=utf-8", buf, rd);
    free(buf);
}

/* ------------------------------------------------------------------ */
/* Routing                                                             */
/* ------------------------------------------------------------------ */

static void handle(int fd) {
    static char buf[REQ_MAX];
    char *body = NULL;
    size_t blen = 0;
    int rc = read_request(fd, buf, sizeof buf, &body, &blen);
    if (rc == -2) { respond_err(fd, 413, "Request too large"); return; }
    if (rc != 0) return;

    char method[8], path[256];
    if (sscanf(buf, "%7s %255s", method, path) != 2) { respond_err(fd, 400, "Bad request"); return; }
    char *q = strchr(path, '?');
    if (q) *q = 0;

    int is_get = strcmp(method, "GET") == 0, is_post = strcmp(method, "POST") == 0;

    if (is_get && (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) { serve_index(fd); return; }
    if (strncmp(path, "/api/", 5) != 0) { respond_err(fd, 404, "Not found"); return; }
    if (!is_get && !is_post) { respond_err(fd, 405, "Method not allowed"); return; }

    /* public API routes */
    if (is_post && strcmp(path, "/api/register") == 0) { h_register(fd, body); return; }
    if (is_post && strcmp(path, "/api/login") == 0)    { h_login(fd, body);    return; }
    if (is_post && strcmp(path, "/api/logout") == 0)   { h_logout(fd, buf);    return; }

    /* authenticated routes */
    Account *a = auth(buf);
    if (!a) { respond_err(fd, 401, "Please log in again"); return; }

    if (is_get  && strcmp(path, "/api/me") == 0)           h_me(fd, a);
    else if (is_get  && strcmp(path, "/api/transactions") == 0) h_transactions(fd, a);
    else if (is_post && strcmp(path, "/api/deposit") == 0)      h_deposit(fd, a, body);
    else if (is_post && strcmp(path, "/api/withdraw") == 0)     h_withdraw(fd, a, body);
    else if (is_post && strcmp(path, "/api/transfer") == 0)     h_transfer(fd, a, body);
    else respond_err(fd, 404, "Not found");
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 8080;
    const char *bind_addr = argc > 2 ? argv[2] : "127.0.0.1";
    if (port <= 0 || port > 65535) { fprintf(stderr, "invalid port\n"); return 1; }

    signal(SIGPIPE, SIG_IGN);
    mkdir("data", 0700);
    txs = calloc(MAX_TX, sizeof(Tx));
    if (!txs) { fprintf(stderr, "out of memory\n"); return 1; }
    load_data();

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1) { fprintf(stderr, "bad bind address\n"); return 1; }
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); return 1; }
    if (listen(srv, 32) < 0) { perror("listen"); return 1; }

    printf("Bank server running at http://%s:%d  (%d accounts, %d transactions loaded)\n",
           bind_addr, port, naccts, ntx);
    fflush(stdout);

    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) { if (errno == EINTR) continue; perror("accept"); continue; }
        struct timeval tv = { 5, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        handle(fd);
        close(fd);
    }
}
