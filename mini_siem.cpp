#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <iomanip>
using namespace std;

// ------------------------------ Data structures ----------------------
struct Event {
    string time, ip, user, type;
    long t;      // time converted to seconds (for window calculations)
    int hour;    // hour of day 0-23
};

struct Alert {
    long t;
    string time, ip, user, rule, detail;
    int sev;     // 1=LOW 2=MEDIUM 3=HIGH 4=CRITICAL
};

struct IpStat {
    string ip;
    int failed, success, files, alertCount, risk;
    bool external;
};

struct Config {              // thresholds can be changed from the menu
    int window;              // time window in seconds
    int bruteForce;          // failed logins inside window
    int sprayUsers;          // different usernames tried by one IP
    int failThenSuccess;     // failures before a success = compromise
    int offStart, offEnd;    // off-hours [start, end)
    int multiIp;             // distinct IPs for one user
    int exfilFiles;          // file accesses inside window
    int blockRisk;           // risk score needed for blocklist
};

vector<Event> events;
vector<Alert> alerts;
vector<IpStat> stats;
Config cfg = {300, 5, 3, 3, 2, 5, 3, 15, 100};

const string MASTER_PASSWORD = "Abbasi@786";

// ------------------------------ Helpers ------------------------------
string sevName(int s) {
    if (s == 4) return "CRITICAL";
    if (s == 3) return "HIGH";
    if (s == 2) return "MEDIUM";
    return "LOW";
}

string repeatChar(char c, int n) { return string(n > 0 ? n : 0, c); }

bool isExternal(const string &ip) {
    if (ip.compare(0, 8, "192.168.") == 0) return false;
    if (ip.compare(0, 3, "10.") == 0) return false;
    if (ip.compare(0, 4, "127.") == 0) return false;
    if (ip.compare(0, 4, "172.") == 0) {
        int second = atoi(ip.substr(4).c_str());
        if (second >= 16 && second <= 31) return false;
    }
    return true;
}

// days since 1970-01-01 for a calendar date
long daysFromCivil(int y, int m, int d) {
    y -= (m <= 2);
    long era = (y >= 0 ? y : y - 399) / 400;
    long yoe = y - era * 400;
    long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

bool digitsAt(const string &s, int pos, int len) {
    for (int i = pos; i < pos + len; i++)
        if (!isdigit((unsigned char)s[i])) return false;
    return true;
}

// "2026-12-20 10:15:02" -> seconds; returns false if the format is wrong
bool parseTime(const string &s, long &t, int &hour) {
    if (s.length() < 19) return false;
    if (!digitsAt(s, 0, 4) || !digitsAt(s, 5, 2) || !digitsAt(s, 8, 2) ||
        !digitsAt(s, 11, 2) || !digitsAt(s, 14, 2) || !digitsAt(s, 17, 2)) return false;
    int y = stoi(s.substr(0, 4)), mo = stoi(s.substr(5, 2)), d = stoi(s.substr(8, 2));
    int h = stoi(s.substr(11, 2)), mi = stoi(s.substr(14, 2)), se = stoi(s.substr(17, 2));
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 59) return false;
    t = daysFromCivil(y, mo, d) * 86400L + h * 3600L + mi * 60L + se;
    hour = h;
    return true;
}

bool parseLine(const string &line, Event &e) {
    stringstream ss(line);
    if (!getline(ss, e.time, ',')) return false;
    if (!getline(ss, e.ip, ',')) return false;
    if (!getline(ss, e.user, ',')) return false;
    if (!getline(ss, e.type, ',')) return false;
    if (e.ip.empty() || e.user.empty() || e.type.empty()) return false;
    return parseTime(e.time, e.t, e.hour);
}

bool byTime(const Event &a, const Event &b) { return a.t < b.t; }

bool bySeverity(const Alert &a, const Alert &b) {
    if (a.sev != b.sev) return a.sev > b.sev;
    return a.t < b.t;
}

bool byRisk(const IpStat &a, const IpStat &b) { return a.risk > b.risk; }

void addAlert(const Event &e, string rule, string detail, int sev) {
    Alert a;
    a.t = e.t; a.time = e.time; a.ip = e.ip; a.user = e.user;
    a.rule = rule; a.detail = detail; a.sev = sev;
    alerts.push_back(a);
}

bool needLogs() {
    if (events.empty()) { cout << "No logs loaded. Use option 1 first.\n"; return true; }
    return false;
}

bool needAlerts() {
    if (needLogs()) return true;
    if (alerts.empty()) { cout << "No alerts yet. Run detection (option 2) first.\n"; return true; }
    return false;
}

void clearInput() { cin.clear(); cin.ignore(10000, '\n'); }

int readInt(string prompt) {
    int x;
    cout << prompt;
    while (!(cin >> x)) { clearInput(); cout << "Enter a number: "; }
    return x;
}

// ------------------------------ Load logs ----------------------------
void loadLogs() {
    string fname;
    cout << "Enter log file name (e.g. logs.txt): ";
    cin >> fname;
    ifstream fin(fname.c_str());
    if (!fin) { cout << "Error: could not open '" << fname << "'.\n"; return; }
    events.clear(); alerts.clear(); stats.clear();
    string line;
    int bad = 0;
    while (getline(fin, line)) {
        if (!line.empty() && line[line.size() - 1] == '\r') line.erase(line.size() - 1);
        if (line.empty()) continue;
        Event e;
        if (parseLine(line, e)) events.push_back(e); else bad++;
    }
    fin.close();
    stable_sort(events.begin(), events.end(), byTime);
    cout << events.size() << " events loaded";
    if (bad > 0) cout << " (" << bad << " invalid lines skipped)";
    cout << ".\n";
    if (!events.empty())
        cout << "Period: " << events.front().time << "  ->  " << events.back().time << endl;
}

// ------------------------------ Detection rules ----------------------
// Rule 1: many failed logins from one IP inside the time window
void detectBruteForce() {
    map<string, vector<int> > failed;                 // ip -> indexes of failed events
    for (size_t i = 0; i < events.size(); i++)
        if (events[i].type == "LOGIN_FAILED") failed[events[i].ip].push_back(i);

    for (map<string, vector<int> >::iterator it = failed.begin(); it != failed.end(); ++it) {
        vector<int> &v = it->second;
        int lo = 0, best = 0, firstHit = -1;
        for (size_t hi = 0; hi < v.size(); hi++) {
            while (events[v[hi]].t - events[v[lo]].t > cfg.window) lo++;
            int cnt = hi - lo + 1;
            if (cnt > best) best = cnt;
            if (cnt >= cfg.bruteForce && firstHit == -1) firstHit = hi;
        }
        if (firstHit != -1) {
            int sev = (best >= cfg.bruteForce * 5) ? 4 : 3;
            addAlert(events[v[firstHit]], "Brute-force attack",
                     to_string(best) + " failed logins within " + to_string(cfg.window / 60) + " min", sev);
        }
    }
}

// Rule 2: one IP tries many different usernames (password spraying)
void detectSpraying() {
    map<string, set<string> > users;
    map<string, int> firstIdx;
    for (size_t i = 0; i < events.size(); i++) {
        if (events[i].type != "LOGIN_FAILED") continue;
        users[events[i].ip].insert(events[i].user);
        if (!firstIdx.count(events[i].ip)) firstIdx[events[i].ip] = i;
    }
    for (map<string, set<string> >::iterator it = users.begin(); it != users.end(); ++it)
        if ((int)it->second.size() >= cfg.sprayUsers)
            addAlert(events[firstIdx[it->first]], "Password spraying",
                     to_string(it->second.size()) + " different usernames tried", 3);
}

// Rule 3: a login succeeds right after many failures (account compromised)
void detectCompromise() {
    for (size_t i = 0; i < events.size(); i++) {
        if (events[i].type != "LOGIN_SUCCESS") continue;
        int fails = 0;
        for (int j = (int)i - 1; j >= 0 && events[i].t - events[j].t <= cfg.window; j--)
            if (events[j].ip == events[i].ip && events[j].type == "LOGIN_FAILED") fails++;
        if (fails >= cfg.failThenSuccess) {
            int sev = isExternal(events[i].ip) ? 4 : 2;
            addAlert(events[i], "Possible account compromise",
                     "login succeeded after " + to_string(fails) + " recent failures", sev);
        }
    }
}

// Rule 4: login at odd hours
void detectOffHours() {
    for (size_t i = 0; i < events.size(); i++)
        if (events[i].type == "LOGIN_SUCCESS" && events[i].hour >= cfg.offStart && events[i].hour < cfg.offEnd)
            addAlert(events[i], "Off-hours login", "login at " + events[i].time.substr(11, 5), 1);
}

// Rule 5: same user logs in from many different IPs
void detectMultiLocation() {
    map<string, set<string> > ips;
    map<string, int> lastIdx;
    for (size_t i = 0; i < events.size(); i++)
        if (events[i].type == "LOGIN_SUCCESS") { ips[events[i].user].insert(events[i].ip); lastIdx[events[i].user] = i; }
    for (map<string, set<string> >::iterator it = ips.begin(); it != ips.end(); ++it)
        if ((int)it->second.size() >= cfg.multiIp)
            addAlert(events[lastIdx[it->first]], "Multiple login locations",
                     to_string(it->second.size()) + " different IPs used by this user", 2);
}

// Rule 6: huge number of file accesses in a short time after login
void detectExfiltration() {
    for (size_t i = 0; i < events.size(); i++) {
        if (events[i].type != "LOGIN_SUCCESS") continue;
        int files = 0;
        for (size_t j = i + 1; j < events.size() && events[j].t - events[i].t <= cfg.window; j++)
            if (events[j].ip == events[i].ip && events[j].user == events[i].user && events[j].type == "FILE_ACCESS") files++;
        if (files >= cfg.exfilFiles)
            addAlert(events[i], "Possible data exfiltration",
                     to_string(files) + " file accesses within " + to_string(cfg.window / 60) + " min of login", 3);
    }
}

// ------------------------------ Risk scoring -------------------------
void buildStats() {
    stats.clear();
    map<string, int> pos;
    for (size_t i = 0; i < events.size(); i++) {
        const string &ip = events[i].ip;
        if (!pos.count(ip)) {
            IpStat s; s.ip = ip; s.failed = s.success = s.files = s.alertCount = s.risk = 0;
            s.external = isExternal(ip);
            pos[ip] = stats.size();
            stats.push_back(s);
        }
        IpStat &s = stats[pos[ip]];
        if (events[i].type == "LOGIN_FAILED") s.failed++;
        else if (events[i].type == "LOGIN_SUCCESS") s.success++;
        else if (events[i].type == "FILE_ACCESS") s.files++;
    }
    int weight[5] = {0, 5, 15, 30, 60};
    for (size_t i = 0; i < alerts.size(); i++)
        if (pos.count(alerts[i].ip)) {
            stats[pos[alerts[i].ip]].alertCount++;
            stats[pos[alerts[i].ip]].risk += weight[alerts[i].sev];
        }
    for (size_t i = 0; i < stats.size(); i++) {
        stats[i].risk += stats[i].failed / 2;              // every 2 failures = 1 point
        if (stats[i].external && stats[i].alertCount > 0) stats[i].risk += 20;
    }
    sort(stats.begin(), stats.end(), byRisk);
}

string verdict(const IpStat &s) {
    if (s.risk >= cfg.blockRisk) return "BLOCK";
    if (s.risk >= cfg.blockRisk / 3) return "WATCH";
    return "OK";
}

void runDetection() {
    if (needLogs()) return;
    alerts.clear();
    detectBruteForce();
    detectSpraying();
    detectCompromise();
    detectOffHours();
    detectMultiLocation();
    detectExfiltration();
    sort(alerts.begin(), alerts.end(), bySeverity);
    buildStats();
    int c[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < alerts.size(); i++) c[alerts[i].sev]++;
    cout << "Detection complete: " << alerts.size() << " alert(s)  [CRITICAL " << c[4]
         << ", HIGH " << c[3] << ", MEDIUM " << c[2] << ", LOW " << c[1] << "]\n";
}

// ------------------------------ Reports (work on any stream) ---------
void printAlerts(ostream &out) {
    out << "\n===== ALERTS (most severe first) =====\n";
    for (size_t i = 0; i < alerts.size(); i++) {
        out << setw(3) << i + 1 << ". [" << sevName(alerts[i].sev) << "] " << alerts[i].rule
            << " - " << alerts[i].detail << "\n     time: " << alerts[i].time
            << " | IP: " << alerts[i].ip << " | user: " << alerts[i].user << "\n";
    }
}

void printDashboard(ostream &out) {
    int success = 0, failed = 0, files = 0, logout = 0;
    int extFailed = 0, intFailed = 0;
    set<string> ips, users;
    for (size_t i = 0; i < events.size(); i++) {
        ips.insert(events[i].ip); users.insert(events[i].user);
        if (events[i].type == "LOGIN_SUCCESS") success++;
        else if (events[i].type == "LOGIN_FAILED") { failed++; if (isExternal(events[i].ip)) extFailed++; else intFailed++; }
        else if (events[i].type == "FILE_ACCESS") files++;
        else if (events[i].type == "LOGOUT") logout++;
    }
    int c[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < alerts.size(); i++) c[alerts[i].sev]++;

    out << "\n===== SIEM DASHBOARD =====\n";
    out << "Period            : " << events.front().time << " -> " << events.back().time << "\n";
    out << "Total events      : " << events.size() << "\n";
    out << "Unique IPs/users  : " << ips.size() << " / " << users.size() << "\n";
    out << "Logins OK / failed: " << success << " / " << failed << "  (failure rate "
        << fixed << setprecision(1) << (100.0 * failed / (success + failed > 0 ? success + failed : 1)) << "%)\n";
    out << "Failed from        external IPs: " << extFailed << ", internal IPs: " << intFailed << "\n";
    out << "File access/logout: " << files << " / " << logout << "\n";
    out << "Alerts            : " << alerts.size() << "  (CRITICAL " << c[4] << ", HIGH " << c[3]
        << ", MEDIUM " << c[2] << ", LOW " << c[1] << ")\n";
    string level = c[4] ? "CRITICAL" : c[3] ? "HIGH" : c[2] ? "MEDIUM" : c[1] ? "LOW" : "NORMAL";
    out << "THREAT LEVEL      : " << level << "\n";
    if (!stats.empty())
        out << "Most dangerous IP : " << stats[0].ip << " (risk " << stats[0].risk << ")\n";
}

void printRanking(ostream &out, int topN) {
    out << "\n===== TOP RISKY IPs =====\n";
    out << left << setw(17) << "IP" << setw(10) << "Type" << setw(8) << "Failed" << setw(8) << "OK"
        << setw(8) << "Files" << setw(8) << "Alerts" << setw(7) << "Risk" << "Action\n";
    out << repeatChar('-', 74) << "\n";
    for (int i = 0; i < (int)stats.size() && i < topN; i++) {
        const IpStat &s = stats[i];
        out << left << setw(17) << s.ip << setw(10) << (s.external ? "EXTERNAL" : "internal")
            << setw(8) << s.failed << setw(8) << s.success << setw(8) << s.files
            << setw(8) << s.alertCount << setw(7) << s.risk << verdict(s) << "\n";
    }
}

void showAlerts() { if (needAlerts()) return; printAlerts(cout); }
void showDashboard() { if (needLogs()) return; if (stats.empty()) buildStats(); printDashboard(cout); }
void showRanking() { if (needAlerts()) return; printRanking(cout, 10); }

// ------------------------------ Extra tools --------------------------
void searchEvents() {
    if (needLogs()) return;
    cout << "Search by: 1) IP  2) User  3) Event type  4) Date (YYYY-MM-DD)\n";
    int ch = readInt("Choice: ");
    string key;
    cout << "Enter value: ";
    cin >> key;
    int found = 0;
    for (size_t i = 0; i < events.size(); i++) {
        bool ok = (ch == 1 && events[i].ip == key) || (ch == 2 && events[i].user == key) ||
                  (ch == 3 && events[i].type == key) || (ch == 4 && events[i].time.compare(0, key.size(), key) == 0);
        if (!ok) continue;
        if (found < 30)
            cout << events[i].time << " | " << events[i].ip << " | " << events[i].user << " | " << events[i].type << "\n";
        found++;
    }
    if (found == 0) cout << "No matching events.\n";
    else if (found > 30) cout << "... showing first 30 of " << found << " matches.\n";
    else cout << found << " event(s) found.\n";
}

void userReport() {
    if (needLogs()) return;
    string u;
    cout << "Enter username: ";
    cin >> u;
    int ok = 0, bad = 0, files = 0, outs = 0, n = 0;
    set<string> ips;
    string first, last;
    for (size_t i = 0; i < events.size(); i++) {
        if (events[i].user != u) continue;
        if (n == 0) first = events[i].time;
        last = events[i].time; n++;
        ips.insert(events[i].ip);
        if (events[i].type == "LOGIN_SUCCESS") ok++;
        else if (events[i].type == "LOGIN_FAILED") bad++;
        else if (events[i].type == "FILE_ACCESS") files++;
        else if (events[i].type == "LOGOUT") outs++;
    }
    if (n == 0) { cout << "User not found in logs.\n"; return; }
    cout << "\n===== USER REPORT: " << u << " =====\n";
    cout << "Events: " << n << " | first seen: " << first << " | last seen: " << last << "\n";
    cout << "Successful logins: " << ok << " | failed: " << bad << " | file access: " << files << " | logouts: " << outs << "\n";
    cout << "IPs used (" << ips.size() << "): ";
    for (set<string>::iterator it = ips.begin(); it != ips.end(); ++it) cout << *it << (isExternal(*it) ? "(ext) " : " ");
    cout << "\nAlerts involving this user:\n";
    int a = 0;
    for (size_t i = 0; i < alerts.size(); i++)
        if (alerts[i].user == u) { cout << "  [" << sevName(alerts[i].sev) << "] " << alerts[i].rule << " - " << alerts[i].detail << " (" << alerts[i].time << ")\n"; a++; }
    if (a == 0) cout << "  none" << (alerts.empty() ? " (run detection first)" : "") << "\n";
}

void hourlyChart() {
    if (needLogs()) return;
    int all[24] = {0}, bad[24] = {0};
    int maxAll = 1;
    for (size_t i = 0; i < events.size(); i++) {
        all[events[i].hour]++;
        if (events[i].type == "LOGIN_FAILED") bad[events[i].hour]++;
    }
    for (int h = 0; h < 24; h++) if (all[h] > maxAll) maxAll = all[h];
    cout << "\n===== ACTIVITY BY HOUR  (# = all events, ! = failed logins) =====\n";
    for (int h = 0; h < 24; h++) {
        int len = all[h] * 45 / maxAll;
        int badLen = bad[h] * 45 / maxAll;
        cout << setw(2) << setfill('0') << h << ":00 " << setfill(' ') << "|"
             << repeatChar('!', badLen) << repeatChar('#', len - badLen) << " " << all[h]
             << " (" << bad[h] << " failed)\n";
    }
}

// Shows what an IP did, with repeated events squeezed into one line
void attackTimeline() {
    if (needLogs()) return;
    string ip;
    cout << "Enter IP address: ";
    cin >> ip;
    int n = 0;
    for (size_t i = 0; i < events.size(); i++) if (events[i].ip == ip) n++;
    if (n == 0) { cout << "IP not found.\n"; return; }
    cout << "\n===== TIMELINE FOR " << ip << (isExternal(ip) ? " (EXTERNAL)" : " (internal)") << " =====\n";
    size_t i = 0;
    while (i < events.size()) {
        if (events[i].ip != ip) { i++; continue; }
        size_t j = i; int count = 1; size_t lastIdx = i;
        for (size_t k = i + 1; k < events.size(); k++) {
            if (events[k].ip != ip) continue;
            if (events[k].type == events[i].type && events[k].user == events[i].user) { count++; lastIdx = k; j = k; }
            else break;
        }
        cout << events[i].time;
        if (count > 1) cout << "  ->  " << events[lastIdx].time.substr(11);
        cout << "  " << setw(13) << left << events[i].type << " user=" << events[i].user;
        if (count > 1) cout << "  x" << count;
        cout << "\n";
        i = j + 1;
    }
    cout << "Alerts for this IP:\n";
    int a = 0;
    for (size_t k = 0; k < alerts.size(); k++)
        if (alerts[k].ip == ip) { cout << "  [" << sevName(alerts[k].sev) << "] " << alerts[k].rule << " - " << alerts[k].detail << "\n"; a++; }
    if (a == 0) cout << "  none\n";
}

void configure() {
    while (true) {
        cout << "\n===== DETECTION SETTINGS =====\n";
        cout << "1. Time window (seconds)          : " << cfg.window << "\n";
        cout << "2. Brute-force failed logins      : " << cfg.bruteForce << "\n";
        cout << "3. Password-spray usernames       : " << cfg.sprayUsers << "\n";
        cout << "4. Failures before success        : " << cfg.failThenSuccess << "\n";
        cout << "5. Off-hours start hour           : " << cfg.offStart << "\n";
        cout << "6. Off-hours end hour             : " << cfg.offEnd << "\n";
        cout << "7. Multi-location IP count        : " << cfg.multiIp << "\n";
        cout << "8. Exfiltration file accesses     : " << cfg.exfilFiles << "\n";
        cout << "9. Blocklist risk score           : " << cfg.blockRisk << "\n";
        cout << "0. Back (run detection again to apply)\n";
        int ch = readInt("Change which setting: ");
        if (ch == 0) return;
        if (ch < 1 || ch > 9) { cout << "Invalid choice.\n"; continue; }
        int v = readInt("New value: ");
        if (v < 0) { cout << "Value must not be negative.\n"; continue; }
        switch (ch) {
            case 1: cfg.window = v > 0 ? v : 1; break;
            case 2: cfg.bruteForce = v; break;
            case 3: cfg.sprayUsers = v; break;
            case 4: cfg.failThenSuccess = v; break;
            case 5: cfg.offStart = v % 24; break;
            case 6: cfg.offEnd = v % 24; break;
            case 7: cfg.multiIp = v; break;
            case 8: cfg.exfilFiles = v; break;
            case 9: cfg.blockRisk = v; break;
        }
    }
}

void makeBlocklist() {
    if (needAlerts()) return;
    ofstream fout("blocklist.txt");
    int n = 0;
    for (size_t i = 0; i < stats.size(); i++)
        if (stats[i].external && stats[i].risk >= cfg.blockRisk) {
            fout << stats[i].ip << "   # risk " << stats[i].risk << ", failed " << stats[i].failed << "\n";
            cout << "  BLOCK " << stats[i].ip << "  (risk " << stats[i].risk << ")\n";
            n++;
        }
    fout.close();
    cout << n << " IP(s) written to blocklist.txt\n";
}

void exportReport() {
    if (needAlerts()) return;
    ofstream fout("report.txt");
    fout << "MINI SIEM - INCIDENT REPORT\n";
    printDashboard(fout);
    printRanking(fout, 10);
    printAlerts(fout);
    fout.close();
    cout << "Full report saved to report.txt\n";
}

// ------------------------------ Login + menu -------------------------
bool adminLogin() {
    for (int tries = 1; tries <= 4; tries++) {
        string p;
        cout << "Enter master password (" << tries << "/4): ";
        cin >> p;
        if (p == MASTER_PASSWORD) return true;
        cout << "Wrong password.\n";
    }
    cout << "Too many wrong attempts. Access locked.\n";
    return false;
}

int main() {
    cout << "=====================================\n";
    cout << "        MINI SIEM v2 - Security Monitor\n";
    cout << "=====================================\n";
    if (!adminLogin()) return 0;

    int choice;
    do {
        cout << "\n========== MAIN MENU ==========\n";
        cout << " 1. Load log file\n";
        cout << " 2. Run threat detection\n";
        cout << " 3. Show alerts\n";
        cout << " 4. Dashboard\n";
        cout << " 5. Top risky IPs\n";
        cout << " 6. Search events\n";
        cout << " 7. User activity report\n";
        cout << " 8. Hourly activity chart\n";
        cout << " 9. IP attack timeline\n";
        cout << "10. Detection settings\n";
        cout << "11. Generate IP blocklist\n";
        cout << "12. Export full report\n";
        cout << " 0. Exit\n";
        choice = readInt("Choice: ");
        switch (choice) {
            case 1: loadLogs(); break;
            case 2: runDetection(); break;
            case 3: showAlerts(); break;
            case 4: showDashboard(); break;
            case 5: showRanking(); break;
            case 6: searchEvents(); break;
            case 7: userReport(); break;
            case 8: hourlyChart(); break;
            case 9: attackTimeline(); break;
            case 10: configure(); break;
            case 11: makeBlocklist(); break;
            case 12: exportReport(); break;
            case 0: cout << "Goodbye!\n"; break;
            default: cout << "Invalid choice.\n";
        }
    } while (choice != 0);
    return 0;
}
