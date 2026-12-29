const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
let nodemailer = null;
try { nodemailer = require('nodemailer'); } catch (e) { nodemailer = null; }

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = (process.env.DATA_DIR || '').trim() || __dirname;
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const CLASSES = ['Nursery', 'Prep', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10'];

// ---- PIN lock (added v2) ----
// The school PIN is NEVER stored in this code or on GitHub.
// Set it in Render: Dashboard -> service -> Environment -> APP_PIN = your 4-digit PIN.
// If APP_PIN is not set, the app stays locked and /api/auth-status reports pinSet:false.
// Login returns a random token (kept only in server memory + the teacher's own phone
// browser). Every /api/* call except /api/health, /api/login and /api/auth-status
// needs header "x-app-token: <token>". Tokens are forgotten when the service restarts,
// so teachers simply enter the PIN again.
// Two logins (2026-12-12): APP_PIN = Principal (full access incl. WhatsApp
// to absent students' parents); STAFF_PIN = Staff (attendance only, no
// WhatsApp numbers, no add/edit/delete). Set both in Railway Variables.
const APP_PIN = (process.env.APP_PIN || '').trim();
const STAFF_PIN = (process.env.STAFF_PIN || '').trim();
const tokens = new Map(); // token -> 'principal' | 'staff'
function pinMatches(pin, expected) {
  if (!expected) return false;
  const a = Buffer.from(String(pin || ''));
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
// ---- Forgot PIN: Email OTP (Principal of pasand 2026-12-28, free) ----
// PIN screen on Forgot PIN -> Principal/Staff choose -> 6 digit OTP
// school email mps.lyh@gmail.com on jata is -> OTP correct ho to
// New PIN + Confirm PIN -> new PIN DATA_DIR/pin-store.json in only
// scrypt hash of surat in saved, old PIN (env one also) closed.
// OTP kabhi plain save/log not hota: hash, 10 minute expiry, 5 ghalat
// koshish on finished, again send 60 second after. Railway on Gmail
// SMTP port 587 and 465 dono ETIMEDOUT hue, therefore pehla rasta Brevo
// HTTPS API is: Railway Variables in BREVO_API_KEY, and verified
// sender of liye BREVO_SENDER_EMAIL (na ho to school email). Brevo key
// na ho to old SMTP setup fallback is: SMTP_HOST, SMTP_PORT,
// SMTP_USER, SMTP_PASS. Setup na ho to clean message, jhooti kamyabi not.
// pin-store.json Data Backup in shamil NAHI (whitelist in not is).
const PIN_STORE_FILE = path.join(DATA_DIR, 'pin-store.json');
const OTP_EMAIL = 'mps.lyh@gmail.com';
const otpStore = new Map(); // role -> { salt, hash, expiresAt, attempts }
const otpLastSent = new Map(); // role -> timestamp (resend 60s rok)
function loadPinStore() {
  try {
    const p = JSON.parse(fs.readFileSync(PIN_STORE_FILE, 'utf8'));
    if (p && typeof p === 'object' && !Array.isArray(p)) return p;
  } catch (e) {
    try {
      const p = JSON.parse(fs.readFileSync(PIN_STORE_FILE + '.bak', 'utf8'));
      if (p && typeof p === 'object' && !Array.isArray(p)) return p;
    } catch (e2) {}
  }
  return {};
}
function hashSecret(value) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(value), salt, 64).toString('hex');
  return { salt, hash };
}
function verifySecretHash(value, rec) {
  if (!rec || !rec.salt || !rec.hash) return false;
  try {
    const a = crypto.scryptSync(String(value || ''), rec.salt, 64);
    const b = Buffer.from(rec.hash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) { return false; }
}
function pinOverride(role) {
  const rec = loadPinStore()[role];
  return rec && rec.salt && rec.hash ? rec : null;
}
function pinIsSet(role) {
  return Boolean(pinOverride(role) || (role === 'staff' ? STAFF_PIN : APP_PIN));
}
function verifyRolePin(role, pin) {
  const rec = pinOverride(role);
  if (rec) return verifySecretHash(pin, rec);
  return pinMatches(pin, role === 'staff' ? STAFF_PIN : APP_PIN);
}
function smtpConfig() {
  const host = (process.env.SMTP_HOST || '').trim();
  const port = parseInt(process.env.SMTP_PORT || '', 10);
  const user = (process.env.SMTP_USER || '').trim();
  // Gmail App Password aksar 4-4 harf of groups in spaces of with
  // dikhta is; spaces samet copy ho jaye to SMTP auth fail ho jata is.
  // Is liye password of all spaces (beech ones also) automatically hata two.
  const pass = (process.env.SMTP_PASS || '').replace(/\s+/g, '');
  if (!nodemailer || !host || !port || !user || !pass) return null;
  // Port 587 on Railway from ETIMEDOUT aya, therefore port of calculation from
  // setting fix is: 465 = secure true (SSL), 587 = secure false +
  // requireTLS true (STARTTLS required). SMTP_SECURE env ab not parha jata
  // so that ghalat value from connection na toote.
  return {
    host, port, user, pass,
    secure: port === 465,
    requireTLS: port === 587,
    from: (process.env.SMTP_FROM || '').trim() || user
  };
}
function brevoConfig() {
  const apiKey = (process.env.BREVO_API_KEY || '').trim();
  if (!apiKey) return null;
  return {
    apiKey,
    senderEmail: (process.env.BREVO_SENDER_EMAIL || '').trim() || OTP_EMAIL,
    // Only test/mock of liye override; aam halat in Brevo of asal
    // HTTPS endpoint hi istemal hota is.
    apiUrl: (process.env.BREVO_API_URL || '').trim() || 'https://api.brevo.com/v3/smtp/email'
  };
}
function emailOtpConfigured() {
  return Boolean(brevoConfig() || smtpConfig());
}
async function sendOtpEmail(role, otp) {
  const roleName = role === 'staff' ? 'Staff' : 'Principal';
  const subject = 'MPS App ' + roleName + ' PIN Reset Code';
  const text = 'Assalam-o-Alaikum,\n\nYour MPS App ' + roleName + ' PIN reset code is: ' + otp +
    '\n\nThis code will expire in 10 minutes. If you did not ask for this code, please ignore this email.\n\nMadina Public School';

  // Pehla rasta Brevo HTTPS API: Railway SMTP timeout from bachta is.
  const brevo = brevoConfig();
  if (brevo) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    let response;
    try {
      response = await fetch(brevo.apiUrl, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          'api-key': brevo.apiKey
        },
        body: JSON.stringify({
          sender: { name: 'Madina Public School', email: brevo.senderEmail },
          to: [{ email: OTP_EMAIL }],
          subject,
          textContent: text
        }),
        signal: controller.signal
      });
    } catch (e) {
      const err = new Error(e && e.name === 'AbortError'
        ? 'Brevo API request timed out'
        : 'Brevo API request failed: ' + String((e && e.message) || e || 'Unknown error'));
      err.code = e && e.name === 'AbortError' ? 'BREVO_TIMEOUT' : 'BREVO_REQUEST_FAILED';
      throw err;
    } finally {
      clearTimeout(timer);
    }
    if (!response.ok) {
      let detail = '';
      try {
        const data = await response.json();
        detail = [data && data.code, data && data.message].filter(Boolean).join(' ');
      } catch (e) {}
      const err = new Error('Brevo API error ' + response.status + (detail ? ': ' + detail : ''));
      err.code = 'BREVO_' + response.status;
      err.responseCode = response.status;
      throw err;
    }
    return true;
  }

  // Brevo key na ho to old SMTP setup fallback is.
  const cfg = smtpConfig();
  if (!cfg) return false;
  const transporter = nodemailer.createTransport({
    host: cfg.host, port: cfg.port, secure: cfg.secure,
    requireTLS: cfg.requireTLS,
    auth: { user: cfg.user, pass: cfg.pass },
    connectionTimeout: 15000, greetingTimeout: 15000, socketTimeout: 15000
  });
  await transporter.sendMail({
    from: cfg.from,
    to: OTP_EMAIL,
    subject,
    text
  });
  return true;
}
function requireAuth(req, res, next) {
  const token = req.get('x-app-token') || '';
  const role = token ? tokens.get(token) : '';
  if (role) { req.role = role; return next(); }
  return res.status(401).json({ error: 'PIN required. Please enter the school PIN.' });
}
function requirePrincipal(req, res, next) {
  if (req.role === 'principal') return next();
  return res.status(403).json({ error: 'Only the Principal can do this.' });
}

// Staff names given by the Principal (2026-12-12). Seeded when the staff
// list is empty so they survive free-hosting data resets; WhatsApp numbers
// are added later by editing each staff member in the app.
const DEFAULT_STAFF = [
  'Sir Mudasir', 'Sir Majeed', 'Sir Ashraf', 'Sir Saeed', 'Sir Haseeb',
  'Teacher Gull', 'Teacher Ayesha', 'Teacher Humaira', 'Teacher Nadia',
  'Teacher Safia', 'Teacher Samreen'
].map((name, i) => ({ id: 'staff-' + (i + 1), name, gender: i < 5 ? 'Male' : 'Female', role: 'Teacher', whatsappNumber: '' }))
  .concat([
    { id: 'staff-12', name: 'M Ibrahim', gender: 'Male', role: 'Peon', whatsappNumber: '' },
    { id: 'staff-13', name: 'M Adnan', gender: 'Male', role: 'Security Guard', whatsappNumber: '' }
  ]);

function normalizeCategory(v) { return String(v || '').trim().toUpperCase() === 'PEF' ? 'PEF' : (String(v || '').trim() ? 'Non PEF' : ''); }
function inferredCategory(st) {
  const c = normalizeCategory(st && st.category);
  if (c) return c;
  if (st && (st.source === 'SIS Booklet' || st.nadraStatus || st.lastStatus || st.subjectGroup)) return 'PEF';
  return 'Non PEF';
}
const DATA_BACKUP_FILE = DATA_FILE + '.bak';
function readDataFile(file) {
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid data file');
  return parsed;
}
function loadData() {
  let parsed = null;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(DATA_FILE)) {
      const empty = { students: [], attendance: {}, staff: DEFAULT_STAFF.map(s => ({ ...s })), staffSeeded: true };
      try { saveData(empty); } catch (e) { /* still return seeded staff below */ }
      return empty;
    }
    try {
      parsed = readDataFile(DATA_FILE);
    } catch (e) {
      // Main file unreadable/corrupt: recover last good backup instead of
      // returning empty students/staff (that made the Staff list blank).
      try { parsed = readDataFile(DATA_BACKUP_FILE); } catch (e2) { parsed = null; }
      if (!parsed) {
        return { students: [], attendance: {}, staff: DEFAULT_STAFF.map(s => ({ ...s })), staffSeeded: true };
      }
    }
    if (!Array.isArray(parsed.students)) parsed.students = [];
    if (!Array.isArray(parsed.staff)) parsed.staff = [];
    if (!parsed.attendance || typeof parsed.attendance !== 'object') parsed.attendance = {};
    let migrated = false;
    parsed.students = parsed.students.filter(st => st && typeof st === 'object');
    parsed.students.forEach((st) => {
      const cat = inferredCategory(st);
      if (st.category !== cat) { st.category = cat; migrated = true; }
      if (!st.source) { st.source = cat === 'PEF' ? 'SIS Booklet' : 'Manual'; migrated = true; }
    });
    // Staff: drop only broken entries, keep every added staff member and
    // their edited details/WhatsApp. Until staffSeeded is set, merge back
    // any of the original 13 who are missing (by id or name) so the Staff
    // list always shows them; after that, Resign stays resigned.
    const staffBefore = parsed.staff.length;
    parsed.staff = parsed.staff.filter(m => m && typeof m === 'object' && String(m.name || '').trim());
    if (parsed.staff.length !== staffBefore) migrated = true;
    if (!parsed.staffSeeded) {
      DEFAULT_STAFF.forEach(d => {
        const exists = parsed.staff.some(m => m.id === d.id ||
          String(m.name).trim().toLowerCase() === d.name.toLowerCase());
        if (!exists) { parsed.staff.push({ ...d }); migrated = true; }
      });
      parsed.staffSeeded = true;
      migrated = true;
    }
    parsed.staff.forEach(m => {
      if (!m.gender) {
        const d = DEFAULT_STAFF.find(x => x.id === m.id ||
          String(m.name).trim().toLowerCase() === x.name.toLowerCase());
        if (d) { m.gender = d.gender; migrated = true; }
      }
    });
    if (migrated) {
      // A failed migration write must not throw away the loaded data.
      try { saveData(parsed); } catch (e) { /* return parsed anyway */ }
    }
    return parsed;
  } catch (e) {
    if (parsed) return parsed;
    return { students: [], attendance: {}, staff: DEFAULT_STAFF.map(s => ({ ...s })), staffSeeded: true };
  }
}

function saveData(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  // Keep the previous good file as backup, then replace atomically so a
  // crash mid-write can never leave a half-written data.json behind.
  try { if (fs.existsSync(DATA_FILE)) fs.copyFileSync(DATA_FILE, DATA_BACKUP_FILE); } catch (e) {}
  fs.renameSync(tmp, DATA_FILE);
}

// SIS Booklet page is INFORMATION ONLY (Principal's instruction 2026-12-23):
// booklet upload of remaining app/pages from any link not. Upload from main
// students data na add hota is, na update, na change -- Home totals,
// graphs, Students search, Payment and Attendance on any asar not.
// Booklet only PEF last-visit status check/tarteeb of liye is (kitne
// absent / verify hue), therefore us of data alag file booklet.json in
// store hota is, data.json (main students) to haath not lagta.
const BOOKLET_FILE = path.join(DATA_DIR, 'booklet.json');
// Reset safety (Principal 2026-12-24): reset from first previous booklet of
// backup alag file in saved rehta is so that mistake from OK ho jaye to
// Undo Reset from wohi booklet back aa can. New booklet upload hote hi
// backup finished ho jata is, so that new booklet old from overwrite na ho.
const BOOKLET_BACKUP_FILE = path.join(DATA_DIR, 'booklet-backup.json');
// Double Absent (Principal 2026-12-24): reset of went booklet only Undo
// of liye not, "Previous Booklet" history of tor on also saved rehti
// is. New booklet upload ho to which students pichli and new dono in
// Absent/Not Verified hon that Double Absent show hote are, because PEF
// double absent of payment not deta (students system in add rehte are,
// only payment not milti). Ye only show/warning is -- main students
// data, Home counts and Payment calculation on any asar not.
const BOOKLET_PREVIOUS_FILE = path.join(DATA_DIR, 'booklet-previous.json');
// Atomic JSON save: first tmp file, old good file .bak in, then
// rename -- crash on aadhi file kabhi not banti.
function saveJsonAtomic(file, obj) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  try { if (fs.existsSync(file)) fs.copyFileSync(file, file + '.bak'); } catch (e) {}
  fs.renameSync(tmp, file);
}
// File mojood ho but corrupt ho to .bak from recover karo. File hi na ho
// (for example reset of after booklet.json) to some back na lao.
function loadJsonWithBackup(file) {
  if (!fs.existsSync(file)) return null;
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {}
  try { return JSON.parse(fs.readFileSync(file + '.bak', 'utf8')); } catch (e) {}
  return null;
}
// ---- Holidays (Principal 2026-12-29) ----
// Sunday automatically holiday is. Summer/Winter vacations, Govt ya local
// holiday Principal From-To date + name of with add karta is; data
// DATA_DIR/holidays.json in atomic save + .bak backup of with.
// Holiday day students of attendance %/absent/AI and staff salary
// leave/deduction in not gina jata, and that day attendance lagti also not.
const HOLIDAYS_FILE = path.join(DATA_DIR, 'holidays.json');
function loadHolidays() {
  const d = loadJsonWithBackup(HOLIDAYS_FILE);
  const list = d && Array.isArray(d.holidays) ? d.holidays : (Array.isArray(d) ? d : []);
  return list.filter(h => h && validDateStr(h.from) && validDateStr(h.to) && h.from <= h.to)
    .map(h => ({ id: String(h.id || ''), name: String(h.name || 'Holiday').slice(0, 80),
      from: h.from, to: h.to, createdAt: h.createdAt || null }))
    .sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
}
function saveHolidays(holidays) { saveJsonAtomic(HOLIDAYS_FILE, { holidays }); }
function isSundayDate(date) {
  const d = new Date(String(date || '') + 'T00:00:00Z');
  return !isNaN(d) && d.getUTCDay() === 0;
}
function holidayForDate(date, holidays) {
  const d = validDateStr(date);
  if (!d) return null;
  if (isSundayDate(d)) return { name: 'Sunday', from: d, to: d, sunday: true };
  const hit = (holidays || loadHolidays()).find(h => d >= h.from && d <= h.to);
  return hit ? { id: hit.id, name: hit.name, from: hit.from, to: hit.to } : null;
}
function holidayBlockError(date) {
  const h = holidayForDate(date);
  return h ? ('Holiday (' + h.name + '). Attendance is not marked or counted on this day.') : '';
}
function loadBooklet() {
  const b = loadJsonWithBackup(BOOKLET_FILE);
  if (b && Array.isArray(b.students)) return b;
  return null;
}
function saveBooklet(booklet) {
  saveJsonAtomic(BOOKLET_FILE, booklet);
}
function loadBookletBackup() {
  const b = loadJsonWithBackup(BOOKLET_BACKUP_FILE);
  if (b && b.booklet && Array.isArray(b.booklet.students)) return b;
  return null;
}
function saveBookletBackup(booklet, previousBeforeReset) {
  const backup = { resetAt: new Date().toISOString(), booklet, previousBeforeReset: previousBeforeReset || null };
  saveJsonAtomic(BOOKLET_BACKUP_FILE, backup);
  return backup;
}
function clearBookletBackup() {
  try { fs.unlinkSync(BOOKLET_BACKUP_FILE); } catch (e) {}
  try { fs.unlinkSync(BOOKLET_BACKUP_FILE + '.bak'); } catch (e) {}
}
// Previous Booklet history: { savedAt, booklet }. Reset on current booklet
// yahan save hoti is; new upload isay delete not karti. Agle reset on
// which booklet reset will be wohi new previous booklet ban will go.
function loadPreviousBooklet() {
  const b = loadJsonWithBackup(BOOKLET_PREVIOUS_FILE);
  if (b && b.booklet && Array.isArray(b.booklet.students)) return b;
  // Purana seedha format (booklet automatically) also chal jaye.
  if (b && Array.isArray(b.students)) return { savedAt: b.at || null, booklet: b };
  return null;
}
function savePreviousBooklet(booklet) {
  const previous = { savedAt: new Date().toISOString(), booklet };
  saveJsonAtomic(BOOKLET_PREVIOUS_FILE, previous);
  return previous;
}
function clearPreviousBooklet() {
  try { fs.unlinkSync(BOOKLET_PREVIOUS_FILE); } catch (e) {}
  try { fs.unlinkSync(BOOKLET_PREVIOUS_FILE + '.bak'); } catch (e) {}
}
// ---- Double Absent matching ----
// Mehfooz tareeqa: first Reg No (spaces/dashes ignore), Reg match na mile
// to B-Form (only complete 13 digit), that also na mile to Student Name +
// Father Name. Class match required not, class change can is. One student
// one hi dafa gina jata is -- duplicate entry double count not karti,
// and one pichla student two naye students from match not hota.
function bookletRegKey(st) {
  return String((st && st.registrationNo) || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function bookletBFormKey(st) {
  const digits = String((st && st.bFormNo) || '').replace(/[^0-9]/g, '');
  return digits.length === 13 ? digits : '';
}
function bookletNameKey(st) {
  const clean = (v) => String(v || '').toLowerCase().replace(/[^a-z0-9 ]/g, ' ').replace(/\s+/g, ' ').trim();
  const name = clean(st && st.name);
  const father = clean(st && st.fatherName);
  return (name && father) ? name + '|' + father : '';
}
function bookletAbsentStudents(booklet) {
  const list = (booklet && Array.isArray(booklet.students)) ? booklet.students : [];
  return list.filter((st) => st && normalizeLastStatus(st.lastStatus) === 'Absent/Not Verified');
}
// Do entries one hi students of duplicate are? Reg ya B-Form same ho to
// haan. Name+father same ho but dono of Reg also alag hon and B-Form also
// alag hon to alag students samjho (for example judwa), duplicate na kato.
function bookletSameChild(a, b) {
  const regA = bookletRegKey(a), regB = bookletRegKey(b);
  if (regA && regB && regA === regB) return true;
  const bfA = bookletBFormKey(a), bfB = bookletBFormKey(b);
  if (bfA && bfB && bfA === bfB) return true;
  const nameA = bookletNameKey(a), nameB = bookletNameKey(b);
  if (nameA && nameA === nameB) {
    if (regA && regB && regA !== regB && bfA && bfB && bfA !== bfB) return false;
    return true;
  }
  return false;
}
function bookletDedupeAbsent(list) {
  const out = [];
  for (const st of list) {
    if (!out.some((kept) => bookletSameChild(kept, st))) out.push(st);
  }
  return out;
}
function computeDoubleAbsent(currentBooklet) {
  const previous = loadPreviousBooklet();
  const previousBooklet = previous ? previous.booklet : null;
  // Apni hi booklet from compare na ho (for example Undo of after old
  // comparison chipka na rahe): id same ho to pichli not mani jati.
  const sameBooklet = Boolean(currentBooklet && previousBooklet &&
    currentBooklet.bookletId && previousBooklet.bookletId &&
    currentBooklet.bookletId === previousBooklet.bookletId);
  const available = Boolean(previousBooklet && !sameBooklet);
  const previousAbsent = available ? bookletDedupeAbsent(bookletAbsentStudents(previousBooklet)) : [];
  const result = {
    available,
    previousTotal: available ? previousBooklet.students.length : 0,
    previousAbsent: previousAbsent.length,
    previousSavedAt: available ? (previous.savedAt || previousBooklet.at || null) : null,
    count: 0,
    students: [],
  };
  if (!available || !currentBooklet) return result;
  const currentAbsent = bookletDedupeAbsent(bookletAbsentStudents(currentBooklet));
  const usedPrevious = new Set();
  const matchedCurrent = new Set();
  const passes = [
    { key: bookletRegKey, guard: null },
    { key: bookletBFormKey, guard: null },
    // Name+father aakhri sahara is. Dono taraf Reg also alag hon and
    // B-Form also alag hon to this alag students are, name from match na karo.
    { key: bookletNameKey, guard: (cur, prev) => {
        const regC = bookletRegKey(cur), regP = bookletRegKey(prev);
        const bfC = bookletBFormKey(cur), bfP = bookletBFormKey(prev);
        return !(regC && regP && regC !== regP && bfC && bfP && bfC !== bfP);
      } },
  ];
  for (const pass of passes) {
    const prevByKey = new Map();
    previousAbsent.forEach((prev, i) => {
      if (usedPrevious.has(i)) return;
      const k = pass.key(prev);
      if (k && !prevByKey.has(k)) prevByKey.set(k, i);
    });
    currentAbsent.forEach((cur, ci) => {
      if (matchedCurrent.has(ci)) return;
      const k = pass.key(cur);
      if (!k || !prevByKey.has(k)) return;
      const pi = prevByKey.get(k);
      if (usedPrevious.has(pi)) return;
      if (pass.guard && !pass.guard(cur, previousAbsent[pi])) return;
      usedPrevious.add(pi);
      matchedCurrent.add(ci);
    });
  }
  result.students = currentAbsent
    .filter((st, ci) => matchedCurrent.has(ci))
    .map((st) => ({
      name: st.name || '',
      fatherName: st.fatherName || '',
      class: st.class || '',
      registrationNo: st.registrationNo || '',
      lastStatus: 'Absent/Not Verified',
    }));
  result.count = result.students.length;
  return result;
}
// Undo only tab available is jab current booklet reset ho chuki ho and
// backup mojood ho. New booklet aa jaye to undo closed (backup clear).
function bookletUndoInfo() {
  if (loadBooklet()) return { available: false, total: 0, resetAt: null };
  const backup = loadBookletBackup();
  if (!backup) return { available: false, total: 0, resetAt: null };
  return { available: true, total: backup.booklet.students.length, resetAt: backup.resetAt || null };
}
function bookletUploaded() {
  const b = loadBooklet();
  return Boolean(b && b.done);
}

// Convert a Pakistani mobile number to wa.me international format.
// 0305xxxxxxx -> 92305xxxxxxx ; 92305... stays ; +92305... -> 92305...
function toWaNumber(raw) {
  let n = String(raw || '').replace(/[^0-9]/g, '');
  if (n.startsWith('00')) n = n.slice(2);
  if (n.startsWith('0')) n = '92' + n.slice(1);
  return n;
}

app.use('/api/students/upload-sis', express.raw({ type: ['application/pdf','application/octet-stream'], limit: '2gb' }));
app.use((err, req, res, next) => { if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'File is too large for one upload. Please refresh the app and upload again; large booklets now upload in small parts.' }); if (err && err.type && err.type.startsWith('entity.')) return res.status(400).json({ error: 'Upload was interrupted. Please check your internet and upload the booklet again.' }); next(err); });
app.use(express.json({ limit: '2gb' }));
// v5 unified: website + MPS App on ONE server / one domain.
// Only these named files are served - server.js, data.json and package
// files are never web-accessible.
const PUBLIC_FILES = {
  '/': 'website.html',
  '/app': 'app.html',
  '/logo.jpg': 'logo.jpg',
  '/logo-anim.gif': 'logo-anim.gif',
  '/hero-classroom.jpg': 'hero-classroom.jpg',
  '/assembly.jpg': 'assembly.jpg',
  '/classroom.jpg': 'classroom.jpg',
  '/students.jpg': 'students.jpg',
  '/main-gate.jpg': 'main-gate.jpg',
  '/principal.jpg': 'principal.jpg',
  '/vision.jpg': 'vision.jpg',
  '/mission.jpg': 'mission.jpg',
  '/pef.jpg': 'pef.jpg',
  '/punjab.jpg': 'punjab.jpg',
  '/freebooks.jpg': 'freebooks.jpg',
  '/zerofee.jpg': 'zerofee.jpg',
  '/slide4.jpg': 'slide4.jpg',
  '/slide3.jpg': 'slide3.jpg',
  '/slide2.jpg': 'slide2.jpg',
  '/slide1.jpg': 'slide1.jpg'
};
for (const [route, file] of Object.entries(PUBLIC_FILES)) {
  app.get(route, (req, res) => res.sendFile(path.join(__dirname, file)));
}


// ---- Gallery photos (Principal uploads; public viewing) ----
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const GALLERY_FILE = path.join(DATA_DIR, 'gallery.json');
function loadGallery() {
  try { const g = JSON.parse(fs.readFileSync(GALLERY_FILE, 'utf8')); return Array.isArray(g) ? g : []; }
  catch (e) { return []; }
}
function saveGallery(g) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(GALLERY_FILE, JSON.stringify(g, null, 2));
}
app.get('/api/gallery', (req, res) => res.json(loadGallery()));
// ---- Website staff profiles (Principal edits via Admin login) ----
const PROFILES_FILE = path.join(DATA_DIR, 'staff-profiles.json');
const DEFAULT_PROFILES = [
  { name: 'Ghulam Mustafa', role: 'Principal', group: 'Principal', detail: 'Principal, Madina Public School. 0305-2604160', photo: '' },
  ...['Sir Mudasir','Sir Majeed','Sir Ashraf','Sir Saeed','Sir Haseeb'].map(name => ({ name, role: 'Teacher', group: 'Male Teachers', detail: 'Madina Public School.', photo: '' })),
  ...['Teacher Gull','Teacher Ayesha','Teacher Humaira','Teacher Nadia','Teacher Safia','Teacher Samreen'].map(name => ({ name, role: 'Teacher', group: 'Female Teachers', detail: 'Madina Public School.', photo: '' })),
  { name: 'M Ibrahim', role: 'Peon', group: 'Support Staff', detail: 'Madina Public School.', photo: '' },
  { name: 'M Adnan', role: 'Security Guard', group: 'Support Staff', detail: 'Madina Public School.', photo: '' }
];
function loadProfiles() {
  try { const p = JSON.parse(fs.readFileSync(PROFILES_FILE, 'utf8')); return Array.isArray(p) && p.length ? p : DEFAULT_PROFILES; }
  catch (e) { return DEFAULT_PROFILES; }
}
app.get('/api/staff-profiles', (req, res) => res.json(loadProfiles()));

app.get('/uploads/:name', (req, res) => {
  if (!/^[a-z0-9-]+\.(jpg|png|webp)$/.test(req.params.name)) return res.status(404).end();
  res.sendFile(path.join(UPLOAD_DIR, req.params.name), (err) => { if (err && !res.headersSent) res.status(404).end(); });
});

app.get('/api/health', (req, res) => res.json({ ok: true, school: 'Madina Public School' }));

// Is a PIN configured? (does not reveal the PIN)
app.get('/api/auth-status', (req, res) => res.json({
  pinSet: pinIsSet('principal'), staffPinSet: pinIsSet('staff'),
  emailOtpSet: emailOtpConfigured()
}));

// POST /api/login { pin } -> { token }  (token is random, not the PIN)
app.post('/api/login', (req, res) => {
  const { pin, role: wantRole } = req.body || {};
  if (wantRole !== 'staff' && !pinIsSet('principal')) {
    return res.status(503).json({ error: 'PIN not set. Set APP_PIN in Railway Variables.' });
  }
  let role = '';
  if (wantRole === 'principal' && verifyRolePin('principal', pin)) role = 'principal';
  else if (wantRole === 'staff' && verifyRolePin('staff', pin)) role = 'staff';
  else if (!wantRole && verifyRolePin('principal', pin)) role = 'principal';
  else if (!wantRole && verifyRolePin('staff', pin)) role = 'staff';
  if (!role) return res.status(401).json({ error: 'Wrong PIN. Please try again.' });
  const token = crypto.randomBytes(32).toString('hex');
  tokens.set(token, role);
  res.json({ token, role });
});

// POST /api/forgot-pin { role } -> OTP school email on.
// Email setup na ho to 503 clean message; OTP bheje baghair kamyabi not.
app.post('/api/forgot-pin', async (req, res) => {
  const role = req.body && req.body.role === 'staff' ? 'staff' : 'principal';
  if (!emailOtpConfigured()) {
    return res.status(503).json({ error: 'Email setup pending. OTP email is not set up yet. Please set BREVO_API_KEY or SMTP in Railway Variables.' });
  }
  const now = Date.now();
  const last = otpLastSent.get(role) || 0;
  if (now - last < 60000) {
    const wait = Math.ceil((60000 - (now - last)) / 1000);
    return res.status(429).json({ error: 'Please wait ' + wait + ' seconds, then send the code again.', waitSeconds: wait });
  }
  const otp = String(crypto.randomInt(100000, 1000000));
  try {
    await sendOtpEmail(role, otp);
  } catch (e) {
    // Railway logs in asal reason dikhe (auth fail / connection waghera)
    // so that masla pakra ja sake. Key, password and OTP kabhi log not hote:
    // message in aa also jayein to first chhupa diye jate are.
    let mailError = String((e && e.message) || e || 'Unknown mail error');
    const passRaw = process.env.SMTP_PASS || '';
    const brevoKey = (process.env.BREVO_API_KEY || '').trim();
    [otp, brevoKey, passRaw, passRaw.replace(/\s+/g, '')].forEach((secret) => {
      if (secret) mailError = mailError.split(secret).join('[hidden]');
    });
    console.error('OTP email send failed:', (e && e.code) || 'NO_CODE',
      (e && e.responseCode) || '', mailError.slice(0, 300));
    return res.status(502).json({ error: 'OTP email could not be sent. Please check the email setup and try again.' });
  }
  const rec = hashSecret(otp);
  otpStore.set(role, { salt: rec.salt, hash: rec.hash, expiresAt: now + 10 * 60 * 1000, attempts: 0 });
  otpLastSent.set(role, now);
  res.json({ ok: true, message: 'OTP sent to school email.' });
});

// POST /api/reset-pin { role, otp, newPin, confirmPin }
// OTP correct + new PIN correct ho to PIN hash save, old PIN and us role
// of purane login token closed.
app.post('/api/reset-pin', (req, res) => {
  const body = req.body || {};
  const role = body.role === 'staff' ? 'staff' : 'principal';
  const otp = String(body.otp || '').trim();
  const newPin = String(body.newPin || '').trim();
  const confirmPin = String(body.confirmPin || '').trim();
  if (!/^\d{4,10}$/.test(newPin)) {
    return res.status(400).json({ error: 'New PIN must be 4 to 10 digits.' });
  }
  if (newPin !== confirmPin) {
    return res.status(400).json({ error: 'New PIN and Confirm PIN do not match.' });
  }
  const otherRole = role === 'staff' ? 'principal' : 'staff';
  if (pinIsSet(otherRole) && verifyRolePin(otherRole, newPin)) {
    return res.status(400).json({ error: 'New PIN must be different from the ' + (otherRole === 'staff' ? 'Staff' : 'Principal') + ' PIN.' });
  }
  const rec = otpStore.get(role);
  if (!rec || Date.now() > rec.expiresAt) {
    otpStore.delete(role);
    return res.status(400).json({ error: 'OTP expired or not sent. Please send a new OTP.' });
  }
  if (!verifySecretHash(otp, rec)) {
    rec.attempts += 1;
    if (rec.attempts >= 5) {
      otpStore.delete(role);
      return res.status(400).json({ error: 'Too many wrong OTP attempts. Please send a new OTP.' });
    }
    return res.status(400).json({ error: 'Wrong OTP. ' + (5 - rec.attempts) + ' attempts left.' });
  }
  try {
    const store = loadPinStore();
    const hashed = hashSecret(newPin);
    store[role] = { salt: hashed.salt, hash: hashed.hash, updatedAt: new Date().toISOString() };
    saveJsonAtomic(PIN_STORE_FILE, store);
    try { fs.chmodSync(PIN_STORE_FILE, 0o600); } catch (e) {}
  } catch (e) {
    return res.status(500).json({ error: 'New PIN could not be saved. Please try again.' });
  }
  otpStore.delete(role);
  for (const [token, r] of tokens) if (r === role) tokens.delete(token);
  res.json({ ok: true, message: (role === 'staff' ? 'Staff' : 'Principal') + ' PIN changed. Please login with the new PIN.' });
});

app.post('/api/logout', (req, res) => {
  const token = req.get('x-app-token') || '';
  if (token) tokens.delete(token);
  res.json({ ok: true });
});

// Everything below needs the PIN token.
app.use('/api', requireAuth);
// GET /api/holidays -- Principal and Staff dono dekh can are
app.get('/api/holidays', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ holidays: loadHolidays(), sundayAuto: true });
});
// POST /api/holidays { name, from, to } -- only Principal add kare
app.post('/api/holidays', requirePrincipal, (req, res) => {
  const name = String((req.body && req.body.name) || '').trim().slice(0, 80);
  const from = validDateStr(req.body && req.body.from);
  const to = validDateStr(req.body && (req.body.to || req.body.from));
  if (!name) return res.status(400).json({ error: 'Please write the holiday name, e.g. Winter Vacations.' });
  if (!from || !to) return res.status(400).json({ error: 'Please select correct From and To dates.' });
  if (to < from) return res.status(400).json({ error: 'To date cannot be before From date.' });
  const days = Math.round((new Date(to + 'T00:00:00Z') - new Date(from + 'T00:00:00Z')) / 86400000) + 1;
  if (days > 366) return res.status(400).json({ error: 'A holiday can be at most 366 days.' });
  const holidays = loadHolidays();
  const entry = { id: crypto.randomUUID(), name, from, to, createdAt: new Date().toISOString() };
  holidays.push(entry);
  saveHolidays(holidays);
  res.status(201).json({ ok: true, holiday: entry, holidays: loadHolidays() });
});
// DELETE /api/holidays/:id -- only Principal delete kare
app.delete('/api/holidays/:id', requirePrincipal, (req, res) => {
  const holidays = loadHolidays();
  const next = holidays.filter(h => h.id !== req.params.id);
  if (next.length === holidays.length) return res.status(404).json({ error: 'Holiday not found.' });
  saveHolidays(next);
  res.json({ ok: true, holidays: next });
});


app.get('/api/classes', (req, res) => res.json(CLASSES));

function docBool(v) { return v === true || v === 'true' || v === 1; }
// Student status: 'Active' (default), 'Pass Out' (Class 10 from promote)
// ya 'Dropped' (Drop button). Pass Out and Dropped dono of data delete
// not hota -- Principal search karke check/restore kar can is --
// but Home totals/graph/Payment/Attendance/Absent/Notice in count
// ya show not hote, and staff to also nazar not aate.
function studentStatus(s) { return s && (s.status === 'Pass Out' || s.status === 'Dropped') ? s.status : 'Active'; }
function isActiveStudent(s) { return studentStatus(s) === 'Active'; }

// ---- Leaving Certificate serial (MPS-001-26 format) ----
// Serial = MPS- + 3 digit number + - + 2 digit year. Saal certificate
// issue honay one date of hota is; every year of counter alag is
// (2027 in MPS-001-27 from start). Purana format MPS-001 one record
// number wohi rakhta is, show/print in akhir in issue year lag
// jata is (MPS-001-26). Duplicate serial kabhi not banta.
function formatCertNo(seq, year) {
  return 'MPS-' + String(seq).padStart(3, '0') + '-' + String(year).slice(-2).padStart(2, '0');
}
function parseCertNo(v) {
  const m = String(v || '').trim().toUpperCase().match(/^MPS-(\d+)(?:-(\d{2}))?$/);
  return m ? { seq: parseInt(m[1], 10) || 0, yearSuffix: m[2] || null } : null;
}
function certYearFromValue(v) {
  const m = String(v || '').match(/^(\d{4})-/);
  return m ? parseInt(m[1], 10) : null;
}
function normalizeLeavingCertificate(cert) {
  if (!cert || !cert.certNo) return cert;
  const parsed = parseCertNo(cert.certNo);
  const seq = parseInt(cert.certSeq, 10) || (parsed ? parsed.seq : 0);
  if (!seq) return { ...cert };
  let year = parseInt(cert.certYear, 10) || parseInt(cert.year, 10) || null;
  if (!year && parsed && parsed.yearSuffix) year = 2000 + parseInt(parsed.yearSuffix, 10);
  if (!year) year = certYearFromValue(cert.date) || certYearFromValue(cert.issuedAt);
  if (!year) year = new Date().getFullYear();
  return { ...cert, certNo: formatCertNo(seq, year), certSeq: seq, certYear: year };
}
// Purana one hi counter (leavingCertificateCounter) year-wise counters
// (leavingCertificateCounters) in migrate hota is; issued records
// delete not hote and every year of max number saved rehta is.
function migrateCertCounters(data) {
  const hadCounters = data.leavingCertificateCounters && typeof data.leavingCertificateCounters === 'object' && !Array.isArray(data.leavingCertificateCounters);
  if (!hadCounters) data.leavingCertificateCounters = {};
  const counters = data.leavingCertificateCounters;
  let legacyYear = null, legacyMaxSeq = 0;
  (data.students || []).forEach((x) => {
    if (x.leavingCertificate && x.leavingCertificate.certNo) {
      x.leavingCertificate = normalizeLeavingCertificate(x.leavingCertificate);
      const c = x.leavingCertificate;
      if (c.certSeq && c.certYear) {
        counters[c.certYear] = Math.max(parseInt(counters[c.certYear], 10) || 0, c.certSeq);
        if (c.certSeq > legacyMaxSeq) { legacyMaxSeq = c.certSeq; legacyYear = c.certYear; }
      }
    }
  });
  if (!hadCounters) {
    const legacy = parseInt(data.leavingCertificateCounter, 10) || 0;
    if (legacy > 0) {
      const y = legacyYear || new Date().getFullYear();
      counters[y] = Math.max(parseInt(counters[y], 10) || 0, legacy);
    }
  }
  return counters;
}

function publicStudent(s, role) {
  const { photo, ...rest } = s;
  // Non PEF document checklist: purane record in fields na hon to default
  // false (remaining) show hota is; stored data change/delete not hota.
  const out = { ...rest, category: inferredCategory(s), source: s.source || (inferredCategory(s) === 'PEF' ? 'SIS Booklet' : 'Manual'),
    docPhoto: s.docPhoto === true, docBFormCopy: s.docBFormCopy === true, docFatherCnicCopy: s.docFatherCnicCopy === true,
    status: studentStatus(s), detainedCount: Math.max(0, parseInt(s.detainedCount, 10) || 0) };
  if (role === 'principal' && out.leavingCertificate) out.leavingCertificate = normalizeLeavingCertificate(out.leavingCertificate);
  if (role !== 'principal') { delete out.whatsappNumber; delete out.bFormNo; delete out.fatherCnic; delete out.motherCnic; delete out.dateOfBirth; delete out.admissionDate; delete out.subjectGroup; delete out.nadraStatus; delete out.lastStatus; delete out.category; delete out.source; delete out.docPhoto; delete out.docBFormCopy; delete out.docFatherCnicCopy; delete out.status; delete out.detainedCount; delete out.passOutAt; delete out.lastDetainedAt; delete out.droppedAt; delete out.statusBeforeDrop; delete out.lastDroppedAt; delete out.reactivatedAt; delete out.dropHistory; delete out.leavingCertificate; }
  return out;
}

// ---- Students ----
// Add/Update Student: only Student Name, Father Name, Class and Reg No required are.
// Remaining all optional are (gender, B-Form, father/mother CNIC, DOB, admission
// date, WhatsApp; category default Non PEF) so that less data from also save ho jaye.
function missingRequiredStudentFields(v) {
  const missing = [];
  if (!String(v.name || '').trim()) missing.push('Student Name');
  if (!String(v.fatherName || '').trim()) missing.push('Father Name');
  if (!String(v.class || '').trim()) missing.push('Class');
  if (!String(v.registrationNo || '').trim()) missing.push('Reg No');
  return missing;
}
function requiredStudentError(res, missing) {
  return res.status(400).json({ error: 'Please fill required fields: ' + missing.join(', ') + '. All other fields are optional.' });
}
// ---- Duplicate student entry rokna (PRINCIPAL SAB of rule) ----
// Kisi students of system in double entry not will be. Admission/Serial
// number yani Reg No, ya B-Form No, if first from any student of is
// (Active, Dropped ya Pass Out -- all records) to new student add
// not will be and Duplicate error aye ga. B-Form empty ho to rok not
// lagti (very students of B-Form after in aata is). Update/Reactive
// in your old Reg/B-Form waisa hi rahe to save chal jata is;
// dusre students of number write to save ruk jata is. Purane
// first from mojood duplicate records delete/merge not hote -- AI
// Check unhein batata rehta is, Principal automatically correct kare ga.
// Reg No matching: spaces/dashes/leading zeros of farq ignore hota
// is (MPS-001, MPS 001, mps001, MPS-1 all one), but only number
// one (001) and letter one (MPS001) alag rehte are, ghalat match
// not hota. B-Form only digits found kar dekha jata is and only
// complete 13 digit on duplicate mana jata is.
function normalizeRegNo(v) {
  return String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/\d+/g, (m) => m.replace(/^0+(?=\d)/, ''));
}
function normalizeBFormNo(v) { return String(v || '').replace(/\D/g, ''); }
function duplicateStudentInfo(s) {
  return { name: s.name || '', fatherName: s.fatherName || '', class: s.class || '', status: studentStatus(s) };
}
function duplicateStudentMessage(fieldLabel, existing, failText) {
  const info = duplicateStudentInfo(existing);
  let msg = 'Duplicate Entry! This ' + fieldLabel + ' is already used by ' + info.name +
    ' — Father: ' + (info.fatherName || '-') + ', Class ' + (info.class || '-') + ', ' + info.status +
    '. ' + failText;
  if (info.status === 'Dropped') msg += ' This student is in the Dropped list. Search there and reactivate.';
  else if (info.status === 'Pass Out') msg += ' This student is in the Pass Out list. Search there to check.';
  return msg;
}
// candidate: { registrationNo, bFormNo } naye/save honay ones values.
// existingRecord: Update/Reactive in wohi student of old record
// (Add in null). Only badla hua number check hota is, so that your
// old number waisa hi rehne on save chal jaye and old incomplete
// B-Form entry remaining update to na rokay. Return: null (correct is) ya
// { status, error, duplicate? } -- B-Form/CNIC number error in
// kabhi show not hota, only current students of name/class/status.
function validateStudentIdentity(students, candidate, existingRecord, failText) {
  const regChanged = !existingRecord || normalizeRegNo(candidate.registrationNo) !== normalizeRegNo(existingRecord.registrationNo);
  const bFormDigits = normalizeBFormNo(candidate.bFormNo);
  const bFormChanged = !existingRecord || bFormDigits !== normalizeBFormNo(existingRecord.bFormNo);
  if (bFormChanged && String(candidate.bFormNo || '').trim() && bFormDigits.length !== 13) {
    return { status: 400, error: '⚠️ B-Form is incomplete. Write 13 digits or leave it blank. ' + failText };
  }
  if (regChanged && !normalizeRegNo(candidate.registrationNo)) {
    return { status: 400, error: '⚠️ Please write a correct Admission/Reg No. ' + failText };
  }
  const others = (students || []).filter((s) => !existingRecord || s.id !== existingRecord.id);
  if (regChanged) {
    const regKey = normalizeRegNo(candidate.registrationNo);
    const hit = others.find((s) => normalizeRegNo(s.registrationNo) === regKey);
    if (hit) return { status: 409, error: duplicateStudentMessage('Admission/Reg No', hit, failText), duplicate: { field: 'registrationNo', student: duplicateStudentInfo(hit) } };
  }
  if (bFormChanged && bFormDigits.length === 13) {
    const hit = others.find((s) => normalizeBFormNo(s.bFormNo) === bFormDigits);
    if (hit) return { status: 409, error: duplicateStudentMessage('B-Form No', hit, failText), duplicate: { field: 'bFormNo', student: duplicateStudentInfo(hit) } };
  }
  return null;
}
function sendIdentityError(res, problem) {
  const body = { error: problem.error };
  if (problem.duplicate) body.duplicate = problem.duplicate;
  return res.status(problem.status).json(body);
}
// Student update of new record first copy on banta is; validation
// fail ho to asal record bilkul not badalta. Yehi tareeqa aam Update
// and Dropped student of Reactive+Update dono in chalta is, so that
// data update and status Active one hi saved amal in hon.
function buildStudentUpdate(existing, body) {
  const { name, fatherName, class: cls, registrationNo, whatsappNumber, gender, bFormNo, fatherCnic, dateOfBirth, admissionDate, motherCnic, subjectGroup, nadraStatus, lastStatus, category, docPhoto, docBFormCopy, docFatherCnicCopy } = body || {};
  const clsValue = cls !== undefined && cls !== null ? String(cls).trim() : undefined;
  const cat = category !== undefined ? (normalizeCategory(category) || 'Non PEF') : inferredCategory(existing);
  const missing = missingRequiredStudentFields({
    name: name !== undefined ? name : existing.name,
    fatherName: fatherName !== undefined ? fatherName : existing.fatherName,
    class: clsValue !== undefined ? clsValue : existing.class,
    registrationNo: registrationNo !== undefined ? registrationNo : existing.registrationNo,
  });
  const student = {
    ...existing,
    ...(name !== undefined ? { name: String(name).trim() } : {}),
    ...(gender !== undefined ? { gender: gender === 'Female' ? 'Female' : (gender === 'Male' ? 'Male' : '') } : {}),
    ...(fatherName !== undefined ? { fatherName: String(fatherName).trim() } : {}),
    ...(clsValue !== undefined ? { class: clsValue } : {}),
    ...(registrationNo !== undefined ? { registrationNo: String(registrationNo).trim() } : {}),
    ...(whatsappNumber !== undefined ? { whatsappNumber: String(whatsappNumber).trim() } : {}),
    ...(bFormNo !== undefined ? { bFormNo: String(bFormNo).trim() } : {}),
    ...(fatherCnic !== undefined ? { fatherCnic: String(fatherCnic).trim() } : {}),
    ...(dateOfBirth !== undefined ? { dateOfBirth: String(dateOfBirth).trim() } : {}),
    ...(admissionDate !== undefined ? { admissionDate: String(admissionDate).trim() } : {}),
    ...(motherCnic !== undefined ? { motherCnic: String(motherCnic).trim() } : {}),
    category: cat,
    // Subject Group / Nadra / Last Status are hidden in the app; keep saved values unless explicitly sent.
    ...(subjectGroup !== undefined ? { subjectGroup: String(subjectGroup || '').trim() } : {}),
    ...(nadraStatus !== undefined ? { nadraStatus: String(nadraStatus || '').trim() } : {}),
    ...(lastStatus !== undefined ? { lastStatus: String(lastStatus || '').trim() } : {}),
    // Non PEF document checklist: only bheji went value update hoti is,
    // na bheji jaye to old tick values preserve rehti are (PEF on also).
    ...(docPhoto !== undefined ? { docPhoto: docBool(docPhoto) } : {}),
    ...(docBFormCopy !== undefined ? { docBFormCopy: docBool(docBFormCopy) } : {}),
    ...(docFatherCnicCopy !== undefined ? { docFatherCnicCopy: docBool(docFatherCnicCopy) } : {}),
  };
  return { student, missing, invalidClass: Boolean(clsValue) && !CLASSES.includes(clsValue) };
}
app.get('/api/students', (req, res) => {
  const data = loadData();
  let list = data.students;
  // Staff to only active students (attendance of liye); Principal to
  // Pass Out and Dropped also milte are so that search in badge of with
  // nazar come and check/restore ho sakain.
  if (req.role !== 'principal') list = list.filter(isActiveStudent);
  if (req.query.class) list = list.filter((s) => s.class === req.query.class);
  res.json(list.map((s) => publicStudent(s, req.role)));
});

app.post('/api/students', requirePrincipal, (req, res) => {
  const { name, fatherName, class: cls, registrationNo, whatsappNumber, gender, bFormNo, fatherCnic, dateOfBirth, admissionDate, motherCnic, subjectGroup, nadraStatus, lastStatus, category, docPhoto, docBFormCopy, docFatherCnicCopy } = req.body || {};
  const cat = normalizeCategory(category) || 'Non PEF';
  const missing = missingRequiredStudentFields({ name, fatherName, class: cls, registrationNo });
  if (missing.length) return requiredStudentError(res, missing);
  if (!CLASSES.includes(cls)) return res.status(400).json({ error: 'Invalid class.' });
  const data = loadData();
  // Double entry rok: Reg No ya B-Form first from any of ho to add not.
  const identityProblem = validateStudentIdentity(data.students, { registrationNo, bFormNo }, null, 'Student was not added.');
  if (identityProblem) return sendIdentityError(res, identityProblem);
  const student = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    fatherName: String(fatherName || '').trim(),
    class: cls,
    registrationNo: String(registrationNo || '').trim(),
    whatsappNumber: String(whatsappNumber || '').trim(),
    gender: (gender === 'Female' || gender === 'Male') ? gender : '',
    bFormNo: String(bFormNo || '').trim(),
    fatherCnic: String(fatherCnic || '').trim(),
    dateOfBirth: String(dateOfBirth || '').trim(),
    admissionDate: String(admissionDate || '').trim(),
    motherCnic: String(motherCnic || '').trim(),
    subjectGroup: cat === 'PEF' ? String(subjectGroup || '').trim() : '',
    nadraStatus: cat === 'PEF' ? String(nadraStatus || '').trim() : '',
    lastStatus: cat === 'PEF' ? String(lastStatus || '').trim() : '',
    category: cat,
    // Non PEF document checklist (optional; PEF ho tab also values preserve)
    docPhoto: docBool(docPhoto),
    docBFormCopy: docBool(docBFormCopy),
    docFatherCnicCopy: docBool(docFatherCnicCopy),
    status: 'Active',
    detainedCount: 0,
    source: 'Manual',
  };
  data.students.push(student);
  saveData(data);
  res.status(201).json(publicStudent(student, 'principal'));
});

// ---- Upload SIS Booklet (Principal only) ----
function sisClass(raw) {
  const v = String(raw || '').trim().toUpperCase().replace(/^CLASS\s*/, '').split(/[^A-Z0-9.]+/)[0].replace(/(ST|ND|RD|TH)$/, '');
  if (v === 'NURSERY') return 'Nursery';
  if (v === 'PREP' || v === 'KG' || v === 'K.G') return 'Prep';
  const words = { ONE:'1', TWO:'2', THREE:'3', FOUR:'4', FIVE:'5', SIX:'6', SEVEN:'7', EIGHT:'8', NINE:'9', TEN:'10' };
  if (words[v]) return words[v];
  return CLASSES.includes(v) ? v : '';
}
function sisDate(raw) {
  const v = String(raw || '').trim();
  const months = { jan:'01', feb:'02', mar:'03', apr:'04', may:'05', jun:'06', jul:'07', aug:'08', sep:'09', oct:'10', nov:'11', dec:'12' };
  let m = v.match(/(\d{1,2})[-\/ ]([A-Za-z]{3,9})[-\/ ](\d{4})/);
  if (m && months[m[2].slice(0,3).toLowerCase()]) return m[3] + '-' + months[m[2].slice(0,3).toLowerCase()] + '-' + m[1].padStart(2,'0');
  m = v.match(/(\d{4})-(\d{2})-(\d{2})/); if (m) return v.slice(0,10);
  m = v.match(/(\d{1,2})[\/-](\d{1,2})[\/-](\d{4})/);
  if (m) return m[3] + '-' + m[2].padStart(2,'0') + '-' + m[1].padStart(2,'0');
  return '';
}
function sisCnic(v) { const m = String(v || '').match(/\d{5}-\d{7}-\d/); return m ? m[0] : ''; }
function sisField(block, labels) {
  for (const label of labels) {
    const re = new RegExp(label + '\\s*:\\s*\\n?\\s*([^\\n]+)', 'i');
    const m = block.match(re);
    if (m) return m[1].trim().replace(/\s+/g, ' ');
  }
  return '';
}

// PDF text in status kabhi split aa jata is ("Absent/Not Veri fi ed").
// Compact key (only letters) from correct canonical status banao so that above
// boxes of count and below list heading/count hamesha match two.
function normalizeLastStatus(v) {
  const raw = String(v || '').trim().replace(/\s+/g, ' ');
  if (!raw) return '';
  const key = raw.toLowerCase().replace(/[^a-z]/g, '');
  if (key === 'absentnotverified') return 'Absent/Not Verified';
  if (key === 'notavailablenotavailable') return 'Not Available/Not Available';
  if (key === 'presentverify' || key === 'presentverified') return 'Present/Verify';
  // Unknown status: split words jor two (Veri fi ed -> Verified waghera)
  return raw.replace(/\bVeri\s+fi\s+ed\b/gi, 'Verified')
            .replace(/\bVeri\s+fied\b/gi, 'Verified')
            .replace(/\bVerif\s+ied\b/gi, 'Verified')
            .replace(/\bAvail\s+able\b/gi, 'Available')
            .replace(/\bNot\s+Avail\s+able\b/gi, 'Not Available');
}
function parseSisText(text) {
  const clean = String(text || '').replace(/\r/g, '');
  const students = [];
  // Split on each "Class:" so every booklet card becomes one block; the
  // student name is the "N : Name" header just before it.
  const parts = clean.split(/(?=Class\s*:)/i);
  let pendingName = '';
  for (const part of parts) {
    const nameMatch = part.match(/(?:^|\n)\s*\d+\s*:\s*([A-Za-z][A-Za-z .'-]{1,60})\s*(?:\n|$)/);
    if (!/^Class\s*:/i.test(part.trim())) { if (nameMatch) pendingName = nameMatch[1].trim(); continue; }
    const block = part;
    let name = pendingName;
    if (!name) { const nm = block.match(/Name\s*:\s*([^\n]+)/i); if (nm) name = nm[1].trim(); }
    pendingName = '';
    const fatherMatch = block.match(/\b([SD])\/O\s*:\s*([^\n]+)/i);
    const cls = sisClass(sisField(block, ['Class']));
    const reg = sisField(block, ['Registration No', 'Registration Number', 'Reg No', 'Reg\\. No']);
    if (!name || !cls) continue;
    students.push({
      name,
      fatherName: fatherMatch ? fatherMatch[2].trim() : sisField(block, ['Father Name', 'Father']),
      gender: fatherMatch ? (fatherMatch[1].toUpperCase() === 'D' ? 'Female' : 'Male') : 'Male',
      class: cls,
      registrationNo: reg.replace(/[^0-9A-Za-z-]/g, ''),
      dateOfBirth: sisDate(sisField(block, ['Date Of Birth', 'Date of Birth', 'DOB'])),
      admissionDate: sisDate(sisField(block, ['AdmnDate', 'Admission Date', 'Admn Date'])),
      bFormNo: sisCnic(sisField(block, ['B Form', 'B-Form', 'BForm'])),
      subjectGroup: sisField(block, ['Subject Group']),
      fatherCnic: sisCnic(sisField(block, ['Father CNIC'])),
      motherCnic: sisCnic(sisField(block, ['Mother CNIC'])),
      nadraStatus: sisField(block, ['Nadra verification Status', 'NADRA Verification Status', 'Nadra Status']),
      lastStatus: normalizeLastStatus(sisField(block, ['Last Status'])),
      category: 'PEF',
      source: 'SIS Booklet',
    });
    // Name header of the NEXT card sits at the end of this block.
    const tail = block.match(/(?:^|\n)\s*\d+\s*:\s*([A-Za-z][A-Za-z .'-]{1,60})\s*(?:\n|$)/g);
    if (tail && tail.length) {
      const last = tail[tail.length - 1].match(/\d+\s*:\s*([A-Za-z][A-Za-z .'-]{1,60})/);
      // Only treat as next name if it appears after this card's fields.
      if (last && block.lastIndexOf(last[0]) > block.search(/Last Status|Remarks/i)) pendingName = last[1].trim();
    }
  }
  return students;
}
async function extractPdfText(buf) {
  // pdfjs-dist first: old pdf-parse fails ("bad XRef entry") on many real PDFs.
  try {
    const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
    const doc = await pdfjs.getDocument({ data: new Uint8Array(buf), disableFontFace: true, verbosity: 0 }).promise;
    let text = '';
    for (let i = 1; i <= doc.numPages; i++) {
      const page = await doc.getPage(i);
      const tc = await page.getTextContent();
      let lastY = null;
      for (const it of tc.items) {
        if (!('str' in it)) continue;
        const y = it.transform ? it.transform[5] : null;
        if (lastY !== null && y !== null && Math.abs(y - lastY) > 2) text += '\n';
        text += it.str + ' ';
        if (y !== null) lastY = y;
        if (it.hasEOL) text += '\n';
      }
      text += '\n';
    }
    await doc.destroy().catch(()=>{});
    if (text.trim()) return text;
  } catch (e) { console.error('pdfjs extract failed:', e.message); }
  return (await require('pdf-parse')(buf)).text || '';
}
async function processSisBuffer(buf) {
  const res = { statusCode: 200, body: null, status(c){ this.statusCode=c; return this; }, json(b){ this.body=b; return this; } };
  if (!buf || !buf.length) return res.status(400).json({ error: 'Please upload a PDF SIS Booklet.' });
  if (buf.slice(0, 4).toString() !== '%PDF') return res.status(400).json({ error: 'This file is not a PDF. Please upload the SIS Booklet PDF.' });
  let text = '';
  try { text = await extractPdfText(buf); }
  catch (e) { console.error('SIS upload parse error:', e); return res.status(400).json({ error: 'Could not read this PDF. Please upload the original SIS Booklet PDF with selectable text.' }); }
  const parsed = parseSisText(text);
  if (!parsed.length) return res.status(400).json({ error: 'No students were found in this booklet. Please upload the original SIS Booklet PDF with selectable text.' });
  // Information only: parsed booklet alag booklet.json in save hoti is.
  // Main students (data.json) bilkul not chhede jate -- na add, na update.
  // Status check of fields of with Booklet page print of columns also
  // rakhe jate are: Reg No, Student Name, Student B Form, Father Name,
  // Father CNIC, Student DOB, Student Class.
  const bookletStudents = parsed.map((st) => ({
    name: st.name,
    fatherName: st.fatherName || '',
    gender: st.gender || '',
    class: st.class,
    registrationNo: st.registrationNo || '',
    bFormNo: st.bFormNo || '',
    fatherCnic: st.fatherCnic || '',
    dateOfBirth: st.dateOfBirth || '',
    nadraStatus: st.nadraStatus || '',
    lastStatus: normalizeLastStatus(st.lastStatus),
  }));
  // Above of boxes of liye three Last Status counts + total. Status match
  // case/spacing of baghair hota is ("Absent / Not Verified" also gin
  // taken jata is). Verified / To Be Verified counts hata diye gaye.
  const statusKey = (v) => normalizeLastStatus(v);
  const countStatus = (key) => bookletStudents.filter((st) => statusKey(st.lastStatus) === key).length;
  const absentNotVerified = countStatus('Absent/Not Verified');
  const notAvailable = countStatus('Not Available/Not Available');
  const presentVerify = countStatus('Present/Verify');
  const report = bookletStudents.map((st) => st.name + ' — Class ' + st.class + ' — Reg ' + (st.registrationNo || '-') + ' — Last Status: ' + (st.lastStatus || 'Not Set') + ' — Nadra: ' + (st.nadraStatus || 'Not Set'));
  // If baghair reset kiye new booklet aa jaye to current booklet hi
  // previous booklet ban jati is. Reset of after upload ho to current empty
  // hota is and reset on save of went previous booklet history waisi hi
  // rehti is -- new upload pichli history delete not karti.
  const existingBooklet = loadBooklet();
  if (existingBooklet && existingBooklet.students.length) {
    try { savePreviousBooklet(existingBooklet); }
    catch (e) { console.error('Previous booklet save error:', e); }
  }
  const newBooklet = { done: true, bookletId: crypto.randomUUID(), at: new Date().toISOString(), total: bookletStudents.length, absentNotVerified, notAvailable, presentVerify, students: bookletStudents };
  saveBooklet(newBooklet);
  // New booklet aa went: old reset-undo backup finished, undo closed.
  // Previous booklet history Double Absent check of liye saved rehti is.
  clearBookletBackup();
  res.json({ ok: true, total: bookletStudents.length, absentNotVerified, notAvailable, presentVerify, report, students: bookletStudents, sisBookletUploaded: true, undo: { available: false, total: 0, resetAt: null }, doubleAbsent: computeDoubleAbsent(newBooklet) });
  return res;
}
function bookletStatusPayload() {
  const b = loadBooklet();
  if (!b || !b.done) return { uploaded: false, info: null, students: [], undo: bookletUndoInfo(), doubleAbsent: computeDoubleAbsent(null) };
  const { students, ...info } = b;
  const list = (students || []).map((st) => ({ ...st, lastStatus: normalizeLastStatus(st.lastStatus) }));
  const cnt = (v) => list.filter((st) => st.lastStatus === v).length;
  info.total = list.length;
  info.absentNotVerified = cnt('Absent/Not Verified');
  info.notAvailable = cnt('Not Available/Not Available');
  info.presentVerify = cnt('Present/Verify');
  return { uploaded: true, info, students: list, undo: { available: false, total: 0, resetAt: null }, doubleAbsent: computeDoubleAbsent(b) };
}
app.get('/api/sis-booklet-status', requirePrincipal, (req, res) => {
  res.json(bookletStatusPayload());
});
// Booklet page Reset: first previous booklet of backup booklet-backup.json
// in saved hota is (Undo of liye) and wohi booklet "Previous Booklet"
// history (booklet-previous.json) in also save hoti is so that new
// booklet upload honay on Double Absent show hon. Then only alag
// booklet.json remove-ta is so that new booklet upload ho sake. Main
// students data (data.json) to haath not lagta, some delete not hota.
app.post('/api/sis-booklet-reset', requirePrincipal, (req, res) => {
  const current = loadBooklet();
  if (!current) {
    // First from reset is: current undo backup and previous booklet
    // history to haath na lagao.
    return res.json({ ok: true, uploaded: false, undo: bookletUndoInfo(), doubleAbsent: computeDoubleAbsent(null) });
  }
  let backup;
  try {
    // Undo on pichli history also waisi hi back aye jaisi reset from first
    // was, therefore reset from first one previous booklet backup in rakho.
    backup = saveBookletBackup(current, loadPreviousBooklet());
    savePreviousBooklet(current);
  }
  catch (e) {
    console.error('Booklet backup save error:', e);
    return res.status(500).json({ error: 'Booklet reset could not be done. Try again.' });
  }
  try { fs.unlinkSync(BOOKLET_FILE); } catch (e) {}
  try { fs.unlinkSync(BOOKLET_FILE + '.bak'); } catch (e) {}
  res.json({ ok: true, uploaded: false, undo: { available: true, total: current.students.length, resetAt: backup.resetAt }, doubleAbsent: computeDoubleAbsent(null) });
});
// Undo Reset: mistake from reset done ho to backup one previous booklet
// bilkul waisi hi back aa jati is, and previous booklet history also
// reset from first one halat on back chali jati is so that booklet of
// apne you from Double Absent comparison na bane. New booklet upload ho
// chuki ho to undo closed is, so that new booklet old from overwrite na ho.
app.post('/api/sis-booklet-undo-reset', requirePrincipal, (req, res) => {
  if (loadBooklet()) {
    clearBookletBackup();
    return res.status(409).json({ error: 'A new booklet is uploaded. Undo is no longer available.' });
  }
  const backup = loadBookletBackup();
  if (!backup) return res.status(404).json({ error: 'No previous booklet backup for Undo.' });
  try {
    saveBooklet(backup.booklet);
    if (Object.prototype.hasOwnProperty.call(backup, 'previousBeforeReset')) {
      const before = backup.previousBeforeReset;
      if (before && before.booklet && Array.isArray(before.booklet.students)) {
        saveJsonAtomic(BOOKLET_PREVIOUS_FILE, before);
      } else {
        clearPreviousBooklet();
      }
    } else {
      // Purana backup (is feature from first of): if pichli history wohi
      // booklet is which back aa rahi is to usay hata two, warna rehne two.
      const previous = loadPreviousBooklet();
      if (previous && previous.booklet &&
          ((backup.booklet.bookletId && previous.booklet.bookletId === backup.booklet.bookletId) ||
           (backup.booklet.at && previous.booklet.at === backup.booklet.at))) {
        clearPreviousBooklet();
      }
    }
  }
  catch (e) {
    console.error('Booklet undo restore error:', e);
    return res.status(500).json({ error: 'Previous booklet could not be restored. Try again.' });
  }
  clearBookletBackup();
  res.json({ ok: true, ...bookletStatusPayload() });
});
app.post('/api/students/upload-sis', requirePrincipal, async (req, res) => {
  let buf = null;
  if (Buffer.isBuffer(req.body) && req.body.length) buf = req.body;
  else { const raw = String((req.body || {}).pdf || ''); const m = /^data:[^;]*;base64,([A-Za-z0-9+/=\s]+)$/.exec(raw); if (m) buf = Buffer.from(m[1].replace(/\s/g, ''), 'base64'); }
  const out = await processSisBuffer(buf); res.status(out.statusCode).json(out.body);
});
// Chunked upload: large booklets on slow internet hit Railway's 5-minute
// request-body limit and Node memory limits when sent in one request.
// The app sends 512 KB parts and retries a failed part 3 times. Each part
// is stored as its own file (overwritten on retry), so a retry after a lost
// response can never duplicate/append data and corrupt the PDF -- that was
// a real risk with the old append-to-one-file design. Processing runs as a
// background job after all parts are assembled and size-checked.
const sisJobs = new Map();
const SIS_DIR = () => path.join(DATA_DIR, 'sis-uploads');
function sisCleanupOld() {
  try {
    const dir = SIS_DIR(); if (!fs.existsSync(dir)) return;
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    fs.readdirSync(dir).forEach((f) => { try { const p = path.join(dir, f); if (fs.statSync(p).mtimeMs < cutoff) fs.unlinkSync(p); } catch (e) {} });
  } catch (e) {}
}
app.post('/api/students/upload-sis/chunk', requirePrincipal, (req, res) => {
  try {
    const id = String(req.query.uploadId || '').replace(/[^A-Za-z0-9-]/g, '');
    const index = Number(req.query.index);
    const totalParts = Number(req.query.totalParts || 0);
    if (!id || !Number.isInteger(index) || index < 0 || index > 20000 || (totalParts && index >= totalParts)) return res.status(400).json({ error: 'Upload part number is not valid. Please upload the booklet again.' });
    if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: 'Upload part ' + (index + 1) + ' was empty. Please upload the booklet again.' });
    const dir = SIS_DIR(); fs.mkdirSync(dir, { recursive: true }); sisCleanupOld();
    const partFile = path.join(dir, id + '.part-' + index);
    fs.writeFileSync(partFile, req.body); // overwrite: retry-safe, no duplicate append
    res.json({ ok: true, index, partSize: req.body.length });
  } catch (e) { console.error('SIS chunk error:', e); res.status(500).json({ error: 'Server could not save upload part. Please try again.' }); }
});
app.post('/api/students/upload-sis/complete', requirePrincipal, async (req, res) => {
  try {
    const id = String((req.body || {}).uploadId || '').replace(/[^A-Za-z0-9-]/g, '');
    const totalParts = Number((req.body || {}).totalParts || 0);
    const fileSize = Number((req.body || {}).fileSize || 0);
    const dir = SIS_DIR(); const file = path.join(dir, id + '.pdf');
    if (!id) return res.status(400).json({ error: 'Uploaded file was not found on the server. Please upload the booklet again.' });
    if (totalParts > 0) {
      for (let i = 0; i < totalParts; i++) {
        if (!fs.existsSync(path.join(dir, id + '.part-' + i))) return res.status(400).json({ error: 'Upload part ' + (i + 1) + ' of ' + totalParts + ' is missing. Please check your internet and upload the booklet again.' });
      }
      // Assemble parts in order (streaming, low memory).
      await new Promise((resolve, reject) => {
        const out = fs.createWriteStream(file); let i = 0;
        const next = () => {
          if (i >= totalParts) { out.end(resolve); return; }
          const rs = fs.createReadStream(path.join(dir, id + '.part-' + i++));
          rs.on('error', reject); rs.on('end', next); rs.pipe(out, { end: false });
        };
        out.on('error', reject); next();
      });
      for (let i = 0; i < totalParts; i++) { try { fs.unlinkSync(path.join(dir, id + '.part-' + i)); } catch (e) {} }
      if (fileSize && fs.statSync(file).size !== fileSize) { try { fs.unlinkSync(file); } catch (e) {} return res.status(400).json({ error: 'Uploaded file size does not match. Please check your internet and upload the booklet again.' }); }
    } else if (!fs.existsSync(file)) {
      return res.status(400).json({ error: 'Uploaded file was not found on the server. Please upload the booklet again.' });
    }
    const jobId = crypto.randomUUID();
    sisJobs.set(jobId, { status: 'processing' });
    (async () => { try { const buf = fs.readFileSync(file); const out = await processSisBuffer(buf); sisJobs.set(jobId, { status: out.statusCode === 200 ? 'done' : 'error', result: out.body }); } catch (e) { console.error('SIS job error:', e); sisJobs.set(jobId, { status: 'error', result: { error: 'Server could not process this booklet. Please upload the original SIS Booklet PDF again.' } }); } finally { try { fs.unlinkSync(file); } catch (e) {} setTimeout(() => sisJobs.delete(jobId), 30 * 60 * 1000); } })();
    res.json({ ok: true, jobId });
  } catch (e) { console.error('SIS complete error:', e); res.status(500).json({ error: 'Server could not finish the upload. Please upload the booklet again.' }); }
});
app.get('/api/students/upload-sis/status/:jobId', requirePrincipal, (req, res) => {
  const job = sisJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ error: 'Upload status was not found. Please check the Booklet page, then upload again if needed.' });
  res.json(job);
});

app.put('/api/students/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  const idx = data.students.findIndex((s) => s.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Student not found.' });
  // Dropped student of aam Update not hota. Principal first Reactive
  // dabaye ga, wahan update form open ga and Save on new data +
  // Active status one with save will be (restore endpoint from).
  if (studentStatus(data.students[idx]) === 'Dropped') {
    return res.status(400).json({ error: data.students[idx].name + ' is Dropped. Reactivate first, then update and save.' });
  }
  const built = buildStudentUpdate(data.students[idx], req.body || {});
  if (built.missing.length) return requiredStudentError(res, built.missing);
  if (built.invalidClass) return res.status(400).json({ error: 'Invalid class.' });
  // Dusre students of Reg No/B-Form write to save not will be; your
  // old number waisa hi rahe to save chal will go.
  const identityProblem = validateStudentIdentity(data.students, built.student, data.students[idx], 'Not saved. Old data is unchanged.');
  if (identityProblem) return sendIdentityError(res, identityProblem);
  data.students[idx] = built.student;
  saveData(data);
  res.json(publicStudent(data.students[idx], 'principal'));
});

// Drop = data delete NAHI hota. Student status 'Dropped' ho jata is,
// drop of date save hoti is, and Principal search karke check/restore
// kar can is. (Purane first from delete ho chuke students back not
// aa can; today of after drop honay ones all save rahenge.)
app.delete('/api/students/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  const s = data.students.find((x) => x.id === req.params.id);
  if (!s) return res.status(404).json({ error: 'Student not found.' });
  if (studentStatus(s) !== 'Dropped') {
    s.statusBeforeDrop = studentStatus(s); // Restore on wahi status back
    s.status = 'Dropped';
    s.droppedAt = new Date().toISOString();
    saveData(data);
  }
  res.json({ ok: true, student: publicStudent(s, 'principal') });
});
// Restore/Reactive + Update: Dropped card on Update ya alag class
// select not is. Principal Reactive dabata is, update form puranay
// data of with khulta is, that class ya any also info change kar Save
// karta is -- to yahan new data and Active status one hi saved
// amal in save hote are. Validation fail ho (required field empty ya
// wrong class) to some also change not hota, student Dropped hi rehta
// is. Only { class } ya empty body also chalti is (old data waisa
// hi Active ho jata is). Certificate issued record same rehta is,
// again drop ho to wohi MPS number reprint will be. Drop/reactivate of
// tareekh history of liye inside record rehti is (card on not).
app.post('/api/students/:id/restore', requirePrincipal, (req, res) => {
  const data = loadData();
  const idx = data.students.findIndex((x) => x.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Student not found.' });
  const s = data.students[idx];
  if (studentStatus(s) !== 'Dropped') return res.status(400).json({ error: s.name + ' is not Dropped.' });
  const built = buildStudentUpdate(s, req.body || {});
  if (built.missing.length) return requiredStudentError(res, built.missing);
  if (built.invalidClass || !CLASSES.includes(built.student.class)) {
    return res.status(400).json({ error: 'Invalid class. Choose Nursery to Class 10.' });
  }
  // Reactive Save on also duplicate rok: dusre of Reg/B-Form ho to
  // save not will be and student Dropped hi will remain.
  const identityProblem = validateStudentIdentity(data.students, built.student, s, 'Not saved. Student is still Dropped.');
  if (identityProblem) return sendIdentityError(res, identityProblem);
  const updated = built.student;
  const now = new Date().toISOString();
  if (!Array.isArray(updated.dropHistory)) updated.dropHistory = [];
  updated.dropHistory = [...updated.dropHistory, { droppedAt: s.droppedAt || null, classBeforeDrop: s.class, statusBeforeDrop: s.statusBeforeDrop || 'Active', reactivatedAt: now, reactivatedClass: updated.class }];
  updated.lastDroppedAt = s.droppedAt || s.lastDroppedAt || null;
  updated.reactivatedAt = now;
  updated.status = 'Active';
  delete updated.droppedAt;
  delete updated.statusBeforeDrop;
  data.students[idx] = updated;
  saveData(data);
  res.json({ ok: true, student: publicStudent(updated, 'principal') });
});

// ---- School Leaving Certificate (Dropped + Pass Out, Principal only) ----
// Dropped ya Pass Out student card from certificate issue/print hota is.
// Active student of certificate not banta. Certificate serial year of
// with auto barhta is (MPS-001-26, MPS-002-26; new year MPS-001-27)
// and issued record student of with save rehta is, so that again print
// (reprint) on wohi serial aye, new number na bane. Certificate dene
// from student Dropped/Pass Out hi rehta is
// -- reactive/delete bilkul not hota, any data delete not hota.
const SLC_CONDUCTS = ['Good', 'Very Good', 'Excellent'];
const SLC_REASONS = ['Parent Request', 'Migration', 'Admission in Other School', 'Other'];
function slcDateOk(v) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(v + 'T00:00:00Z');
  return !isNaN(d) && d.toISOString().slice(0, 10) === v;
}
app.post('/api/students/:id/leaving-certificate', requirePrincipal, (req, res) => {
  const data = loadData();
  const s = data.students.find((x) => x.id === req.params.id);
  if (!s) return res.status(404).json({ error: 'Student not found.' });
  if (studentStatus(s) !== 'Dropped' && studentStatus(s) !== 'Pass Out') {
    return res.status(400).json({ error: 'Leaving Certificate is only for Dropped or Pass Out students.' });
  }
  const body = req.body || {};
  const conduct = String(body.conduct || 'Good').trim();
  if (!SLC_CONDUCTS.includes(conduct)) return res.status(400).json({ error: 'Choose Conduct: Good, Very Good or Excellent.' });
  let reason = String(body.reason || 'Parent Request').trim();
  if (!SLC_REASONS.includes(reason)) return res.status(400).json({ error: 'Please choose a correct reason.' });
  if (reason === 'Other') {
    const other = String(body.reasonOther || '').trim().slice(0, 200);
    if (!other) return res.status(400).json({ error: 'Please write the other reason.' });
    reason = other;
  }
  const classLeaving = String(body.classLeaving || s.class || '').trim();
  if (!CLASSES.includes(classLeaving)) return res.status(400).json({ error: 'Choose Class Leaving from Nursery to Class 10.' });
  const classAdmitted = String(body.classAdmitted || '').trim();
  if (classAdmitted && !CLASSES.includes(classAdmitted)) return res.status(400).json({ error: 'Choose Class Admitted from Nursery to Class 10, or leave blank.' });
  const date = String(body.date || '').trim() || new Date().toISOString().slice(0, 10);
  if (!slcDateOk(date)) return res.status(400).json({ error: 'Please write a correct certificate date.' });
  const remarks = String(body.remarks || '').trim().slice(0, 500);
  // Purana counter/record first year-wise format in migrate karo,
  // so that old MPS-001 also MPS-001-26 show ho and duplicate na bane.
  const counters = migrateCertCounters(data);
  const existing = (s.leavingCertificate && s.leavingCertificate.certNo) ? normalizeLeavingCertificate(s.leavingCertificate) : null;
  let cert;
  if (existing) {
    // Reprint: wohi serial (number + issue year), form of tafseel
    // update ho can is; date change also jaye to serial not badalta.
    cert = { ...existing, date, conduct, reason, remarks, classLeaving, classAdmitted, reprintedAt: new Date().toISOString() };
  } else {
    const year = parseInt(date.slice(0, 4), 10);
    let seq = (parseInt(counters[year], 10) || 0) + 1;
    // One hi year in two students of one number kabhi na ho.
    const used = new Set(data.students.map((x) => {
      const c = x.leavingCertificate ? normalizeLeavingCertificate(x.leavingCertificate) : null;
      return c && c.certYear === year ? c.certSeq : null;
    }).filter(Boolean));
    while (used.has(seq)) seq += 1;
    counters[year] = seq;
    data.leavingCertificateCounters = counters;
    // Purana field also current year of counter of with sync rakho.
    data.leavingCertificateCounter = parseInt(counters[new Date().getFullYear()], 10) || data.leavingCertificateCounter || 0;
    cert = {
      certNo: formatCertNo(seq, year),
      certSeq: seq,
      certYear: year,
      studentId: s.id,
      date, conduct, reason, remarks, classLeaving, classAdmitted,
      issuedAt: new Date().toISOString()
    };
  }
  s.leavingCertificate = cert;
  saveData(data);
  res.json({ ok: true, reprint: Boolean(existing), certificate: cert, student: publicStudent(s, 'principal') });
});

// ---- Promote / Detain (Principal only) ----
// One by one (student card), ya all school new session promote bas.
// Class wise promote/detain closed is. Promote = agli
// class (Nursery->Prep->1->...->10); Class 10 promote = Pass Out (data
// delete not hota). Detain = wohi class repeat + detainedCount barhta
// is so that card on nishan rahe. Every batch from first snapshot
// data.promoteHistory in save hota is; Undo last batch to back
// old class/status/detainedCount on le jata is.
function nextClass(cls) {
  const i = CLASSES.indexOf(cls);
  return i >= 0 && i < CLASSES.length - 1 ? CLASSES[i + 1] : null;
}
function promoteHistory(data) {
  if (!Array.isArray(data.promoteHistory)) data.promoteHistory = [];
  return data.promoteHistory;
}
app.get('/api/students/promote/last', requirePrincipal, (req, res) => {
  const data = loadData();
  const hist = Array.isArray(data.promoteHistory) ? data.promoteHistory : [];
  const last = hist[hist.length - 1];
  res.json(last
    ? { canUndo: true, label: last.label, at: last.at, count: last.changes.length }
    : { canUndo: false });
});
app.post('/api/students/promote', requirePrincipal, (req, res) => {
  const { mode, action, id } = req.body || {};
  if (mode === 'class') return res.status(400).json({ error: 'Class-wise promote/detain is off. Use one-by-one or New Session Promote All.' });
  if (!['one', 'all'].includes(mode)) return res.status(400).json({ error: 'Invalid promote mode.' });
  if (!['promote', 'detain'].includes(action)) return res.status(400).json({ error: 'Invalid action.' });
  if (mode === 'all' && action === 'detain') return res.status(400).json({ error: 'All-school detain is not available. Detain one by one.' });
  const data = loadData();
  let targets = [];
  if (mode === 'one') {
    const s = data.students.find((x) => x.id === id);
    if (!s) return res.status(404).json({ error: 'Student not found.' });
    if (!isActiveStudent(s)) return res.status(400).json({ error: s.name + ' is already ' + studentStatus(s) + '. Restore first.' });
    targets = [s];
  } else {
    targets = data.students.filter(isActiveStudent);
    if (!targets.length) return res.status(400).json({ error: 'No active student in school.' });
  }
  // Snapshot first, then change -- Undo isi from back karega.
  const changes = targets.map((s) => ({
    id: s.id,
    prevClass: s.class,
    prevStatus: studentStatus(s),
    prevDetainedCount: Math.max(0, parseInt(s.detainedCount, 10) || 0),
  }));
  const movements = {};
  const now = new Date().toISOString();
  targets.forEach((s) => {
    const from = s.class;
    let to;
    if (action === 'detain') {
      s.detainedCount = Math.max(0, parseInt(s.detainedCount, 10) || 0) + 1;
      s.lastDetainedAt = now;
      to = from + ' (Detained)';
    } else if (from === '10') {
      s.status = 'Pass Out';
      s.passOutAt = now;
      to = 'Pass Out';
    } else {
      const nx = nextClass(from);
      if (!nx) { to = from; return; }
      s.class = nx;
      to = nx;
    }
    const key = from + ' -> ' + to;
    movements[key] = (movements[key] || 0) + 1;
  });
  const verb = action === 'detain' ? 'Detain' : 'Promote';
  const label = mode === 'one'
    ? verb + ': ' + targets[0].name + ' (' + changes[0].prevClass + ' -> ' + (action === 'detain' ? changes[0].prevClass + ' Detained' : (studentStatus(targets[0]) === 'Pass Out' ? 'Pass Out' : targets[0].class)) + ')'
    : 'Promote All School — New Session (' + targets.length + ' students)';
  const hist = promoteHistory(data);
  hist.push({ id: crypto.randomUUID(), at: now, mode, action, label, changes });
  if (hist.length > 20) hist.splice(0, hist.length - 20);
  saveData(data);
  res.json({
    ok: true, label, count: targets.length,
    movements: Object.entries(movements).map(([move, count]) => ({ move, count })),
    canUndo: true,
  });
});
app.post('/api/students/promote/undo', requirePrincipal, (req, res) => {
  const data = loadData();
  const hist = promoteHistory(data);
  const last = hist[hist.length - 1];
  if (!last) return res.status(400).json({ error: 'No promote/detain action to undo.' });
  let restored = 0;
  last.changes.forEach((ch) => {
    const s = data.students.find((x) => x.id === ch.id);
    if (!s) return;
    s.class = ch.prevClass;
    if (studentStatus(s) === 'Dropped') {
      // After in Drop done was: Dropped hi rahe, Restore on undo
      // one old status mile.
      s.statusBeforeDrop = ch.prevStatus;
    } else {
      s.status = ch.prevStatus;
    }
    s.detainedCount = ch.prevDetainedCount;
    if (ch.prevStatus !== 'Pass Out') delete s.passOutAt;
    restored++;
  });
  hist.pop();
  saveData(data);
  res.json({ ok: true, label: last.label, count: restored, canUndo: hist.length > 0 });
});

// ---- Attendance ----
// Kam attendance ones students: pichlay 30 day in (Present+Late)/marked
// 75% from less and less az less 5 marked day. Attendance page of AI
// Insight alert of liye GET /api/attendance of with bheja jata is
// (staff login to also, name/class first hi attendance list in is).
function lowAttendanceList(data) {
  const from = new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10);
  const counts = {};
  const holidays = loadHolidays();
  Object.entries(data.attendance || {}).forEach(([date, recs]) => {
    if (date < from || !recs || typeof recs !== 'object') return;
    if (holidayForDate(date, holidays)) return; // Sunday/holiday % in not

    Object.entries(recs).forEach(([id, status]) => {
      if (!['Present', 'Absent', 'Late'].includes(status)) return;
      if (!counts[id]) counts[id] = { present: 0, late: 0, absent: 0 };
      counts[id][status.toLowerCase()]++;
    });
  });
  const list = (data.students || []).filter(isActiveStudent).map((s) => {
    const c = counts[s.id] || { present: 0, late: 0, absent: 0 };
    const marked = c.present + c.late + c.absent;
    const percent = marked ? Math.round(((c.present + c.late) / marked) * 100) : 0;
    return { studentId: s.id, name: s.name, class: s.class, present: c.present, late: c.late, absent: c.absent, marked, percent };
  }).filter((s) => s.marked >= 5 && ((s.present + s.late) / s.marked) * 100 < 75)
    .sort((a, b) => a.percent - b.percent || b.marked - a.marked);
  return { list: list.slice(0, 20), total: list.length };
}
// GET /api/attendance?date=YYYY-MM-DD&class=Prep
app.get('/api/attendance', (req, res) => {
  const { date, class: cls } = req.query;
  if (!date) return res.status(400).json({ error: 'date is required.' });
  const data = loadData();
  const day = data.attendance[date] || {};
  let students = data.students.filter(isActiveStudent); // Pass Out/Dropped attendance in not
  if (cls) students = students.filter((s) => s.class === cls);
  const low = lowAttendanceList(data);
  const holiday = holidayForDate(date);
  res.json({
    date,
    holiday,
    // class also bheja jata is so that Attendance AI insight staff login on
    // also all from more absent one class bata can (any sensitive data not)
    records: students.map((s) => ({ studentId: s.id, class: s.class, status: holiday ? '' : (day[s.id] || '') })),
    lowAttendance: low.list,
    lowAttendanceTotal: low.total,
  });
});

// POST /api/attendance  { date, class, records: { studentId: "Present"|"Absent"|"Late" } }
// Option 1 flow: all Present default, only absent on tap, Late alag.
// Wrong status aye to poori save reject (aadhi attendance save not hoti).
app.post('/api/attendance', (req, res) => {
  const { date, records } = req.body || {};
  if (!date || !records || typeof records !== 'object' || Array.isArray(records)) {
    return res.status(400).json({ error: 'date and records are required.' });
  }
  if (!validDateStr(date)) return res.status(400).json({ error: 'Please select a valid date.' });
  const holErr = holidayBlockError(date);
  if (holErr) return res.status(400).json({ error: holErr });
  const validStatuses = ['Present', 'Absent', 'Late'];
  for (const status of Object.values(records)) {
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid attendance status. Use Present, Absent or Late.' });
    }
  }
  const data = loadData();
  if (!data.attendance[date]) data.attendance[date] = {};
  // Only active students of attendance lage; Dropped/Pass Out of not
  // (old attendance record saved rehta is). Dusri class of usi
  // date of attendance to haath not lagta -- only bheje gaye records badalte are.
  const activeIds = new Set(data.students.filter(isActiveStudent).map((s) => s.id));
  for (const [studentId, status] of Object.entries(records)) {
    if (activeIds.has(studentId)) data.attendance[date][studentId] = status;
  }
  saveData(data);
  res.json({ ok: true, date });
});

// GET /api/absent?date=YYYY-MM-DD[&class=Prep]
app.get('/api/absent', requirePrincipal, (req, res) => {
  const { date, class: cls } = req.query;
  if (!date) return res.status(400).json({ error: 'date is required.' });
  if (holidayForDate(date)) return res.json([]);
  const data = loadData();
  const day = data.attendance[date] || {};
  let absent = data.students.filter((s) => isActiveStudent(s) && day[s.id] === 'Absent');
  if (cls) absent = absent.filter((s) => s.class === cls);
  res.json(absent.map((s) => ({ ...publicStudent(s, 'principal'), waNumber: toWaNumber(s.whatsappNumber) })));
});


// GET /api/attendance-report?period=weekly|monthly|annual&class=5
app.get('/api/attendance-report', requirePrincipal, (req, res) => {
  const period = ['weekly','monthly','annual'].includes(req.query.period) ? req.query.period : 'monthly';
  const cls = req.query.class || '';
  const days = period === 'weekly' ? 7 : period === 'monthly' ? 30 : 365;
  const from = new Date(Date.now() - (days-1)*86400000).toISOString().slice(0,10);
  const data = loadData();
  const students = (data.students || []).filter(s => isActiveStudent(s) && (!cls || s.class === cls));
  const out = students.map(s => {
    let present=0, late=0, absent=0;
    const holidays = loadHolidays();
    Object.entries(data.attendance || {}).forEach(([date, recs]) => {
      if (date < from || holidayForDate(date, holidays)) return;
      if (recs[s.id]==='Present') present++;
      else if (recs[s.id]==='Late') late++;
      else if (recs[s.id]==='Absent') absent++;
    });
    const total = present+late+absent;
    // Attendance % = (Present+Late) / total marked day x 100 (Late hazir is)
    return { id:s.id, name:s.name, class:s.class, present, late, absent, total, percent: total?Math.round((present+late)/total*100):0 };
  });
  res.json({ period, from, students: out });
});

// ---- Staff (separate from students) ----
app.get('/api/staff', requirePrincipal, (req, res) => {
  const data = loadData();
  res.set('Cache-Control', 'no-store');
  res.json((Array.isArray(data.staff) ? data.staff : []).map(s => ({ ...s, waNumber: toWaNumber(s.whatsappNumber) })));
});
app.post('/api/staff', requirePrincipal, (req, res) => {
  const { name, gender, role, whatsappNumber, classIncharge, monthlySalary } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Name is required.' });
  const data = loadData();
  if (!Array.isArray(data.staff)) data.staff = [];
  const member = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    gender: gender === 'Female' ? 'Female' : (gender === 'Male' ? 'Male' : ''),
    role: String(role || '').trim(),
    whatsappNumber: String(whatsappNumber || '').trim(),
    classIncharge: String(classIncharge || '').trim(),
    monthlySalary: cleanMoney(monthlySalary),
  };
  data.staff.push(member);
  saveData(data);
  res.status(201).json(member);
});
app.put('/api/staff/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  if (!Array.isArray(data.staff)) data.staff = [];
  const idx = data.staff.findIndex(s => s.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Staff member not found.' });
  const { name, gender, role, whatsappNumber, classIncharge, monthlySalary } = req.body || {};
  data.staff[idx] = {
    ...data.staff[idx],
    ...(name !== undefined ? { name: String(name).trim() } : {}),
    ...(gender !== undefined ? { gender: gender === 'Female' ? 'Female' : (gender === 'Male' ? 'Male' : '') } : {}),
    ...(role !== undefined ? { role: String(role).trim() } : {}),
    ...(whatsappNumber !== undefined ? { whatsappNumber: String(whatsappNumber).trim() } : {}),
    ...(classIncharge !== undefined ? { classIncharge: String(classIncharge).trim() } : {}),
    ...(monthlySalary !== undefined ? { monthlySalary: cleanMoney(monthlySalary) } : {}),
  };
  saveData(data);
  res.json(data.staff[idx]);
});
app.delete('/api/staff/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  if (!Array.isArray(data.staff)) data.staff = [];
  const before = data.staff.length;
  data.staff = data.staff.filter(s => s.id !== req.params.id);
  if (data.staff.length === before) return res.status(404).json({ error: 'Staff member not found.' });
  saveData(data);
  res.json({ ok: true });
});

// ---- Staff Salary & Attendance (Principal only) ----
// Per-day scheme: Per Day Salary = Monthly Salary / 30. Month in
// 2 leaves allowed are; us from more Leave/Absent on per-day calculation
// from deduction hoti is. Only mark of went Leave/Absent gini jati is --
// Sunday/holiday on attendance na lage to any deduction not. Data alag file
// staff-salary.json in is so that students/staff data to haath na lage;
// monthly salary staff record of with data.json in save hoti is.
const STAFF_SALARY_FILE = path.join(DATA_DIR, 'staff-salary.json');
function cleanMoney(v) {
  const n = Math.round(Number(v) || 0);
  return Math.min(10000000, Math.max(0, n));
}
function loadStaffSalary() {
  const empty = { attendance: {}, payments: [], gpsRequests: [] };
  for (const file of [STAFF_SALARY_FILE, STAFF_SALARY_FILE + '.bak']) {
    try {
      const d = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (d && typeof d === 'object' && !Array.isArray(d)) {
        if (!d.attendance || typeof d.attendance !== 'object' || Array.isArray(d.attendance)) d.attendance = {};
        if (!Array.isArray(d.payments)) d.payments = [];
        if (!Array.isArray(d.gpsRequests)) d.gpsRequests = [];
        return d;
      }
    } catch (e) { /* try backup / empty */ }
  }
  return empty;
}
function saveStaffSalary(d) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = STAFF_SALARY_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2));
  try { if (fs.existsSync(STAFF_SALARY_FILE)) fs.copyFileSync(STAFF_SALARY_FILE, STAFF_SALARY_FILE + '.bak'); } catch (e) {}
  fs.renameSync(tmp, STAFF_SALARY_FILE);
}
function validDateStr(v) {
  const s = String(v || '').trim();
  if (!/^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(s)) return '';
  const d = new Date(s + 'T00:00:00Z');
  return (!isNaN(d) && d.toISOString().slice(0, 10) === s) ? s : '';
}
function validMonthStr(v) {
  const s = String(v || '').trim();
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(s) ? s : '';
}
function staffSalarySummary(month) {
  const data = loadData();
  const sal = loadStaffSalary();
  const staff = Array.isArray(data.staff) ? data.staff : [];
  const monthPayments = sal.payments.filter(pay => pay && String(pay.date || '').slice(0, 7) === month);
  const rows = staff.map(m => {
    const salary = cleanMoney(m.monthlySalary);
    const perDay = Math.round(salary / 30);
    let present = 0, leave = 0, absent = 0;
    const holidays = loadHolidays();
    Object.entries(sal.attendance).forEach(([date, recs]) => {
      if (date.slice(0, 7) !== month || !recs || typeof recs !== 'object') return;
      if (holidayForDate(date, holidays)) return; // Sunday/holiday leave/deduction in not
      const r = recs[m.id];
      if (!r) return;
      if (r.status === 'Present') present++;
      else if (r.status === 'Leave' || r.status === 'Chutti') leave++;
      else if (r.status === 'Absent') absent++;
    });
    // GPS pending attendance: na hazir gini jati is, na deduction lagti is --
    // Principal Accept kare to Present, Leave/Absent mark kare to deduction.
    const pending = (sal.gpsRequests || []).filter(r => r && r.staffId === m.id &&
      r.status === 'Pending' && String(r.date || '').slice(0, 7) === month &&
      !holidayForDate(r.date, holidays)).length;
    const leaves = leave + absent; // Absent also leave in gina jata is
    const allowed = 2;
    const extra = Math.max(0, leaves - allowed);
    const deduction = extra * perDay;
    const netPay = salary - deduction;
    const paid = monthPayments
      .filter(pay => pay.staffId === m.id)
      .reduce((sum, pay) => sum + cleanMoney(pay.amount), 0);
    return {
      staffId: m.id, name: m.name, role: m.role || '',
      salary, perDay, present, leave, absent, pending, leaves, allowed, extra,
      deduction, netPay, paid, remaining: netPay - paid
    };
  });
  const totals = rows.reduce((t, r) => ({
    salary: t.salary + r.salary, present: t.present + r.present, pending: t.pending + r.pending,
    leaves: t.leaves + r.leaves, extra: t.extra + r.extra,
    deduction: t.deduction + r.deduction, netPay: t.netPay + r.netPay,
    paid: t.paid + r.paid, remaining: t.remaining + r.remaining
  }), { salary: 0, present: 0, pending: 0, leaves: 0, extra: 0, deduction: 0, netPay: 0, paid: 0, remaining: 0 });
  const payments = monthPayments
    .slice()
    .sort((a, b) => String(a.date).localeCompare(String(b.date)) || String(a.createdAt || '').localeCompare(String(b.createdAt || '')))
    .map(pay => ({
      id: pay.id, staffId: pay.staffId,
      staffName: pay.staffName || (staff.find(m => m.id === pay.staffId) || {}).name || '',
      date: pay.date, amount: cleanMoney(pay.amount), note: String(pay.note || '')
    }));
  return { month, rows, totals, payments };
}

// GET /api/staff-salary?month=YYYY-MM  (month summary + entries)
app.get('/api/staff-salary', requirePrincipal, (req, res) => {
  const month = validMonthStr(req.query.month) || new Date().toISOString().slice(0, 7);
  res.set('Cache-Control', 'no-store');
  res.json(staffSalarySummary(month));
});

// PUT /api/staff-salary/salary { staffId, monthlySalary }
app.put('/api/staff-salary/salary', requirePrincipal, (req, res) => {
  const { staffId, monthlySalary } = req.body || {};
  const data = loadData();
  if (!Array.isArray(data.staff)) data.staff = [];
  const idx = data.staff.findIndex(m => m.id === staffId);
  if (idx === -1) return res.status(404).json({ error: 'Staff member not found.' });
  data.staff[idx] = { ...data.staff[idx], monthlySalary: cleanMoney(monthlySalary) };
  saveData(data);
  res.json({ ok: true, staffId, monthlySalary: data.staff[idx].monthlySalary });
});

// GET /api/staff-salary/attendance?date=YYYY-MM-DD
app.get('/api/staff-salary/attendance', requirePrincipal, (req, res) => {
  const date = validDateStr(req.query.date);
  if (!date) return res.status(400).json({ error: 'Please select a valid date.' });
  const sal = loadStaffSalary();
  res.set('Cache-Control', 'no-store');
  res.json({ date, holiday: holidayForDate(date), records: sal.attendance[date] || {} });
});

// POST /api/staff-salary/attendance { date, records: { staffId: {status, time} } }
// status: Present | Leave | Absent | '' (empty = that day of record hata two,
// so that wrong attendance correct of ja can). Again save karne from wohi day update hota is.
app.post('/api/staff-salary/attendance', requirePrincipal, (req, res) => {
  const date = validDateStr(req.body && req.body.date);
  const records = req.body && req.body.records;
  if (!date || !records || typeof records !== 'object' || Array.isArray(records)) {
    return res.status(400).json({ error: 'Date and attendance records are required.' });
  }
  const holErr = holidayBlockError(date);
  if (holErr) return res.status(400).json({ error: holErr });
  const data = loadData();
  const knownIds = new Set((Array.isArray(data.staff) ? data.staff : []).map(m => m.id));
  const sal = loadStaffSalary();
  if (!sal.attendance[date] || typeof sal.attendance[date] !== 'object') sal.attendance[date] = {};
  for (const [staffId, rec] of Object.entries(records)) {
    if (!knownIds.has(staffId)) continue;
    const status = rec && ['Present', 'Leave', 'Chutti', 'Absent'].includes(rec.status) ? (rec.status === 'Chutti' ? 'Leave' : rec.status) : '';
    if (!status) { delete sal.attendance[date][staffId]; continue; }
    const timeRaw = String((rec && rec.time) || '').trim();
    const time = status === 'Present' && /^([01]\d|2[0-3]):[0-5]\d$/.test(timeRaw) ? timeRaw : '';
    sal.attendance[date][staffId] = { status, time };
    // Principal of manual attendance final is: that day of pending GPS request
    // also usi faislay of with closed ho jati is.
    (sal.gpsRequests || []).forEach(r => {
      if (r && r.staffId === staffId && r.date === date && r.status === 'Pending') {
        r.status = status === 'Present' ? 'Accepted' : 'Rejected';
        r.decidedAt = new Date().toISOString(); r.decidedBy = 'Principal manual';
      }
    });
  }
  if (!Object.keys(sal.attendance[date]).length) delete sal.attendance[date];
  saveStaffSalary(sal);
  res.json({ ok: true, date, records: sal.attendance[date] || {} });
});

// POST /api/staff-salary/payments { staffId, date, amount, note }
app.post('/api/staff-salary/payments', requirePrincipal, (req, res) => {
  const { staffId, amount, note } = req.body || {};
  const date = validDateStr(req.body && req.body.date);
  const amt = cleanMoney(amount);
  if (!date) return res.status(400).json({ error: 'Please select a valid date.' });
  if (!amt) return res.status(400).json({ error: 'Please write an amount greater than 0.' });
  const data = loadData();
  const member = (Array.isArray(data.staff) ? data.staff : []).find(m => m.id === staffId);
  if (!member) return res.status(404).json({ error: 'Staff member not found.' });
  const sal = loadStaffSalary();
  const entry = {
    id: crypto.randomUUID(), staffId, staffName: member.name, date,
    amount: amt, note: String(note || '').trim().slice(0, 200),
    createdAt: new Date().toISOString()
  };
  sal.payments.push(entry);
  saveStaffSalary(sal);
  res.status(201).json(entry);
});

// DELETE /api/staff-salary/payments/:id  (only wrong entry remove-ti is)
app.delete('/api/staff-salary/payments/:id', requirePrincipal, (req, res) => {
  const sal = loadStaffSalary();
  const before = sal.payments.length;
  sal.payments = sal.payments.filter(pay => pay.id !== req.params.id);
  if (sal.payments.length === before) return res.status(404).json({ error: 'Payment entry not found.' });
  saveStaffSalary(sal);
  res.json({ ok: true });
});


// ---- Staff GPS Attendance + Principal Accept/Reject ----
// Staff GPS location + live selfie bhejta is; attendance foran Present NAHI
// lagti, "Pending" request Principal of pas jati is. Principal Accept
// kare to that day Present + time record hota is and salary hazir in
// gina jata is. Reject ho to staff usi day again GPS attendance bhej can
// is. Pending on deduction auto not lagti. Selfie DATA_DIR/staff-selfies
// in saved is and only Principal to show hoti is.
const SCHOOL_LAT = 31.3743885, SCHOOL_LNG = 70.9464349, SCHOOL_RADIUS_M = 150;
const SELFIE_DIR = path.join(DATA_DIR, 'staff-selfies');
function distanceMeters(lat1, lng1, lat2, lng2) {
  const R = 6371000, rad = d => d * Math.PI / 180;
  const dLat = rad(lat2 - lat1), dLng = rad(lng2 - lng1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(dLng / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.min(1, Math.sqrt(a))));
}
function pkNow() {
  const parts = {};
  new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Karachi', year: 'numeric', month: '2-digit',
    day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
    .formatToParts(new Date()).forEach(p => { parts[p.type] = p.value; });
  return { date: parts.year + '-' + parts.month + '-' + parts.day,
           time: String(parts.hour).padStart(2, '0') + ':' + parts.minute };
}
function gpsPublic(r) {
  return { id: r.id, staffId: r.staffId, staffName: r.staffName, date: r.date, time: r.time,
    distanceM: r.distanceM, inside: !!r.inside, status: r.status };
}
// GET /api/my-attendance/staff -- name select karne of liye only name/role
app.get('/api/my-attendance/staff', (req, res) => {
  const data = loadData();
  res.set('Cache-Control', 'no-store');
  res.json((Array.isArray(data.staff) ? data.staff : []).map(m => ({ id: m.id, name: m.name, role: m.role || '' })));
});
// GET /api/my-attendance/status?staffId= -- today of your attendance of status (selfie not)
app.get('/api/my-attendance/status', (req, res) => {
  const staffId = String(req.query.staffId || '');
  const { date } = pkNow();
  const sal = loadStaffSalary();
  const reqs = (sal.gpsRequests || []).filter(r => r && r.staffId === staffId && r.date === date);
  const latest = reqs.length ? reqs[reqs.length - 1] : null;
  const manual = sal.attendance[date] && sal.attendance[date][staffId];
  res.set('Cache-Control', 'no-store');
  res.json({ date, holiday: holidayForDate(date), request: latest ? gpsPublic(latest) : null,
    manualStatus: manual ? manual.status : '', manualTime: manual ? (manual.time || '') : '' });
});
// POST /api/my-attendance { staffId, lat, lng, accuracy, selfie }
app.post('/api/my-attendance', (req, res) => {
  const { staffId, lat, lng, accuracy, selfie } = req.body || {};
  const data = loadData();
  const member = (Array.isArray(data.staff) ? data.staff : []).find(m => m.id === staffId);
  if (!member) return res.status(404).json({ error: 'Please select your name first.' });
  const la = Number(lat), ln = Number(lng);
  if (!isFinite(la) || !isFinite(ln) || Math.abs(la) > 90 || Math.abs(ln) > 180) {
    return res.status(400).json({ error: 'GPS location not found. Allow location and try again.' });
  }
  const sm = /^data:image\/(jpeg|png);base64,([A-Za-z0-9+/=]+)$/.exec(String(selfie || ''));
  if (!sm) return res.status(400).json({ error: 'Selfie is required. Allow camera and take a live selfie.' });
  const buf = Buffer.from(sm[2], 'base64');
  if (buf.length < 100) return res.status(400).json({ error: 'Selfie was not clear. Take a live selfie again.' });
  if (buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: 'Selfie is too large. Take it again.' });
  const now = pkNow();
  const holErr = holidayBlockError(now.date);
  if (holErr) return res.status(400).json({ error: holErr });
  const sal = loadStaffSalary();
  if (!Array.isArray(sal.gpsRequests)) sal.gpsRequests = [];
  const manual = sal.attendance[now.date] && sal.attendance[now.date][staffId];
  if (manual && manual.status === 'Present') {
    return res.status(409).json({ error: 'Today attendance is already marked (Present' + (manual.time ? ' ' + manual.time : '') + ').', status: 'Accepted', date: now.date, time: manual.time || '' });
  }
  const dup = sal.gpsRequests.find(r => r && r.staffId === staffId && r.date === now.date &&
    (r.status === 'Pending' || r.status === 'Accepted'));
  if (dup) {
    return res.status(409).json({ error: dup.status === 'Pending'
      ? 'Today of GPS attendance has been sent, Principal of Accept of wait two.'
      : 'Today attendance is already accepted.',
      status: dup.status, date: dup.date, time: dup.time, distanceM: dup.distanceM, inside: !!dup.inside });
  }
  const distanceM = distanceMeters(la, ln, SCHOOL_LAT, SCHOOL_LNG);
  const id = crypto.randomUUID();
  const selfieFile = id + (sm[1] === 'png' ? '.png' : '.jpg');
  fs.mkdirSync(SELFIE_DIR, { recursive: true });
  fs.writeFileSync(path.join(SELFIE_DIR, selfieFile), buf);
  const entry = { id, staffId, staffName: member.name, date: now.date, time: now.time,
    lat: la, lng: ln, accuracy: isFinite(Number(accuracy)) ? Math.round(Number(accuracy)) : null,
    distanceM, inside: distanceM <= SCHOOL_RADIUS_M, status: 'Pending',
    selfieFile, createdAt: new Date().toISOString() };
  sal.gpsRequests.push(entry);
  saveStaffSalary(sal);
  res.status(201).json({ ok: true, ...gpsPublic(entry) });
});
// GET /api/staff-salary/gps-pending (Principal only, selfie with)
app.get('/api/staff-salary/gps-pending', requirePrincipal, (req, res) => {
  const sal = loadStaffSalary();
  const pending = (sal.gpsRequests || []).filter(r => r && r.status === 'Pending')
    .sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')))
    .map(r => {
      let selfie = '';
      try {
        const f = path.join(SELFIE_DIR, path.basename(String(r.selfieFile || '')));
        const ext = f.endsWith('.png') ? 'png' : 'jpeg';
        selfie = 'data:image/' + ext + ';base64,' + fs.readFileSync(f).toString('base64');
      } catch (e) { selfie = ''; }
      return { ...gpsPublic(r), accuracy: r.accuracy, selfie };
    });
  res.set('Cache-Control', 'no-store');
  res.json({ pending });
});
// POST /api/staff-salary/gps-decide { id, decision: Accept|Reject } (Principal only)
app.post('/api/staff-salary/gps-decide', requirePrincipal, (req, res) => {
  const { id, decision } = req.body || {};
  if (!['Accept', 'Reject'].includes(decision)) return res.status(400).json({ error: 'Please select Accept or Reject.' });
  const sal = loadStaffSalary();
  const entry = (sal.gpsRequests || []).find(r => r && r.id === id);
  if (!entry) return res.status(404).json({ error: 'Attendance request not found.' });
  if (entry.status !== 'Pending') return res.status(409).json({ error: 'This attendance is already decided: ' + entry.status });
  if (decision === 'Accept' && holidayForDate(entry.date)) {
    return res.status(400).json({ error: holidayBlockError(entry.date) });
  }
  entry.status = decision === 'Accept' ? 'Accepted' : 'Rejected';
  entry.decidedAt = new Date().toISOString(); entry.decidedBy = 'Principal';
  if (decision === 'Accept') {
    if (!sal.attendance[entry.date] || typeof sal.attendance[entry.date] !== 'object') sal.attendance[entry.date] = {};
    sal.attendance[entry.date][entry.staffId] = { status: 'Present', time: entry.time, source: 'GPS', distanceM: entry.distanceM };
  }
  saveStaffSalary(sal);
  res.json({ ok: true, ...gpsPublic(entry) });
});

// POST /api/gallery { caption, category, image: "data:image/jpeg;base64,..." }
app.post('/api/gallery', requirePrincipal, (req, res) => {
  const { caption, category, album, image } = req.body || {};
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(image || ''));
  if (!m) return res.status(400).json({ error: 'Please choose a JPG, PNG or WebP photo.' });
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > 5 * 1024 * 1024) return res.status(400).json({ error: 'Photo is too large (max 5 MB).' });
  const ext = m[1] === 'jpeg' ? 'jpg' : m[1];
  const id = crypto.randomUUID();
  const name = id + '.' + ext;
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  fs.writeFileSync(path.join(UPLOAD_DIR, name), buf);
  const cats = ['Result', 'Event', 'Exam', 'General', 'Staff'];
  const item = {
    id,
    caption: String(caption || '').trim().slice(0, 120),
    category: cats.includes(category) ? category : 'General',
    album: String(album || category || 'General').trim().slice(0, 60) || 'General',
    url: '/uploads/' + name,
    date: new Date().toISOString().slice(0, 10)
  };
  const g = loadGallery(); g.unshift(item); saveGallery(g);
  res.status(201).json(item);
});
app.delete('/api/gallery/:id', requirePrincipal, (req, res) => {
  const g = loadGallery();
  const item = g.find((x) => x.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Photo not found.' });
  try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(item.url))); } catch (e) {}
  saveGallery(g.filter((x) => x.id !== req.params.id));
  res.json({ ok: true });
});



// ---- Income & Expense Register (Principal only, Services page) ----
// School of month wise calculation: Income (PEF Payment/Donation/Other) and
// Expense (Salary/Bijli/Repair waghera), DATA_DIR/income-expense.json
// in atomic save + .bak backup of with saved -- restart/redeploy
// on data not urta. Payment tab in Save Payment Record honay on
// us month of PEF Payment income entry automatically ban/update ho jati is
// (source: 'payment-record', one month of only one entry, duplicate
// not); payment record delete ho to linked entry also remove jati is,
// manual entries to haath not lagta. Linked entry register from
// Update/Delete not hoti -- that Payment tab from badalti is.
const INCOME_EXPENSE_FILE = path.join(DATA_DIR, 'income-expense.json');
const IE_CATEGORIES = {
  income: ['PEF Payment', 'Donation', 'Other Income'],
  expense: ['Salary', 'Bijli Bill', 'Repair/Maintenance', 'Stationery',
    'Furniture/Stock Purchase', 'Science Lab', 'Transport', 'Function', 'Other Expense']
};
const IE_METHODS = ['Cash', 'Bank', 'Easypaisa', 'JazzCash', 'Cheque'];
function ieCleanText(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 160); }
function ieCleanDate(v) {
  const s = String(v || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return '';
  const d = new Date(s + 'T00:00:00Z');
  return (!isNaN(d) && d.toISOString().slice(0, 10) === s) ? s : '';
}
function ieCleanEntry(e) {
  if (!e || typeof e !== 'object') return null;
  const type = e.type === 'expense' ? 'expense' : (e.type === 'income' ? 'income' : '');
  if (!type) return null;
  const amount = Math.round(Number(e.amount) * 100) / 100;
  const date = ieCleanDate(e.date);
  if (!Number.isFinite(amount) || amount <= 0 || !date) return null;
  const paymentMonth = /^\d{4}-(0[1-9]|1[0-2])$/.test(String(e.paymentMonth || ''))
    ? String(e.paymentMonth) : '';
  const linked = e.source === 'payment-record' && !!paymentMonth;
  return {
    id: ieCleanText(e.id, 80) || ('ie-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    type,
    category: IE_CATEGORIES[type].includes(e.category)
      ? e.category : (type === 'income' ? 'Other Income' : 'Other Expense'),
    amount: Math.min(amount, 1000000000),
    date,
    party: ieCleanText(e.party, 160),
    method: IE_METHODS.includes(e.method) ? e.method : 'Cash',
    billNo: ieCleanText(e.billNo, 80),
    remarks: ieCleanText(e.remarks, 400),
    source: linked ? 'payment-record' : 'manual',
    paymentMonth: linked ? paymentMonth : '',
    createdAt: ieCleanText(e.createdAt, 40),
    updatedAt: ieCleanText(e.updatedAt, 40)
  };
}
function loadIncomeExpense() {
  const data = loadJsonWithBackup(INCOME_EXPENSE_FILE);
  const list = data && Array.isArray(data.entries) ? data.entries : [];
  const entries = list.map(ieCleanEntry).filter(Boolean);
  entries.sort((a, b) => String(a.date).localeCompare(String(b.date))
    || String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
  return { entries };
}
function saveIncomeExpense(data) {
  saveJsonAtomic(INCOME_EXPENSE_FILE, { entries: data.entries });
}
function ieValidateEntry(body) {
  const type = String((body && body.type) || '').trim();
  if (type !== 'income' && type !== 'expense')
    return { error: 'Please select Income or Expense.' };
  const category = String((body && body.category) || '').trim();
  if (!IE_CATEGORIES[type].includes(category))
    return { error: 'Please select a valid Category for ' + (type === 'income' ? 'Income' : 'Expense') + '.' };
  const amountRaw = body && body.amount;
  const amount = Number(amountRaw);
  if (amountRaw === '' || amountRaw == null || !Number.isFinite(amount) || amount <= 0 || amount > 1000000000)
    return { error: 'Amount is not correct. Please write amount in Rs. more than 0.' };
  const dateRaw = String((body && body.date) || '').trim();
  if (!ieCleanDate(dateRaw))
    return { error: 'Please select a valid Date.' };
  const method = String((body && body.method) || 'Cash').trim();
  if (!IE_METHODS.includes(method))
    return { error: 'Please select a valid Payment Method: Cash, Bank, Easypaisa, JazzCash or Cheque.' };
  return {
    entry: {
      type, category,
      amount: Math.round(amount * 100) / 100,
      date: ieCleanDate(dateRaw),
      party: ieCleanText(body && body.party, 160),
      method,
      billNo: ieCleanText(body && body.billNo, 80),
      remarks: ieCleanText(body && body.remarks, 400)
    }
  };
}
const IE_MONTH_NAMES = ['January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December'];
function ieMonthLabel(month) {
  const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(month || ''));
  return m ? IE_MONTH_NAMES[Number(m[2]) - 1] + ' ' + m[1] : String(month || '');
}
// Payment record save/update on linked PEF income entry upsert karo:
// one month, one hi entry. Total 0 ho to entry remove jaye (income 0 not
// hoti). Manual PEF Payment entry to kabhi haath not lagta.
function syncPaymentIncomeEntry(record) {
  const data = loadIncomeExpense();
  const idx = data.entries.findIndex(e => e.source === 'payment-record' && e.paymentMonth === record.month);
  const total = Math.round(Number(record.total) * 100) / 100;
  if (!Number.isFinite(total) || total <= 0) {
    if (idx >= 0) { data.entries.splice(idx, 1); saveIncomeExpense(data); }
    return null;
  }
  const now = new Date().toISOString();
  const fields = {
    type: 'income',
    category: 'PEF Payment',
    amount: total,
    date: String(record.updatedAt || now).slice(0, 10),
    party: 'Punjab Education Foundation',
    method: 'Bank',
    billNo: '',
    remarks: 'PEF Monthly Payment — ' + ieMonthLabel(record.month),
    source: 'payment-record',
    paymentMonth: record.month,
    updatedAt: now
  };
  let entry;
  if (idx >= 0) {
    entry = Object.assign({}, data.entries[idx], fields);
    data.entries[idx] = entry;
  } else {
    entry = Object.assign({
      id: 'ie-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
      createdAt: now
    }, fields);
    data.entries.push(entry);
  }
  saveIncomeExpense(data);
  return entry;
}
function removePaymentIncomeEntry(month) {
  const data = loadIncomeExpense();
  const next = data.entries.filter(e => !(e.source === 'payment-record' && e.paymentMonth === month));
  if (next.length !== data.entries.length) {
    data.entries = next;
    saveIncomeExpense(data);
  }
}
app.get('/api/income-expense', requirePrincipal, (req, res) => {
  res.json({ entries: loadIncomeExpense().entries });
});
app.post('/api/income-expense/entries', requirePrincipal, (req, res) => {
  const checked = ieValidateEntry(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const data = loadIncomeExpense();
  const now = new Date().toISOString();
  const entry = Object.assign({}, checked.entry, {
    id: 'ie-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    source: 'manual', paymentMonth: '',
    createdAt: now, updatedAt: now
  });
  data.entries.push(entry);
  try { saveIncomeExpense(data); }
  catch (e) { return res.status(500).json({ error: 'Entry could not be saved. Please try again.' }); }
  res.json({ ok: true, entry, entries: loadIncomeExpense().entries });
});
app.put('/api/income-expense/entries/:id', requirePrincipal, (req, res) => {
  const data = loadIncomeExpense();
  const idx = data.entries.findIndex(e => e.id === String(req.params.id || ''));
  if (idx < 0) return res.status(404).json({ error: 'Entry not found. Please refresh the register.' });
  if (data.entries[idx].source === 'payment-record')
    return res.status(400).json({ error: 'This entry came from the PEF Payment Record. Please change it from the Payment tab (Save Payment Record again).' });
  const checked = ieValidateEntry(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const entry = Object.assign({}, data.entries[idx], checked.entry, { updatedAt: new Date().toISOString() });
  data.entries[idx] = entry;
  try { saveIncomeExpense(data); }
  catch (e) { return res.status(500).json({ error: 'Entry could not be saved. Please try again.' }); }
  res.json({ ok: true, entry, entries: loadIncomeExpense().entries });
});
app.delete('/api/income-expense/entries/:id', requirePrincipal, (req, res) => {
  const data = loadIncomeExpense();
  const entry = data.entries.find(e => e.id === String(req.params.id || ''));
  if (!entry) return res.status(404).json({ error: 'Entry not found. Please refresh the register.' });
  if (entry.source === 'payment-record')
    return res.status(400).json({ error: 'This entry came from the PEF Payment Record. Please delete the payment record from the Payment tab; this entry will be removed with it.' });
  data.entries = data.entries.filter(e => e.id !== entry.id);
  try { saveIncomeExpense(data); }
  catch (e) { return res.status(500).json({ error: 'Entry could not be deleted. Please try again.' }); }
  res.json({ ok: true, entries: loadIncomeExpense().entries });
});


// ---- Income and Expenditure Statement (Principal only, Services) ----
// Every month of statement form one 18 categories + 2 custom rows of
// with DATA_DIR/income-statements.json in atomic save + .bak backup
// of with saved is. Expense categories only Debit, PEF Payment
// only Credit (pefAmount) is. Amount Principal automatically likhta is; Total and
// Balance (Debit/Credit) server automatically calculation karta is. Pichle month
// of saved statement ho to Previous Month Balance us of Net Balance
// from automatically aata is, warna Principal automatically likh can is. Final Submit
// of after month lock ho jata is -- then edit not, only Print hota is.
const INCOME_STATEMENTS_FILE = path.join(DATA_DIR, 'income-statements.json');
const IS_CATEGORIES = [
  'Salaries of Teaching Staff', 'Salaries of Non Teaching Staff',
  'Estimated Building Rent', 'Utility Bills', 'Printing/Composing', 'White Wash',
  'Entertainment', 'Drinking Water Expense', 'Students Furniture',
  'Staff Furniture', 'Advertisement',
  'Electric Equipment Purchase/Sale',
  'Building Repair/New Construction', 'Lab/Library Expense',
  'Class Room Accessories', 'School Registration Expense',
  'Annual Events/Trip', 'Other Expense'
];
function isCleanMonth(v) {
  const s = String(v || '').trim();
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(s) ? s : '';
}
function isPrevMonth(month) {
  const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(month || ''));
  if (!m) return '';
  let y = Number(m[1]), mo = Number(m[2]) - 1;
  if (mo === 0) { mo = 12; y -= 1; }
  return y + '-' + String(mo).padStart(2, '0');
}
function isCleanAmount(v) {
  if (v === '' || v == null) return 0;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0 || n > 1000000000) return null;
  return Math.round(n * 100) / 100;
}
function isCleanFurnitureItems(rawItems, oldDebit) {
  let items = [];
  if (Array.isArray(rawItems)) {
    items = rawItems.slice(0, 50).map(it => {
      const o = it && typeof it === 'object' ? it : {};
      const debit = isCleanAmount(o.debit);
      if (debit === null) return null;
      return { name: ieCleanText(o.name, 120), debit };
    });
    if (items.includes(null)) return null;
    items = items.filter(it => it.name || it.debit > 0);
  }
  // Purani statement: furniture of total amount was, item rows not thay
  // -- wohi amount one item row ban jati is, calculation not toot-ta.
  if (!items.length && oldDebit > 0) items = [{ name: '', debit: oldDebit }];
  return items;
}
function isCleanStatement(s) {
  if (!s || typeof s !== 'object') return null;
  const month = isCleanMonth(s.month);
  if (!month) return null;
  const rawRows = Array.isArray(s.rows) ? s.rows : [];
  const rows = [];
  for (let i = 0; i < 20; i++) {
    const r = rawRows[i] && typeof rawRows[i] === 'object' ? rawRows[i] : {};
    const debit = isCleanAmount(r.debit);
    const credit = isCleanAmount(r.credit);
    if (debit === null || credit === null) return null;
    // Expense rows only Debit are -- bheja went Credit ignore/zero.
    // Row 19-20 custom rows in Debit and Credit dono are.
    const row = {
      description: i < IS_CATEGORIES.length
        ? IS_CATEGORIES[i]
        : ieCleanText(r.description, 120),
      debit, credit: i >= IS_CATEGORIES.length ? credit : 0
    };
    if (i === 8 || i === 9 || i === 13 || i === 14 || i === 17) {
      // Students / Staff Furniture, Lab/Library, Class Room Accessories and Other Expense: item name + Debit
      // items of jod is.
      const items = isCleanFurnitureItems(r.items, debit);
      if (items === null) return null;
      row.items = items;
      row.debit = Math.round(items.reduce((sum, it) => sum + it.debit, 0) * 100) / 100;
    }
    rows.push(row);
  }
  // Credit only 2 rows: PEF Payment and PEF Arrears, dono only Credit.
  const hasPefSplit = Object.prototype.hasOwnProperty.call(s, 'pefPaymentAmount')
    || Object.prototype.hasOwnProperty.call(s, 'pefArrearsAmount');
  let pefPaymentAmount = isCleanAmount(s.pefPaymentAmount);
  let pefArrearsAmount = isCleanAmount(s.pefArrearsAmount);
  if (pefPaymentAmount === null || pefArrearsAmount === null) return null;
  if (!hasPefSplit) {
    // Purana pefAmount PEF Payment in migrate hota is; that also na
    // ho to old rows of Credit of total hi PEF Payment is.
    pefPaymentAmount = isCleanAmount(s.pefAmount);
    if (pefPaymentAmount === null) return null;
    if (!(pefPaymentAmount > 0)) {
      pefPaymentAmount = Math.round(rawRows.reduce((sum, r, i) => {
        if (i >= IS_CATEGORIES.length) return sum;
        const c = r && typeof r === 'object' ? isCleanAmount(r.credit) : 0;
        return sum + (c && c > 0 ? c : 0);
      }, 0) * 100) / 100;
    }
    pefArrearsAmount = 0;
  }
  const pefAmount = Math.round((pefPaymentAmount + pefArrearsAmount) * 100) / 100;
  const prevRaw = s.previousBalance;
  const prevNum = (prevRaw === '' || prevRaw == null) ? 0 : Number(prevRaw);
  if (!Number.isFinite(prevNum) || Math.abs(prevNum) > 1000000000) return null;
  return {
    month,
    rows,
    pefAmount,
    pefPaymentAmount,
    pefPaymentDate: ieCleanDate(s.pefPaymentDate || s.pefReceivedOn),
    pefPaymentForMonth: isCleanMonth(s.pefPaymentForMonth || s.pefForMonth),
    pefArrearsAmount,
    pefArrearsDate: ieCleanDate(s.pefArrearsDate),
    pefArrearsForMonth: isCleanMonth(s.pefArrearsForMonth),
    pefReceivedOn: ieCleanDate(s.pefPaymentDate || s.pefReceivedOn),
    pefForMonth: isCleanMonth(s.pefPaymentForMonth || s.pefForMonth),
    previousBalance: Math.round(prevNum * 100) / 100,
    final: s.final === true,
    finalAt: ieCleanText(s.finalAt, 40),
    createdAt: ieCleanText(s.createdAt, 40),
    updatedAt: ieCleanText(s.updatedAt, 40)
  };
}
function loadIncomeStatements() {
  const data = loadJsonWithBackup(INCOME_STATEMENTS_FILE);
  const list = data && Array.isArray(data.statements) ? data.statements : [];
  const byMonth = new Map();
  list.map(isCleanStatement).filter(Boolean).forEach(s => byMonth.set(s.month, s));
  const statements = Array.from(byMonth.values())
    .sort((a, b) => a.month.localeCompare(b.month));
  return { statements };
}
function saveIncomeStatements(data) {
  saveJsonAtomic(INCOME_STATEMENTS_FILE, { statements: data.statements });
}
// Signed balance: positive = Credit, negative = Debit.
function isStatementTotals(stmt, byMonth, seen) {
  const totalDebit = stmt.rows.reduce((sum, r) => sum + r.debit, 0);
  const customCredit = stmt.rows.slice(IS_CATEGORIES.length)
    .reduce((sum, r) => sum + (Number(r.credit) > 0 ? Number(r.credit) : 0), 0);
  const totalCredit = Math.round(((Number(stmt.pefPaymentAmount) > 0 ? Number(stmt.pefPaymentAmount) : 0)
    + (Number(stmt.pefArrearsAmount) > 0 ? Number(stmt.pefArrearsAmount) : 0)
    + customCredit) * 100) / 100;
  const currentBalance = Math.round((totalCredit - totalDebit) * 100) / 100;
  const prevMonth = isPrevMonth(stmt.month);
  const prevStmt = byMonth ? byMonth.get(prevMonth) : null;
  let previousBalance;
  let previousAuto = false;
  if (stmt.final) {
    // Final month lock is: Previous Balance final of time one
    // snapshot hi rahe ga, pichla month after in badle to also not.
    previousBalance = stmt.previousBalance;
    previousAuto = !!prevStmt;
  } else if (prevStmt && !(seen && seen.has(prevMonth))) {
    const nextSeen = new Set(seen || []);
    nextSeen.add(stmt.month);
    previousBalance = isStatementTotals(prevStmt, byMonth, nextSeen).netBalance;
    previousAuto = true;
  } else {
    previousBalance = stmt.previousBalance;
  }
  const netBalance = Math.round((currentBalance + previousBalance) * 100) / 100;
  return {
    totalDebit: Math.round(totalDebit * 100) / 100,
    totalCredit: Math.round(totalCredit * 100) / 100,
    currentBalance, previousBalance, previousAuto, netBalance
  };
}
function isEnrichStatements(statements) {
  const byMonth = new Map(statements.map(s => [s.month, s]));
  return statements.map(s => Object.assign({}, s, isStatementTotals(s, byMonth)));
}
function isValidateStatement(month, body) {
  if (!isCleanMonth(month))
    return { error: 'Please select a valid Month.' };
  const rawRows = body && Array.isArray(body.rows) ? body.rows : null;
  if (!rawRows || rawRows.length !== 20)
    return { error: 'Statement rows are not correct. Please refresh the app and try again.' };
  for (let i = 0; i < 20; i++) {
    const r = rawRows[i] && typeof rawRows[i] === 'object' ? rawRows[i] : {};
    if (isCleanAmount(r.debit) === null || isCleanAmount(r.credit) === null)
      return { error: 'Amount is not correct in row ' + (i + 1) + '. Please write amount in Rs. 0 or more.' };
    if (i >= IS_CATEGORIES.length
      && (isCleanAmount(r.debit) > 0 || isCleanAmount(r.credit) > 0)
      && !ieCleanText(r.description, 120))
      return { error: 'Please write Description in row ' + (i + 1) + ' before writing its amount.' };
    if ((i === 8 || i === 9 || i === 13 || i === 14 || i === 17) && r.items != null) {
      if (!Array.isArray(r.items) || r.items.length > 50)
        return { error: 'Items are not correct in row ' + (i + 1) + '. Please refresh the app and try again.' };
      for (const it of r.items) {
        const o = it && typeof it === 'object' ? it : {};
        if (isCleanAmount(o.debit) === null)
          return { error: 'Item amount is not correct in row ' + (i + 1) + '. Please write amount in Rs. 0 or more.' };
        if (isCleanAmount(o.debit) > 0 && !ieCleanText(o.name, 120))
          return { error: 'Please write Item Name before writing its amount in row ' + (i + 1) + '.' };
      }
    }
  }
  if (isCleanAmount(body && body.pefPaymentAmount) === null
    || isCleanAmount(body && body.pefArrearsAmount) === null)
    return { error: 'PEF Payment / PEF Arrears Credit amount is not correct. Please write amount in Rs. 0 or more.' };
  for (const [field, label] of [['pefPaymentDate', 'PEF Payment date'], ['pefArrearsDate', 'PEF Arrears date']]) {
    const v = String((body && body[field]) || '').trim();
    if (v && !ieCleanDate(v))
      return { error: 'Please select a valid ' + label + '.' };
  }
  for (const [field, label] of [['pefPaymentForMonth', 'PEF Payment For The Month of'], ['pefArrearsForMonth', 'PEF Arrears For The Month of']]) {
    const v = String((body && body[field]) || '').trim();
    if (v && !isCleanMonth(v))
      return { error: 'Please select a valid ' + label + ' month.' };
  }
  const prevRaw = body && body.previousBalance;
  const prevNum = (prevRaw === '' || prevRaw == null) ? 0 : Number(prevRaw);
  if (!Number.isFinite(prevNum) || Math.abs(prevNum) > 1000000000)
    return { error: 'Previous Month Balance is not correct. Please write amount in Rs.' };
  const stmt = isCleanStatement(Object.assign({}, body, { month }));
  if (!stmt) return { error: 'Statement data is not correct. Please check amounts and try again.' };
  return { statement: stmt };
}
function isSaveStatement(month, body, makeFinal) {
  const checked = isValidateStatement(month, body);
  if (checked.error) return checked;
  const data = loadIncomeStatements();
  const idx = data.statements.findIndex(s => s.month === month);
  const existing = idx >= 0 ? data.statements[idx] : null;
  if (existing && existing.final)
    return { status: 409, error: ieMonthLabel(month) + ' statement is Final Submitted and locked. It cannot be changed now; only Print is available.' };
  const now = new Date().toISOString();
  // Pichle month of saved statement ho to Previous Balance us of Net
  // from automatically aye ga -- bheji hui value on bharosa not karte.
  const byMonth = new Map(data.statements.map(s => [s.month, s]));
  const prevStmt = byMonth.get(isPrevMonth(month));
  const previousBalance = prevStmt
    ? isStatementTotals(prevStmt, byMonth).netBalance
    : checked.statement.previousBalance;
  const stmt = Object.assign({}, checked.statement, {
    previousBalance,
    final: makeFinal ? true : false,
    finalAt: makeFinal ? now : '',
    createdAt: existing && existing.createdAt ? existing.createdAt : now,
    updatedAt: now
  });
  if (idx >= 0) data.statements[idx] = stmt;
  else data.statements.push(stmt);
  data.statements.sort((a, b) => a.month.localeCompare(b.month));
  try { saveIncomeStatements(data); }
  catch (e) { return { status: 500, error: 'Statement could not be saved. Please try again.' }; }
  const enriched = isEnrichStatements(loadIncomeStatements().statements);
  return {
    statement: enriched.find(s => s.month === month),
    statements: enriched
  };
}
app.get('/api/income-statements', requirePrincipal, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ statements: isEnrichStatements(loadIncomeStatements().statements) });
});
app.put('/api/income-statements/:month', requirePrincipal, (req, res) => {
  const result = isSaveStatement(String(req.params.month || ''), req.body || {}, false);
  if (result.error) return res.status(result.status || 400).json({ error: result.error });
  res.json({ ok: true, statement: result.statement, statements: result.statements });
});
app.post('/api/income-statements/:month/final', requirePrincipal, (req, res) => {
  const result = isSaveStatement(String(req.params.month || ''), req.body || {}, true);
  if (result.error) return res.status(result.status || 400).json({ error: result.error });
  res.json({ ok: true, statement: result.statement, statements: result.statements });
});

// ---- Date Sheet (Principal only, Services page) ----
// Exam/Test of date sheet tick of hui classes of liye (classes array,
// multiple select; All Class option not is, old single/All
// records also open jati are),
// DATA_DIR/date-sheets.json in atomic save + .bak backup of with
// saved -- restart/redeploy on saved date sheets not urtin.
// Every paper of Date, Subject and Time save hota is; Day app in
// date from automatically nikalta is. Papers date/time tarteeb from save hote are.
const DATE_SHEETS_FILE = path.join(DATA_DIR, 'date-sheets.json');
function dsCleanText(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 160); }
function dsCleanDate(v) {
  const s = String(v || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return '';
  const d = new Date(s + 'T00:00:00Z');
  return (!isNaN(d) && d.toISOString().slice(0, 10) === s) ? s : '';
}
function dsCleanTime(v) {
  const s = String(v || '').trim();
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(s) ? s : '';
}
function dsNormalizeClasses(s) {
  // New: classes array. Purani: class single ya 'All' (All).
  if (s && Array.isArray(s.classes)) {
    const wanted = s.classes.map(v => String(v));
    return CLASSES.filter(c => wanted.includes(c));
  }
  const cls = s && typeof s === 'object' ? s.class : s;
  if (cls === 'All') return CLASSES.slice();
  if (CLASSES.includes(String(cls))) return [String(cls)];
  return [];
}
function dsCleanSheet(s) {
  if (!s || typeof s !== 'object') return null;
  const examName = dsCleanText(s.examName, 160);
  if (!examName) return null;
  // Purani record in class kharab/missing ho to data bachane of
  // liye all classes (old default 'All' one rawaiya).
  const classes = dsNormalizeClasses(s).length ? dsNormalizeClasses(s) : CLASSES.slice();
  const cls = classes.length === CLASSES.length ? 'All' : classes[0];
  const papers = (Array.isArray(s.papers) ? s.papers : [])
    .map(p => ({
      date: dsCleanDate(p && p.date),
      subject: dsCleanText(p && p.subject, 80),
      timeStart: dsCleanTime(p && p.timeStart),
      timeEnd: dsCleanTime(p && p.timeEnd)
    }))
    .filter(p => p.date && p.subject)
    .sort((a, b) => a.date.localeCompare(b.date)
      || String(a.timeStart || '99:99').localeCompare(String(b.timeStart || '99:99')));
  if (!papers.length) return null;
  return {
    id: dsCleanText(s.id, 80) || ('ds-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    examName, classes, class: cls, papers,
    note: dsCleanText(s.note, 600),
    createdAt: dsCleanText(s.createdAt, 40),
    updatedAt: dsCleanText(s.updatedAt, 40)
  };
}
function loadDateSheets() {
  const data = loadJsonWithBackup(DATE_SHEETS_FILE);
  const list = data && Array.isArray(data.sheets) ? data.sheets : [];
  const sheets = list.map(dsCleanSheet).filter(Boolean);
  sheets.sort((a, b) => String(b.updatedAt || b.createdAt || '').localeCompare(String(a.updatedAt || a.createdAt || '')));
  return { sheets };
}
function saveDateSheets(data) {
  saveJsonAtomic(DATE_SHEETS_FILE, { sheets: data.sheets });
}
function dsValidateSheet(body) {
  const examName = dsCleanText(body && body.examName, 160);
  if (!examName) return { error: 'Please write the Exam / Test Name.' };
  if (body && Array.isArray(body.classes)
      && body.classes.some(c => !CLASSES.includes(String(c))))
    return { error: 'Please tick at least one valid Class.' };
  const classes = dsNormalizeClasses(body || {});
  if (!classes.length)
    return { error: 'Please tick at least one Class.' };
  const cls = classes.length === CLASSES.length ? 'All' : classes[0];
  const sent = Array.isArray(body && body.papers) ? body.papers : null;
  if (!sent || !sent.length)
    return { error: 'Please add at least one paper with Date and Subject.' };
  if (sent.length > 60)
    return { error: 'Too many papers. Maximum 60 papers are allowed in one date sheet.' };
  const papers = [];
  for (let i = 0; i < sent.length; i++) {
    const p = sent[i] || {};
    const date = dsCleanDate(p.date);
    if (!date) return { error: 'Paper ' + (i + 1) + ': Please select a valid Date.' };
    const subject = dsCleanText(p.subject, 80);
    if (!subject) return { error: 'Paper ' + (i + 1) + ': Please write the Subject.' };
    const timeStartRaw = String(p.timeStart || '').trim();
    const timeEndRaw = String(p.timeEnd || '').trim();
    if (timeStartRaw && !dsCleanTime(timeStartRaw))
      return { error: 'Paper ' + (i + 1) + ': Start Time is not correct.' };
    if (timeEndRaw && !dsCleanTime(timeEndRaw))
      return { error: 'Paper ' + (i + 1) + ': End Time is not correct.' };
    if (timeStartRaw && timeEndRaw && timeEndRaw <= timeStartRaw)
      return { error: 'Paper ' + (i + 1) + ': End Time must be after Start Time.' };
    papers.push({ date, subject, timeStart: dsCleanTime(timeStartRaw), timeEnd: dsCleanTime(timeEndRaw) });
  }
  papers.sort((a, b) => a.date.localeCompare(b.date)
    || String(a.timeStart || '99:99').localeCompare(String(b.timeStart || '99:99')));
  return { sheet: { examName, classes, class: cls, papers, note: dsCleanText(body && body.note, 600) } };
}
app.get('/api/date-sheets', requirePrincipal, (req, res) => {
  res.json({ sheets: loadDateSheets().sheets });
});
app.post('/api/date-sheets', requirePrincipal, (req, res) => {
  const checked = dsValidateSheet(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const data = loadDateSheets();
  const now = new Date().toISOString();
  const sheet = Object.assign({}, checked.sheet, {
    id: 'ds-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    createdAt: now, updatedAt: now
  });
  data.sheets.unshift(sheet);
  try { saveDateSheets(data); }
  catch (e) { return res.status(500).json({ error: 'Date Sheet could not be saved. Please try again.' }); }
  res.json({ ok: true, sheet, sheets: loadDateSheets().sheets });
});
app.put('/api/date-sheets/:id', requirePrincipal, (req, res) => {
  const data = loadDateSheets();
  const idx = data.sheets.findIndex(s => s.id === String(req.params.id || ''));
  if (idx < 0) return res.status(404).json({ error: 'Date Sheet not found. Please refresh.' });
  const checked = dsValidateSheet(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const sheet = Object.assign({}, data.sheets[idx], checked.sheet, { updatedAt: new Date().toISOString() });
  data.sheets[idx] = sheet;
  try { saveDateSheets(data); }
  catch (e) { return res.status(500).json({ error: 'Date Sheet could not be saved. Please try again.' }); }
  res.json({ ok: true, sheet, sheets: loadDateSheets().sheets });
});
app.delete('/api/date-sheets/:id', requirePrincipal, (req, res) => {
  const data = loadDateSheets();
  const next = data.sheets.filter(s => s.id !== String(req.params.id || ''));
  if (next.length === data.sheets.length)
    return res.status(404).json({ error: 'Date Sheet not found. Please refresh.' });
  data.sheets = next;
  try { saveDateSheets(data); }
  catch (e) { return res.status(500).json({ error: 'Date Sheet could not be deleted. Please try again.' }); }
  res.json({ ok: true, sheets: loadDateSheets().sheets });
});

// ---- Student Report Card (Principal only, Services page) ----
// Exam+class wise marks DATA_DIR/report-cards.json in atomic save +
// .bak backup of with saved -- aadha save karke back kholne on
// marks unchanged rehte are, restart/redeploy on also. Subjects of
// your copy every exam of with save hoti is, Result Sheet of class
// setting is from kharab not hoti. Students of snapshot (name/father/
// reg) also save hota is so that after in student Drop ho jaye to
// old report card record data na uray. Ek hi Exam+Class+Session
// again save ho to wohi record update hota is, duplicate not banta.
const REPORT_CARDS_FILE = path.join(DATA_DIR, 'report-cards.json');
function rcCleanText(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 160); }
function rcCleanSubjects(list) {
  if (!Array.isArray(list)) return null;
  const subjects = [];
  for (const s of list) {
    const name = rcCleanText(s && s.name, 60);
    const total = Number(s && s.total);
    if (!name || !Number.isFinite(total) || total <= 0 || total > 1000) return null;
    if (subjects.some(x => x.name.toLowerCase() === name.toLowerCase())) return null;
    subjects.push({ name, total: Math.round(total * 100) / 100 });
  }
  return subjects.length && subjects.length <= 20 ? subjects : null;
}
function rcCleanMarks(marks, subjects) {
  const out = {};
  if (!marks || typeof marks !== 'object' || Array.isArray(marks)) return out;
  const totals = {};
  subjects.forEach(s => { totals[s.name] = s.total; });
  Object.keys(marks).slice(0, 300).forEach(studentId => {
    const per = marks[studentId];
    if (!per || typeof per !== 'object' || Array.isArray(per)) return;
    const cleanPer = {};
    Object.keys(per).forEach(subject => {
      if (!(subject in totals)) return;
      const cell = per[subject] || {};
      const absent = cell.absent === true;
      let obtained = (cell.obtained === null || cell.obtained === '' || cell.obtained == null)
        ? null : Number(cell.obtained);
      if (obtained !== null && (!Number.isFinite(obtained) || obtained < 0 || obtained > totals[subject]))
        obtained = null;
      cleanPer[subject] = {
        obtained: absent ? 0 : (obtained === null ? null : Math.round(obtained * 100) / 100),
        absent
      };
    });
    if (Object.keys(cleanPer).length) out[rcCleanText(studentId, 80)] = cleanPer;
  });
  return out;
}
function rcCleanExam(e) {
  if (!e || typeof e !== 'object') return null;
  const examName = rcCleanText(e.examName, 160);
  if (!examName || !CLASSES.includes(String(e.class))) return null;
  const subjects = rcCleanSubjects(e.subjects);
  if (!subjects) return null;
  const remarks = {};
  if (e.remarks && typeof e.remarks === 'object' && !Array.isArray(e.remarks)) {
    Object.keys(e.remarks).slice(0, 300).forEach(id => {
      const text = rcCleanText(e.remarks[id], 300);
      if (text) remarks[rcCleanText(id, 80)] = text;
    });
  }
  const students = (Array.isArray(e.students) ? e.students : []).slice(0, 300)
    .map(s => ({
      id: rcCleanText(s && s.id, 80),
      name: rcCleanText(s && s.name, 120),
      fatherName: rcCleanText(s && s.fatherName, 120),
      registrationNo: rcCleanText(s && s.registrationNo, 60)
    }))
    .filter(s => s.id && s.name);
  return {
    id: rcCleanText(e.id, 80) || ('rc-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    examName,
    class: String(e.class),
    session: rcCleanText(e.session, 40),
    subjects,
    marks: rcCleanMarks(e.marks, subjects),
    remarks,
    students,
    createdAt: rcCleanText(e.createdAt, 40),
    updatedAt: rcCleanText(e.updatedAt, 40)
  };
}
function loadReportCards() {
  const data = loadJsonWithBackup(REPORT_CARDS_FILE);
  const list = data && Array.isArray(data.exams) ? data.exams : [];
  const exams = list.map(rcCleanExam).filter(Boolean);
  exams.sort((a, b) => String(b.updatedAt || b.createdAt || '').localeCompare(String(a.updatedAt || a.createdAt || '')));
  return { exams };
}
function saveReportCards(data) {
  saveJsonAtomic(REPORT_CARDS_FILE, { exams: data.exams });
}
function rcValidateExam(body) {
  const examName = rcCleanText(body && body.examName, 160);
  if (!examName) return { error: 'Please write the Exam Name.' };
  const cls = String((body && body.class) || '').trim();
  if (!CLASSES.includes(cls)) return { error: 'Please select a valid Class.' };
  const sent = Array.isArray(body && body.subjects) ? body.subjects : null;
  if (!sent || !sent.length) return { error: 'Please add at least one subject with total marks.' };
  if (sent.length > 20) return { error: 'Too many subjects. Maximum 20 subjects are allowed.' };
  const subjects = [];
  for (const s of sent) {
    const name = rcCleanText(s && s.name, 60);
    const total = Number(s && s.total);
    if (!name) return { error: 'Subject name is empty. Please write every subject name.' };
    if (!Number.isFinite(total) || total <= 0 || total > 1000)
      return { error: 'Total marks are not correct for "' + name + '". Please write total marks more than 0.' };
    if (subjects.some(x => x.name.toLowerCase() === name.toLowerCase()))
      return { error: 'Subject "' + name + '" is written twice. Please keep each subject once.' };
    subjects.push({ name, total: Math.round(total * 100) / 100 });
  }
  // Obtained marks subject total from more hon to save block, clean error.
  const totals = {};
  subjects.forEach(s => { totals[s.name] = s.total; });
  const marks = (body && body.marks && typeof body.marks === 'object' && !Array.isArray(body.marks))
    ? body.marks : {};
  for (const studentId of Object.keys(marks)) {
    const per = marks[studentId];
    if (!per || typeof per !== 'object') continue;
    for (const subject of Object.keys(per)) {
      if (!(subject in totals)) continue;
      const cell = per[subject] || {};
      if (cell.absent === true) continue;
      if (cell.obtained === null || cell.obtained === '' || cell.obtained == null) continue;
      const obtained = Number(cell.obtained);
      if (!Number.isFinite(obtained) || obtained < 0)
        return { error: 'Marks are not correct in ' + subject + '. Please write marks 0 or more, or tick Absent.' };
      if (obtained > totals[subject])
        return { error: 'Marks in ' + subject + ' are more than total marks (' + totals[subject] + '). Please correct the marks.' };
    }
  }
  const cleaned = rcCleanExam({
    examName, class: cls, session: body && body.session,
    subjects, marks, remarks: body && body.remarks, students: body && body.students
  });
  if (!cleaned) return { error: 'Report card data is not correct. Please check and try again.' };
  delete cleaned.id; delete cleaned.createdAt; delete cleaned.updatedAt;
  return { exam: cleaned };
}
app.get('/api/report-cards', requirePrincipal, (req, res) => {
  res.json({ exams: loadReportCards().exams });
});
app.post('/api/report-cards', requirePrincipal, (req, res) => {
  const checked = rcValidateExam(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const data = loadReportCards();
  const key = e => e.examName.toLowerCase() + '|' + e.class + '|' + String(e.session || '').toLowerCase();
  const idx = data.exams.findIndex(e => key(e) === key(checked.exam));
  const now = new Date().toISOString();
  let exam;
  if (idx >= 0) {
    exam = Object.assign({}, data.exams[idx], checked.exam, { updatedAt: now });
    data.exams[idx] = exam;
  } else {
    exam = Object.assign({}, checked.exam, {
      id: 'rc-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
      createdAt: now, updatedAt: now
    });
    data.exams.unshift(exam);
  }
  try { saveReportCards(data); }
  catch (e) { return res.status(500).json({ error: 'Marks could not be saved. Please try again.' }); }
  res.json({ ok: true, updated: idx >= 0, exam, exams: loadReportCards().exams });
});
app.put('/api/report-cards/:id', requirePrincipal, (req, res) => {
  const data = loadReportCards();
  const idx = data.exams.findIndex(e => e.id === String(req.params.id || ''));
  if (idx < 0) return res.status(404).json({ error: 'Saved exam not found. Please refresh.' });
  const checked = rcValidateExam(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const exam = Object.assign({}, data.exams[idx], checked.exam, { updatedAt: new Date().toISOString() });
  data.exams[idx] = exam;
  try { saveReportCards(data); }
  catch (e) { return res.status(500).json({ error: 'Marks could not be saved. Please try again.' }); }
  res.json({ ok: true, updated: true, exam, exams: loadReportCards().exams });
});
app.delete('/api/report-cards/:id', requirePrincipal, (req, res) => {
  const data = loadReportCards();
  const next = data.exams.filter(e => e.id !== String(req.params.id || ''));
  if (next.length === data.exams.length)
    return res.status(404).json({ error: 'Saved exam not found. Please refresh.' });
  data.exams = next;
  try { saveReportCards(data); }
  catch (e) { return res.status(500).json({ error: 'Saved exam could not be deleted. Please try again.' }); }
  res.json({ ok: true, exams: loadReportCards().exams });
});

// ---- PEF monthly payment records (Principal only) ----
// Saved month wise in DATA_DIR/payments.json so records survive redeploys
// on the persistent Railway volume. Saving the same month again updates
// that month's record instead of creating a duplicate.
const PAYMENTS_FILE = path.join(DATA_DIR, 'payments.json');
const PAY_RATES = { Nursery: 880, Prep: 880, '1': 880, '2': 880, '3': 990, '4': 990, '5': 990, '6': 1210, '7': 1210, '8': 1210, '9': 1980, '10': 1980 };
function loadPayments() {
  try { const p = JSON.parse(fs.readFileSync(PAYMENTS_FILE, 'utf8')); return Array.isArray(p) ? p : []; }
  catch (e) { return []; }
}
function savePayments(list) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = PAYMENTS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2));
  fs.renameSync(tmp, PAYMENTS_FILE);
}
function cleanCount(v) { const n = Math.floor(Number(v) || 0); return Math.min(100000, Math.max(0, n)); }

app.get('/api/payments', requirePrincipal, (req, res) => {
  const list = loadPayments().sort((a, b) => String(b.month).localeCompare(String(a.month)));
  res.json(list);
});

app.post('/api/payments', requirePrincipal, (req, res) => {
  const month = String((req.body && req.body.month) || '').trim();
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) return res.status(400).json({ error: 'Please select a valid month first.' });
  const sentRows = Array.isArray(req.body && req.body.rows) ? req.body.rows : [];
  const counts = {};
  const paidCounts = {};
  sentRows.forEach(r => {
    if (r && CLASSES.includes(String(r.class))) {
      counts[String(r.class)] = cleanCount(r.students);
      // Principal of automatically likhe Paid Students (visit/verification) final are.
      if (r.paid !== undefined && r.paid !== null && r.paid !== '') paidCounts[String(r.class)] = cleanCount(r.paid);
    }
  });
  // Rates server on recalculate hote are. Paid Students manual hon to
  // wohi final (Students from more also allow, warning only screen on);
  // manual na hon to suggestion: Nursery/Prep formula, remaining all.
  const oneToTen = CLASSES.slice(2).reduce((sum, c) => sum + (counts[c] || 0), 0);
  const formulaPaid = Math.floor(oneToTen / 10);
  const rows = CLASSES.map(c => {
    const students = counts[c] || 0;
    const suggested = (c === 'Nursery' || c === 'Prep') ? Math.min(students, formulaPaid) : students;
    const paid = Object.prototype.hasOwnProperty.call(paidCounts, c) ? paidCounts[c] : suggested;
    const rate = PAY_RATES[c];
    return { class: c, students, paid, rate, amount: paid * rate };
  });
  const now = new Date().toISOString();
  const list = loadPayments();
  const idx = list.findIndex(p => p.month === month);
  const record = {
    month,
    rows,
    totalStudents: rows.reduce((sum, r) => sum + r.students, 0),
    totalPaid: rows.reduce((sum, r) => sum + r.paid, 0),
    total: rows.reduce((sum, r) => sum + r.amount, 0),
    savedAt: idx >= 0 && list[idx].savedAt ? list[idx].savedAt : now,
    updatedAt: now
  };
  if (idx >= 0) list[idx] = record; else list.push(record);
  // Income & Expense Register in this month of PEF Payment income
  // entry automatically ban/update ho jaye (duplicate kabhi not). Income save
  // na ho can to payment record also save na karo, so that calculation and
  // record alag alag na ho go.
  let incomeEntry = null;
  try { incomeEntry = syncPaymentIncomeEntry(record); }
  catch (e) { return res.status(500).json({ error: 'Payment record could not be saved. Please try again.' }); }
  savePayments(list);
  res.json({ ok: true, updated: idx >= 0, record, incomeEntry });
});

app.delete('/api/payments/:month', requirePrincipal, (req, res) => {
  const month = String(req.params.month || '').trim();
  const list = loadPayments();
  const next = list.filter(p => p.month !== month);
  if (next.length === list.length) return res.status(404).json({ error: 'Payment record not found.' });
  // Is record from bani linked PEF income entry also with remove jaye so that
  // Income & Expense calculation ghalat na ho. Manual entry not chhuti.
  try { removePaymentIncomeEntry(month); }
  catch (e) { return res.status(500).json({ error: 'Payment record could not be deleted. Please try again.' }); }
  savePayments(next);
  res.json({ ok: true });
});


// ---- Result Sheet settings (Principal only, Services page) ----
// Every class of setting alag saved hoti is DATA_DIR/result-settings.json
// in (atomic save + .bak backup), so that redeploy/restart on setting
// na uray. Principal automatically subjects/marks set karke save karta is:
// Class 5/8 PECTA 100/100, Class 9/10 Board DG Khan, remaining QAT 25/25
// only app of default are -- saved setting hamesha default on jeet-ti is.
const RESULT_SETTINGS_FILE = path.join(DATA_DIR, 'result-settings.json');
const RESULT_TYPES = ['QAT', 'PECTA', 'Board DG Khan', 'Custom'];
function loadResultSettings() {
  const data = loadJsonWithBackup(RESULT_SETTINGS_FILE);
  if (data && data.settings && typeof data.settings === 'object' && !Array.isArray(data.settings)) return data.settings;
  return {};
}
app.get('/api/result-settings', requirePrincipal, (req, res) => {
  res.json({ settings: loadResultSettings() });
});
app.put('/api/result-settings', requirePrincipal, (req, res) => {
  const cls = String((req.body && req.body.class) || '').trim();
  const type = String((req.body && req.body.type) || '').trim();
  const sent = Array.isArray(req.body && req.body.subjects) ? req.body.subjects : null;
  if (!CLASSES.includes(cls)) return res.status(400).json({ error: 'Please select a valid class.' });
  if (!RESULT_TYPES.includes(type)) return res.status(400).json({ error: 'Please select a valid type: QAT, PECTA, Board DG Khan or Custom.' });
  if (!sent || !sent.length) return res.status(400).json({ error: 'Please add at least one subject.' });
  if (sent.length > 20) return res.status(400).json({ error: 'Too many subjects. Maximum 20 subjects are allowed.' });
  const subjects = [];
  for (const s of sent) {
    const name = String((s && s.name) || '').trim().slice(0, 40);
    const marks = Number(s && s.marks);
    if (!name) return res.status(400).json({ error: 'Subject name is empty. Please write every subject name.' });
    if (!isFinite(marks) || marks <= 0 || marks > 1000) return res.status(400).json({ error: 'Marks are not correct for "' + name + '". Please write marks more than 0.' });
    subjects.push({ name, marks });
  }
  const settings = loadResultSettings();
  const setting = { type, subjects, updatedAt: new Date().toISOString() };
  settings[cls] = setting;
  try {
    saveJsonAtomic(RESULT_SETTINGS_FILE, { settings });
  } catch (e) {
    return res.status(500).json({ error: 'Setting could not be saved. Please try again.' });
  }
  res.json({ ok: true, class: cls, setting });
});


// ---- School Time Table (Principal only, Services page) ----
// Poore school of one hi time table: Assembly, Period and Break
// 30 minute. Period of count 2 from 10 until less more ho can is
// (default 5, ➕ Add Period / ➖ Remove Period). Break Position from
// Break any also period of after aage peeche adjust ho can is,
// default Period 3 of after. Nursery from Class 10 every class of row,
// every khane in subject + teacher. Assembly, every Period and Break
// of time Principal automatically change can is. Poora timetable (period
// count and break position including) DATA_DIR/timetable.json in
// atomic save + .bak backup of with saved hota is,
// redeploy/restart on not urta.
const TIMETABLE_FILE = path.join(DATA_DIR, 'timetable.json');
const TT_MIN_PERIODS = 2, TT_MAX_PERIODS = 10, TT_DEFAULT_PERIODS = 5;
// Times ab Start/End structured are {start:'07:20',end:'08:00'} so that
// app in auto time chain know (one of End = agle of Start). Purani
// saved file in time text was like '7:20–8:00' ya '7:00–7:20 AM',
// that also parse karke structured ban jata is, data not urta.
const TT_DEFAULT_TIMES = {
  assembly: { start: '07:00', end: '07:20' }, break: { start: '09:20', end: '09:50' },
  p1: { start: '07:20', end: '08:00' }, p2: { start: '08:00', end: '08:40' },
  p3: { start: '08:40', end: '09:20' }, p4: { start: '09:50', end: '10:30' },
  p5: { start: '10:30', end: '11:10' }, p6: { start: '11:10', end: '11:50' },
  p7: { start: '11:50', end: '12:30' }, p8: { start: '12:30', end: '13:10' },
  p9: { start: '13:10', end: '13:50' }, p10: { start: '13:50', end: '14:30' }
};
function ttParseClock(v) {
  const m = String(v === undefined || v === null ? '' : v).trim()
    .match(/^(\d{1,2})(?::(\d{2}))?\s*([AaPp]\.?[Mm]\.?)?$/);
  if (!m) return null;
  let h = Number(m[1]);
  const min = m[2] === undefined ? 0 : Number(m[2]);
  if (min > 59 || h > 23) return null;
  if (m[3]) {
    if (h > 12) return null;
    h = (h % 12) + (/^[Pp]/.test(m[3]) ? 12 : 0);
  } else if (h >= 1 && h <= 6) {
    h += 12; // school of day in 1-6 dopahar of after (PM)
  }
  return h * 60 + min;
}
function ttHHMM(min) {
  const t = ((Math.round(min) % 1440) + 1440) % 1440;
  return String(Math.floor(t / 60)).padStart(2, '0') + ':' + String(t % 60).padStart(2, '0');
}
// Ek time value structured {start,end} in: new object also, old
// text range also. Parse na ho to null (default will be marked). Ulta time
// (End, Start from first) jaisa bheja waisa saved — app warning deti
// is, save not rukta.
// Structured value hamesha 24-hour hoti is ('06:00' morning 6 o clock),
// us on old text one AM/PM andaza-parsing not chalegi.
function ttParseClock24(v) {
  const m = String(v === undefined || v === null ? '' : v).trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const h = Number(m[1]), min = Number(m[2]);
  if (h > 23 || min > 59) return null;
  return h * 60 + min;
}
function ttParseRange(v) {
  let s = null, e = null;
  if (v && typeof v === 'object') {
    s = ttParseClock24(v.start); e = ttParseClock24(v.end);
  } else if (typeof v === 'string' && v.trim()) {
    const parts = v.split(/\s*(?:–|—|-|\bto\b)\s*/i).filter(x => x.trim() !== '');
    if (parts.length === 2) { s = ttParseClock(parts[0]); e = ttParseClock(parts[1]); }
  }
  if (s === null || e === null) return null;
  return { start: ttHHMM(s), end: ttHHMM(e) };
}
function normalizeTimetable(raw) {
  const src = (raw && typeof raw === 'object') ? raw : {};
  const srcRows = (src.rows && typeof src.rows === 'object') ? src.rows : {};
  // Period count: correct value (2-10) wohi. Purani saved file in this
  // field is hi not, ya ghalat value aye (0, 99, text), to rows of
  // lambai from andaza, warna default 5 — count hamesha 2-10 of inside
  // rehti is and old data bilkul not urta.
  let periodCount = Math.floor(Number(src.periodCount));
  if (!Number.isFinite(periodCount) || periodCount < TT_MIN_PERIODS || periodCount > TT_MAX_PERIODS) {
    let inferred = 0;
    CLASSES.forEach(cls => {
      if (Array.isArray(srcRows[cls])) inferred = Math.max(inferred, srcRows[cls].length);
    });
    periodCount = inferred >= TT_MIN_PERIODS
      ? Math.min(inferred, TT_MAX_PERIODS)
      : TT_DEFAULT_PERIODS;
  }
  const srcTimes = (src.times && typeof src.times === 'object') ? src.times : {};
  const times = {};
  ['assembly', 'break'].concat(
    Array.from({ length: periodCount }, (_, i) => 'p' + (i + 1))
  ).forEach(k => {
    times[k] = ttParseRange(srcTimes[k]) || { ...TT_DEFAULT_TIMES[k] };
  });
  const rows = {};
  CLASSES.forEach(cls => {
    const cells = Array.isArray(srcRows[cls]) ? srcRows[cls] : [];
    // Every row of lambai period count of barabar: less hon to empty
    // khane jud jate are, more hon to last kat jate are.
    rows[cls] = Array.from({ length: periodCount }, (_, p) => {
      const cell = (cells[p] && typeof cells[p] === 'object') ? cells[p] : {};
      return {
        subject: String(cell.subject || '').trim().slice(0, 40),
        teacher: String(cell.teacher || '').trim().slice(0, 80)
      };
    });
  });
  // Break which period of after is: 1 from (count-1) until. Purani saved
  // file in this field is hi not, ya ghalat/outside of value aye, to
  // safe default After Period 3 (count less ho to last mumkin jagah).
  const bp = Math.floor(Number(src.breakPosition));
  const breakPosition = (Number.isFinite(bp) && bp >= 1)
    ? Math.min(bp, periodCount - 1)
    : Math.min(3, periodCount - 1);
  return { periodCount, times, breakPosition, rows };
}
function loadTimetable() {
  return normalizeTimetable(loadJsonWithBackup(TIMETABLE_FILE));
}
app.get('/api/timetable', requirePrincipal, (req, res) => {
  res.json({ timetable: loadTimetable() });
});
app.put('/api/timetable', requirePrincipal, (req, res) => {
  const sent = req.body && (req.body.timetable || req.body);
  if (!sent || typeof sent !== 'object' || Array.isArray(sent))
    return res.status(400).json({ error: 'Time Table data is not valid.' });
  const timetable = normalizeTimetable(sent);
  try {
    saveJsonAtomic(TIMETABLE_FILE, timetable);
  } catch (e) {
    return res.status(500).json({ error: 'Time Table could not be saved. Please try again.' });
  }
  res.json({ ok: true, timetable });
});

// ---- Certificates (Principal only, Services page) ----
// Student Character Certificate and Teacher Experience Certificate.
// Issuing Authority (Principal) of CNIC one dafa save ho jaye to every
// certificate on automatically aata is -- this CNIC only Principal login to
// milta is, staff to endpoint 403 is. Serial every type and every year
// alag chalta is (Character MPS-CC-001-26, Experience MPS-EC-001-26);
// Preview dekhne from serial zaya not hota, only Issue & Print on
// serial pakka assign hokar record saved hota is so that Reprint
// wohi serial of with ho can. All DATA_DIR/certificates.json in
// atomic save + .bak backup of with, restart/redeploy safe.
const CERTIFICATES_FILE = path.join(DATA_DIR, 'certificates.json');
const CERT_TYPES = ['character', 'experience'];
function certFormatCnic(v) {
  const d = String(v || '').replace(/[^0-9]/g, '');
  if (d.length !== 13) return '';
  return d.slice(0, 5) + '-' + d.slice(5, 12) + '-' + d.slice(12);
}
function loadCertificates() {
  const data = loadJsonWithBackup(CERTIFICATES_FILE);
  const out = { issuingCnic: '', counters: { character: {}, experience: {} }, issued: [] };
  if (!data || typeof data !== 'object') return out;
  out.issuingCnic = certFormatCnic(data.issuingCnic);
  CERT_TYPES.forEach(t => {
    const c = data.counters && data.counters[t];
    if (c && typeof c === 'object') {
      Object.keys(c).forEach(y => {
        const n = Math.floor(Number(c[y]));
        if (/^\d{4}$/.test(y) && Number.isFinite(n) && n > 0) out.counters[t][y] = n;
      });
    }
  });
  if (Array.isArray(data.issued)) {
    out.issued = data.issued.filter(r => r && typeof r === 'object' && CERT_TYPES.includes(r.type) && r.serial);
  }
  return out;
}
function certSerial(type, year, num) {
  return 'MPS-' + (type === 'character' ? 'CC' : 'EC') + '-'
    + String(num).padStart(3, '0') + '-' + String(year).slice(2);
}
function certCleanFields(type, f) {
  const s = (v, max) => String(v == null ? '' : v).trim().slice(0, max || 120);
  if (type === 'character') {
    return {
      studentName: s(f.studentName, 80), fatherName: s(f.fatherName, 80),
      registrationNo: s(f.registrationNo, 40), class: s(f.class, 30),
      gender: f.gender === 'Girl' ? 'Girl' : 'Boy',
      conduct: ['Good', 'Very Good', 'Excellent'].includes(f.conduct) ? f.conduct : 'Very Good',
      fromMonth: /^\d{4}-\d{2}$/.test(f.fromMonth || '') ? f.fromMonth : '',
      toMonth: /^\d{4}-\d{2}$/.test(f.toMonth || '') ? f.toMonth : '',
      purpose: s(f.purpose, 160)
    };
  }
  return {
    teacherName: s(f.teacherName, 80),
    cnic: certFormatCnic(f.cnic),
    designation: f.designation === 'Head Teacher' ? 'Head Teacher' : 'Teacher',
    fromDate: /^\d{4}-\d{2}-\d{2}$/.test(f.fromDate || '') ? f.fromDate : '',
    toDate: /^\d{4}-\d{2}-\d{2}$/.test(f.toDate || '') ? f.toDate : '',
    tillDate: !!f.tillDate,
    gender: f.gender === 'Female' ? 'Female' : 'Male',
    performance: ['Good', 'Very Good', 'Excellent'].includes(f.performance) ? f.performance : 'Very Good'
  };
}
app.get('/api/certificates', requirePrincipal, (req, res) => {
  const data = loadCertificates();
  res.json({ issuingCnic: data.issuingCnic, counters: data.counters, issued: data.issued });
});
app.put('/api/certificates/issuing-cnic', requirePrincipal, (req, res) => {
  const raw = String((req.body && req.body.cnic) || '').trim();
  const digits = raw.replace(/[^0-9]/g, '');
  if (raw && digits.length !== 13)
    return res.status(400).json({ error: 'Issuing Authority CNIC is not complete. Please write the full 13-digit CNIC, or leave it empty.' });
  const data = loadCertificates();
  data.issuingCnic = digits ? certFormatCnic(digits) : '';
  try {
    saveJsonAtomic(CERTIFICATES_FILE, data);
  } catch (e) {
    return res.status(500).json({ error: 'CNIC could not be saved. Please try again.' });
  }
  res.json({ ok: true, issuingCnic: data.issuingCnic });
});
app.post('/api/certificates/issue', requirePrincipal, (req, res) => {
  const type = String((req.body && req.body.type) || '').trim();
  if (!CERT_TYPES.includes(type))
    return res.status(400).json({ error: 'Please select Character Certificate or Experience Certificate.' });
  const date = /^\d{4}-\d{2}-\d{2}$/.test((req.body && req.body.date) || '')
    ? req.body.date : new Date().toISOString().slice(0, 10);
  const rawFields = (req.body && req.body.fields && typeof req.body.fields === 'object') ? req.body.fields : {};
  const fields = certCleanFields(type, rawFields);
  const missing = [];
  if (type === 'character') {
    if (!fields.studentName) missing.push('Student Name');
    if (!fields.fatherName) missing.push('Father Name');
    if (!fields.class) missing.push('Class');
  } else {
    if (!fields.teacherName) missing.push('Teacher Name');
    if (!fields.fromDate) missing.push('From Date');
    if (!fields.tillDate && !fields.toDate) missing.push('To Date');
    const cnicDigits = String(rawFields.cnic || '').replace(/[^0-9]/g, '');
    if (cnicDigits && cnicDigits.length !== 13)
      return res.status(400).json({ error: 'Teacher CNIC is not complete. Please write the full 13-digit CNIC, or leave it empty.' });
    if (fields.fromDate && fields.toDate && !fields.tillDate && fields.toDate < fields.fromDate)
      return res.status(400).json({ error: 'To Date is before From Date. Please check the dates.' });
  }
  if (missing.length)
    return res.status(400).json({ error: 'Please fill: ' + missing.join(', ') + '.' });
  const data = loadCertificates();
  const year = date.slice(0, 4);
  const num = (data.counters[type][year] || 0) + 1;
  data.counters[type][year] = num;
  const record = {
    id: 'cert-' + Date.now().toString(36) + '-' + num,
    type, serial: certSerial(type, year, num), date,
    fields, issuingCnic: data.issuingCnic,
    issuedAt: new Date().toISOString()
  };
  data.issued.push(record);
  try {
    saveJsonAtomic(CERTIFICATES_FILE, data);
  } catch (e) {
    return res.status(500).json({ error: 'Certificate could not be issued. Please try again.' });
  }
  res.json({ ok: true, record, counters: data.counters });
});

// ---- Issued Documents / Verification Register (Principal only) ----
// Only Certificates (Character, Experience, School Leaving) and Letter
// Pad of issued copy system in save rehti is so that tomorrow any verify
// karwaye to know know document really school ne issue kiya was.
// ID Cards, Admission Form, Attendance Register, Result Sheet and
// Time Table of copy save NAHI hoti. Letter copies and letter serial
// counter DATA_DIR/issued-documents.json in atomic save + .bak of
// with saved are; Character/Experience purane certificates.json from
// and Leaving Certificate student record (data.json) from register in
// automatically aa jate are, duplicate not bante. Record delete of any
// endpoint not is -- verification record mitna not needed.
const ISSUED_DOCUMENTS_FILE = path.join(DATA_DIR, 'issued-documents.json');
function loadIssuedDocuments() {
  const data = loadJsonWithBackup(ISSUED_DOCUMENTS_FILE);
  const out = { letterCounters: {}, letters: [] };
  if (!data || typeof data !== 'object') return out;
  if (data.letterCounters && typeof data.letterCounters === 'object') {
    Object.keys(data.letterCounters).forEach(y => {
      const n = Math.floor(Number(data.letterCounters[y]));
      if (/^\d{4}$/.test(y) && Number.isFinite(n) && n > 0) out.letterCounters[y] = n;
    });
  }
  if (Array.isArray(data.letters)) {
    out.letters = data.letters.filter(r => r && typeof r === 'object' && r.refNo && r.body);
  }
  return out;
}
function letterSerial(year, num) {
  return 'MPS-L-' + String(num).padStart(3, '0') + '-' + String(year).slice(2);
}
// Letter Issue & Print: first copy save, then client print kholta is.
// Save fail ho to error jata is and print not khulta, so that baghair
// record of letter issue na ho. Ref No empty ho to MPS-L-001-26
// tarteeb from year wise automatically banta is; Principal automatically Ref likhay to
// wohi rehta is and copy usi Ref from save hoti is.
app.post('/api/issued-documents/letter', requirePrincipal, (req, res) => {
  const body = req.body || {};
  const letterBody = String(body.body || '').trim().slice(0, 20000);
  if (!letterBody)
    return res.status(400).json({ error: 'Please write the letter first.' });
  const date = /^\d{4}-\d{2}-\d{2}$/.test(body.date || '')
    ? body.date : new Date().toISOString().slice(0, 10);
  const data = loadIssuedDocuments();
  let refNo = String(body.refNo || '').trim().slice(0, 60);
  if (!refNo) {
    const year = date.slice(0, 4);
    let num = (data.letterCounters[year] || 0) + 1;
    const used = new Set(data.letters.map(r => String(r.refNo).trim().toUpperCase()));
    while (used.has(letterSerial(year, num).toUpperCase())) num += 1;
    data.letterCounters[year] = num;
    refNo = letterSerial(year, num);
  }
  const record = {
    id: 'letter-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    type: 'letter',
    refNo,
    date,
    to: String(body.to || '').trim().slice(0, 300),
    subject: String(body.subject || '').trim().slice(0, 300),
    body: letterBody,
    issuedAt: new Date().toISOString()
  };
  data.letters.push(record);
  try {
    saveJsonAtomic(ISSUED_DOCUMENTS_FILE, data);
  } catch (e) {
    return res.status(500).json({ error: 'Letter copy was not saved. Try again.' });
  }
  res.json({ ok: true, record });
});
// Register list: teeno sources found kar new first. CNIC/B-Form list
// of aham tafseel in not jata; poori copy only Principal to milti
// is (this endpoint hi Principal-only is) so that Copy View/Reprint
// bilkul waisa ho jaisa issue hua was.
app.get('/api/issued-documents', requirePrincipal, (req, res) => {
  const records = [];
  const seen = new Set();
  const push = (rec) => {
    const key = rec.type + '|' + String(rec.serial || '').toUpperCase() + '|' + rec.id;
    if (seen.has(key)) return;
    seen.add(key);
    records.push(rec);
  };
  loadIssuedDocuments().letters.forEach(r => {
    push({
      id: r.id, type: 'letter', serial: r.refNo, date: r.date || '',
      issuedAt: r.issuedAt || '', name: '', subject: r.subject || '',
      to: r.to || '', registrationNo: '',
      copy: { refNo: r.refNo, date: r.date || '', to: r.to || '', subject: r.subject || '', body: r.body || '' }
    });
  });
  loadCertificates().issued.forEach(r => {
    const f = r.fields || {};
    push({
      id: r.id, type: r.type, serial: r.serial, date: r.date || '',
      issuedAt: r.issuedAt || '',
      name: r.type === 'character' ? (f.studentName || '') : (f.teacherName || ''),
      subject: '', to: '',
      registrationNo: r.type === 'character' ? (f.registrationNo || '') : '',
      class: r.type === 'character' ? (f.class || '') : '',
      fatherName: r.type === 'character' ? (f.fatherName || '') : '',
      designation: r.type === 'experience' ? (f.designation || 'Teacher') : '',
      copy: { fields: f, issuingCnic: r.issuingCnic || '' }
    });
  });
  const main = loadData();
  (main.students || []).forEach(s => {
    if (!s.leavingCertificate || !s.leavingCertificate.certNo) return;
    const cert = normalizeLeavingCertificate(s.leavingCertificate);
    push({
      id: 'leaving-' + s.id, type: 'leaving', serial: cert.certNo,
      date: cert.date || '', issuedAt: cert.issuedAt || cert.date || '',
      name: s.name || '', subject: '', to: '',
      registrationNo: s.registrationNo || '',
      class: cert.classLeaving || s.class || '',
      fatherName: s.fatherName || '', designation: '',
      copy: {
        student: {
          id: s.id, name: s.name || '', fatherName: s.fatherName || '',
          dateOfBirth: s.dateOfBirth || '', bFormNo: s.bFormNo || '',
          registrationNo: s.registrationNo || '',
          admissionDate: s.admissionDate || '', class: s.class || ''
        },
        certificate: cert
      }
    });
  });
  records.sort((a, b) => String(b.issuedAt || b.date || '').localeCompare(String(a.issuedAt || a.date || '')));
  res.json({ records });
});


// ---- Stock Register (Principal only, Services page) ----
// School of all products price of with, Furniture room wise record
// including, DATA_DIR/stock-register.json in atomic save + .bak backup
// of with saved are -- restart/redeploy on data not urta.
// Product check list (Furniture/Chair/Science Lab waghera) app in
// isi data from banti is. Stock Aaya/Gaya of every tabdeeli product of
// history in date/count/reason of with save rehti is.
const STOCK_REGISTER_FILE = path.join(DATA_DIR, 'stock-register.json');
const STOCK_CATEGORIES = ['Furniture', 'Electrical & CCTV', 'Science Lab', 'Sports', 'Stationery', 'Books', 'Electronics', 'Other'];
const STOCK_CONDITIONS = ['New', 'Good', 'Working', 'Repair Chahiye', 'Kharab'];
function stockCleanText(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 120); }
function stockCleanDate(v) {
  const s = String(v || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return '';
  const d = new Date(s + 'T00:00:00Z');
  return (!isNaN(d) && d.toISOString().slice(0, 10) === s) ? s : '';
}
function stockCleanHistory(list) {
  if (!Array.isArray(list)) return [];
  return list.filter(h => h && typeof h === 'object').slice(-200).map(h => ({
    id: stockCleanText(h.id, 80) || ('hist-' + Math.random().toString(36).slice(2, 10)),
    type: ['in', 'out', 'add', 'update'].includes(h.type) ? h.type : 'update',
    qty: Math.max(0, Math.floor(Number(h.qty) || 0)),
    balance: Math.max(0, Math.floor(Number(h.balance) || 0)),
    note: stockCleanText(h.note, 300),
    date: stockCleanDate(h.date),
    at: stockCleanText(h.at, 40)
  }));
}
function stockCleanProduct(p) {
  if (!p || typeof p !== 'object') return null;
  const name = stockCleanText(p.name, 120);
  if (!name) return null;
  const quantity = Math.floor(Number(p.quantity));
  const price = Math.round(Number(p.price) * 100) / 100;
  return {
    id: stockCleanText(p.id, 80) || ('stock-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    name,
    category: STOCK_CATEGORIES.includes(p.category) ? p.category : 'Other',
    quantity: Number.isFinite(quantity) && quantity > 0 ? Math.min(quantity, 1000000) : 0,
    price: Number.isFinite(price) && price > 0 ? Math.min(price, 1000000000) : 0,
    room: stockCleanText(p.room, 80),
    condition: STOCK_CONDITIONS.includes(p.condition) ? p.condition : 'Good',
    purchaseDate: stockCleanDate(p.purchaseDate),
    supplier: stockCleanText(p.supplier, 160),
    billNo: stockCleanText(p.billNo, 80),
    remarks: stockCleanText(p.remarks, 400),
    history: stockCleanHistory(p.history),
    createdAt: stockCleanText(p.createdAt, 40),
    updatedAt: stockCleanText(p.updatedAt, 40)
  };
}
function loadStockRegister() {
  const data = loadJsonWithBackup(STOCK_REGISTER_FILE);
  const list = data && Array.isArray(data.products) ? data.products : [];
  return {
    products: list.map(stockCleanProduct).filter(Boolean),
    scienceLabSeeded: !!(data && data.scienceLabSeeded)
  };
}
function saveStockRegister(data) {
  saveJsonAtomic(STOCK_REGISTER_FILE, {
    products: data.products,
    scienceLabSeeded: !!data.scienceLabSeeded
  });
}
// Form validation: name required, quantity 0 ya more poora number,
// price 0 ya more (free/donation on 0 ho can is).
function stockValidateProduct(body) {
  const name = stockCleanText(body && body.name, 120);
  if (!name) return { error: 'Please write the Product Name.' };
  const category = String((body && body.category) || '').trim();
  if (!STOCK_CATEGORIES.includes(category))
    return { error: 'Please select a valid Category.' };
  const quantityRaw = body && body.quantity;
  const quantity = Number(quantityRaw);
  if (quantityRaw === '' || quantityRaw == null || !Number.isFinite(quantity)
      || Math.floor(quantity) !== quantity || quantity < 0 || quantity > 1000000)
    return { error: 'Quantity is not correct. Please write quantity 0 or more in whole numbers.' };
  const priceRaw = body && body.price;
  const price = Number(priceRaw);
  if (priceRaw === '' || priceRaw == null || !Number.isFinite(price) || price < 0 || price > 1000000000)
    return { error: 'Price is not correct. Please write price per piece in Rs. (0 for free/donation).' };
  const condition = String((body && body.condition) || 'Good').trim();
  if (!STOCK_CONDITIONS.includes(condition))
    return { error: 'Please select a valid Condition.' };
  const purchaseDateRaw = String((body && body.purchaseDate) || '').trim();
  if (purchaseDateRaw && !stockCleanDate(purchaseDateRaw))
    return { error: 'Purchase Date is not correct.' };
  return {
    product: {
      name, category, quantity,
      price: Math.round(price * 100) / 100,
      room: stockCleanText(body && body.room, 80),
      condition,
      purchaseDate: stockCleanDate(purchaseDateRaw),
      supplier: stockCleanText(body && body.supplier, 160),
      billNo: stockCleanText(body && body.billNo, 80),
      remarks: stockCleanText(body && body.remarks, 400)
    }
  };
}
function stockHistoryEntry(type, qty, balance, note, date) {
  return {
    id: 'hist-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    type, qty, balance,
    note: stockCleanText(note, 300),
    date: stockCleanDate(date) || new Date().toISOString().slice(0, 10),
    at: new Date().toISOString()
  };
}
// ---- Science Lab items seed (Principal OK, 2026-12-28) ----
// School of Science Lab of items bill (Usman and Company) from one dafa
// Stock Register in add hote are: Physics 10, Chemistry 15,
// Biology 7 -- total 32 items, quantity/rate bilkul bill ones,
// total value Rs. 23,640 (discount kahin not likha jata).
// scienceLabSeeded flag file in save rehta is, therefore again
// deploy/restart on items duplicate not hote and Principal any
// item delete kar de to that back also not aata. First from mojood
// stock kabhi not mitta; name from milta julta item first from ho to
// that again add not hota (old one waisa hi rehta is).
const SCIENCE_LAB_SEED = [
  // Physics Lab (10)
  ['Physics', 'Ammeter dual range (0.06a & 0.3a) Analogue Same China', 1, 485],
  ['Physics', 'Compass needle 45 mm Medium Size', 1, 145],
  ['Physics', 'Concave Mirror 75 MM Dia Fine', 1, 280],
  ['Physics', 'Convex Mirror 75 MM Dia Fine', 1, 280],
  ['Physics', 'Convex Lens Fine Imported', 1, 220],
  ['Physics', 'Concave Lenses Fine Imported', 1, 220],
  ['Physics', 'Glass Prism 2" Triangle Shape Local Fine', 1, 430],
  ['Physics', 'Meter Rod Half wooden Ply Thick 20"', 1, 70],
  ['Physics', 'Rectangular Glass Slab 2" x 3" 1/2" Thick', 1, 80],
  ['Physics', 'Screw Gauge 0-25 MM (Lc 0.01mm) China Rust Free', 1, 1370],
  // Chemistry Lab (15, Stirrer including)
  ['Chemistry', 'Beaker 100 ML Graduated Borosilicate Thick Glass Pyrex', 2, 150],
  ['Chemistry', 'Beaker 250 ML Graduated Borosilicate Thick Glass Pyrex', 1, 230],
  ['Chemistry', 'Conical flask 100 ML Graduated Borosilicate Thick Glass China', 1, 425],
  ['Chemistry', 'Test tube 16 x 150 mm Thick Glass China', 10, 25],
  ['Chemistry', 'Dropper Plastic Graduated', 5, 10],
  ['Chemistry', 'Funnels (60 MM Dia) Glass China', 1, 190],
  ['Chemistry', 'Test tube racks for 12 tubes Stainless Steel 18MM', 1, 245],
  ['Chemistry', 'Test tube holders with wooden handle', 1, 60],
  ['Chemistry', 'Wash bottle plastic 500 ml Graduated with nozzle', 1, 165],
  ['Chemistry', 'Spirit lamp 150ml glass China', 1, 245],
  ['Chemistry', 'Litmus Paper Blue China', 1, 120],
  ['Chemistry', 'Litmus Paper Red China', 1, 120],
  ['Chemistry', 'Safety goggles Transparent Rubber Complete Eye Cover', 1, 370],
  ['Chemistry', 'Spatula Chromed 8" Regular', 1, 70],
  ['Chemistry', 'Stirrer Glass 8" Long', 1, 50],
  // Biology Lab (7)
  ['Biology', 'Microscope In Plastic Brief Case Model L101 675x magnification China', 1, 12800],
  ['Biology', 'Prepared Slides Set of 20 Different', 20, 140],
  ['Biology', 'Microscope Slides Plain Empty Slides Pack of 72 Pcs China', 1, 390],
  ['Biology', 'Microscope cover slips 18 x 18 MM China', 1, 145],
  ['Biology', 'Dissection Box Rust Free Tools Medium Size 17 Pcs', 1, 640],
  ['Biology', 'Magnifying glasses with handle 75 MM Dia China', 1, 195],
  ['Biology', 'Petri dish plastic 4" Dia', 5, 40]
];
function ensureScienceLabStockSeed() {
  const data = loadStockRegister();
  if (data.scienceLabSeeded) return;
  const normName = s => String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
  const existingNames = new Set(data.products.map(p => normName(p.name)));
  const existingIds = new Set(data.products.map(p => p.id));
  const now = new Date().toISOString();
  SCIENCE_LAB_SEED.forEach((item, i) => {
    const group = item[0], name = item[1], quantity = item[2], price = item[3];
    const id = 'stock-science-lab-' + String(i + 1).padStart(2, '0');
    if (existingNames.has(normName(name)) || existingIds.has(id)) return;
    data.products.push({
      id, name,
      category: 'Science Lab',
      quantity, price,
      room: 'Science Lab',
      condition: 'Good',
      purchaseDate: '',
      supplier: 'Usman and Company',
      billNo: '',
      remarks: group + ' Lab',
      history: [stockHistoryEntry('add', quantity, quantity,
        'Science Lab item stock in add kiya (bill from)', '')],
      createdAt: now, updatedAt: now
    });
    existingNames.add(normName(name));
    existingIds.add(id);
  });
  data.scienceLabSeeded = true;
  saveStockRegister(data);
}
try { ensureScienceLabStockSeed(); }
catch (e) { console.error('Science Lab stock seed failed:', e && e.message); }

app.get('/api/stock-register', requirePrincipal, (req, res) => {
  res.json({ products: loadStockRegister().products });
});
app.post('/api/stock-register/products', requirePrincipal, (req, res) => {
  const checked = stockValidateProduct(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const data = loadStockRegister();
  const now = new Date().toISOString();
  const product = Object.assign({}, checked.product, {
    id: 'stock-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8),
    history: [stockHistoryEntry('add', checked.product.quantity, checked.product.quantity,
      'Product stock in add kiya', checked.product.purchaseDate)],
    createdAt: now, updatedAt: now
  });
  data.products.push(product);
  try { saveStockRegister(data); }
  catch (e) { return res.status(500).json({ error: 'Product could not be saved. Please try again.' }); }
  res.json({ ok: true, product, products: data.products });
});
app.put('/api/stock-register/products/:id', requirePrincipal, (req, res) => {
  const checked = stockValidateProduct(req.body || {});
  if (checked.error) return res.status(400).json({ error: checked.error });
  const data = loadStockRegister();
  const idx = data.products.findIndex(p => p.id === String(req.params.id || ''));
  if (idx < 0) return res.status(404).json({ error: 'Product not found. Please refresh the Stock Register.' });
  const old = data.products[idx];
  const product = Object.assign({}, old, checked.product, { updatedAt: new Date().toISOString() });
  if (checked.product.quantity !== old.quantity) {
    product.history = (old.history || []).concat([stockHistoryEntry('update',
      Math.abs(checked.product.quantity - old.quantity), checked.product.quantity,
      'Quantity update: ' + old.quantity + ' from ' + checked.product.quantity, '')]).slice(-200);
  }
  data.products[idx] = product;
  try { saveStockRegister(data); }
  catch (e) { return res.status(500).json({ error: 'Product could not be saved. Please try again.' }); }
  res.json({ ok: true, product, products: data.products });
});
app.delete('/api/stock-register/products/:id', requirePrincipal, (req, res) => {
  const data = loadStockRegister();
  const next = data.products.filter(p => p.id !== String(req.params.id || ''));
  if (next.length === data.products.length)
    return res.status(404).json({ error: 'Product not found. Please refresh the Stock Register.' });
  data.products = next;
  try { saveStockRegister(data); }
  catch (e) { return res.status(500).json({ error: 'Product could not be deleted. Please try again.' }); }
  res.json({ ok: true, products: data.products });
});
// Stock Aaya/Gaya: count + reason of with, quantity automatically barhay/ghatay,
// zero from below kabhi na jaye, history in every tabdeeli saved.
app.post('/api/stock-register/products/:id/move', requirePrincipal, (req, res) => {
  const body = req.body || {};
  const direction = String(body.direction || '').trim();
  if (direction !== 'in' && direction !== 'out')
    return res.status(400).json({ error: 'Please select Stock In or Stock Out.' });
  const qty = Number(body.qty);
  if (!Number.isFinite(qty) || Math.floor(qty) !== qty || qty <= 0 || qty > 1000000)
    return res.status(400).json({ error: 'Quantity is not correct. Please write quantity more than 0 in whole numbers.' });
  const dateRaw = String(body.date || '').trim();
  if (dateRaw && !stockCleanDate(dateRaw))
    return res.status(400).json({ error: 'Date is not correct.' });
  const data = loadStockRegister();
  const idx = data.products.findIndex(p => p.id === String(req.params.id || ''));
  if (idx < 0) return res.status(404).json({ error: 'Product not found. Please refresh the Stock Register.' });
  const product = data.products[idx];
  if (direction === 'out' && qty > product.quantity)
    return res.status(400).json({ error: 'Low stock. "' + product.name + '" quantity is only ' + product.quantity + '. Stock Out cannot be more.' });
  product.quantity = direction === 'in' ? product.quantity + qty : product.quantity - qty;
  product.history = (product.history || []).concat([
    stockHistoryEntry(direction, qty, product.quantity, body.note, dateRaw)
  ]).slice(-200);
  product.updatedAt = new Date().toISOString();
  try { saveStockRegister(data); }
  catch (e) { return res.status(500).json({ error: 'Stock could not be saved. Please try again.' }); }
  res.json({ ok: true, product, products: data.products });
});

app.put('/api/staff-profiles', requirePrincipal, (req, res) => {
  const list = req.body && req.body.profiles;
  if (!Array.isArray(list) || !list.length || list.length > 60) return res.status(400).json({ error: 'Staff list is not valid.' });
  const groups = ['Principal', 'Male Teachers', 'Female Teachers', 'Support Staff'];
  const clean = list.map(p => ({
    name: String((p && p.name) || '').trim().slice(0, 80),
    role: String((p && p.role) || '').trim().slice(0, 60),
    group: groups.includes(p && p.group) ? p.group : 'Support Staff',
    detail: String((p && p.detail) || '').trim().slice(0, 200),
    photo: /^\/uploads\/[a-z0-9-]+\.(jpg|png|webp)$/.test(String((p && p.photo) || '')) ? String(p.photo) : ''
  })).filter(p => p.name);
  if (!clean.length) return res.status(400).json({ error: 'Staff list is empty.' });
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(PROFILES_FILE, JSON.stringify(clean, null, 2));
  res.json({ ok: true, profiles: clean });
});


// ---- Documents (Services, Principal only) ----
// Student Photo, Father/Mother CNIC copy, B-Form copy saved as files in
// DATA_DIR/student-documents; metadata + younger children in documents.json.
// Full Data Backup ZIP includes these files with the records.
const DOCUMENTS_FILE = path.join(DATA_DIR, 'documents.json');
const DOCUMENTS_DIR = path.join(DATA_DIR, 'student-documents');
const DOC_TYPES = ['photo','fatherCnic','motherCnic','bform'];
function loadDocuments(){
  try{ const p=JSON.parse(fs.readFileSync(DOCUMENTS_FILE,'utf8')); if(p&&typeof p==='object'&&!Array.isArray(p)) return {docs:p.docs||{},children:Array.isArray(p.children)?p.children:[],pending:Array.isArray(p.pending)?p.pending:[],other:Array.isArray(p.other)?p.other:[]}; }catch(e){}
  try{ const p=JSON.parse(fs.readFileSync(DOCUMENTS_FILE+'.bak','utf8')); if(p&&typeof p==='object') return {docs:p.docs||{},children:Array.isArray(p.children)?p.children:[],pending:Array.isArray(p.pending)?p.pending:[],other:Array.isArray(p.other)?p.other:[]}; }catch(e){}
  return {docs:{},children:[],pending:[],other:[]};
}
function saveDocuments(d){ fs.mkdirSync(DATA_DIR,{recursive:true}); saveJsonAtomic(DOCUMENTS_FILE,d); }
function docAgeYears(dob){
  const b=new Date(String(dob||'')+'T00:00:00Z'); if(isNaN(b)) return null;
  const now=new Date(); let age=now.getUTCFullYear()-b.getUTCFullYear();
  const m=now.getUTCMonth()-b.getUTCMonth();
  if(m<0||(m===0&&now.getUTCDate()<b.getUTCDate())) age--;
  return age;
}
function docPublicMeta(m){ return m?{id:m.id,fileName:m.fileName,mime:m.mime,size:m.size,uploadedAt:m.uploadedAt}:null; }
app.get('/api/documents', requirePrincipal, (req,res)=>{
  const store=loadDocuments(); const data=loadData();
  const docs={};
  for(const [sid,types] of Object.entries(store.docs)){ docs[sid]={}; for(const t of DOC_TYPES) if(types&&types[t]) docs[sid][t]=docPublicMeta(types[t]); }
  const children=store.children.map(c=>{ const age=docAgeYears(c.dob); return {...c,ageYears:age,admissionReady:age!==null&&age>=4&&!c.admittedStudentId,playGroup:age===3&&!c.admittedStudentId}; });
  // One B-Form, many children: group students by father CNIC (else father name)
  const famKey=s=>{ const d=String(s.fatherCnic||'').replace(/\D/g,''); return d.length===13?'cnic:'+d:'name:'+String(s.fatherName||'').trim().toLowerCase(); };
  const families={};
  for(const s of data.students){ const k=famKey(s); (families[k]=families[k]||[]).push({id:s.id,name:s.name,fatherName:s.fatherName,class:s.class,registrationNo:s.registrationNo,hasBForm:Boolean(store.docs[s.id]&&store.docs[s.id].bform)}); }
  res.json({docs,children,pending:(store.pending||[]).map(docPublicMeta),other:(store.other||[]).map(m=>({...docPublicMeta(m),name:m.name||'',category:m.category||'Other Documents'})),families:Object.values(families).filter(f=>f.length>1||f[0].hasBForm)});
});
app.post('/api/documents/upload', requirePrincipal, (req,res)=>{
  const {studentId,type,fileName,mime,dataBase64}=req.body||{};
  if(!DOC_TYPES.includes(type)) return res.status(400).json({error:'Invalid document type.'});
  const data=loadData(); const student=data.students.find(s=>s.id===studentId);
  if(!student) return res.status(404).json({error:'Student not found.'});
  const allowed={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp','application/pdf':'.pdf'};
  if(!allowed[mime]) return res.status(400).json({error:'Only JPG, PNG, WebP image or PDF is allowed.'});
  const buf=Buffer.from(String(dataBase64||''),'base64');
  if(!buf.length) return res.status(400).json({error:'File is empty.'});
  if(buf.length>8*1024*1024) return res.status(400).json({error:'File is too large. Maximum 8 MB.'});
  const store=loadDocuments(); store.docs[studentId]=store.docs[studentId]||{};
  const old=store.docs[studentId][type];
  const id=crypto.randomUUID(); const stored=id+allowed[mime];
  fs.mkdirSync(DOCUMENTS_DIR,{recursive:true});
  fs.writeFileSync(path.join(DOCUMENTS_DIR,stored),buf);
  store.docs[studentId][type]={id,stored,fileName:String(fileName||type+allowed[mime]).slice(0,120),mime,size:buf.length,uploadedAt:new Date().toISOString()};
  saveDocuments(store);
  if(old&&old.stored&&old.stored!==stored){
    const stillUsed=Object.values(store.docs).some(types=>Object.values(types||{}).some(m=>m&&m.stored===old.stored))||(store.pending||[]).some(m=>m&&m.stored===old.stored)||(store.other||[]).some(m=>m&&m.stored===old.stored);
    if(!stillUsed) try{fs.unlinkSync(path.join(DOCUMENTS_DIR,old.stored));}catch(e){}
  }
  res.status(201).json({ok:true,doc:docPublicMeta(store.docs[studentId][type])});
});
app.get('/api/documents/file/:docId', requirePrincipal, (req,res)=>{
  const store=loadDocuments(); let found=null;
  for(const types of Object.values(store.docs)) for(const m of Object.values(types||{})) if(m&&m.id===req.params.docId) found=m;
  if(!found) found=(store.pending||[]).find(m=>m&&m.id===req.params.docId)||null;
  if(!found) found=(store.other||[]).find(m=>m&&m.id===req.params.docId)||null;
  if(!found) return res.status(404).json({error:'Document not found.'});
  const file=path.join(DOCUMENTS_DIR,path.basename(found.stored||''));
  if(!fs.existsSync(file)) return res.status(404).json({error:'Document file is missing.'});
  res.setHeader('Content-Type',found.mime||'application/octet-stream');
  res.setHeader('Content-Disposition',(req.query.download?'attachment':'inline')+'; filename="'+String(found.fileName||'document').replace(/"/g,'')+'"');
  res.setHeader('Cache-Control','no-store');
  fs.createReadStream(file).pipe(res);
});
app.post('/api/documents/pending/upload', requirePrincipal, (req,res)=>{
  const {fileName,mime,dataBase64}=req.body||{};
  const allowed={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp','application/pdf':'.pdf'};
  if(!allowed[mime]) return res.status(400).json({error:'Only JPG, PNG, WebP image or PDF is allowed.'});
  const buf=Buffer.from(String(dataBase64||''),'base64');
  if(!buf.length) return res.status(400).json({error:'File is empty.'});
  if(buf.length>8*1024*1024) return res.status(400).json({error:'File is too large. Maximum 8 MB.'});
  const store=loadDocuments(); store.pending=store.pending||[];
  const id=crypto.randomUUID(); const stored=id+allowed[mime];
  fs.mkdirSync(DOCUMENTS_DIR,{recursive:true});
  fs.writeFileSync(path.join(DOCUMENTS_DIR,stored),buf);
  const meta={id,stored,fileName:String(fileName||'document'+allowed[mime]).slice(0,120),mime,size:buf.length,uploadedAt:new Date().toISOString()};
  store.pending.push(meta); saveDocuments(store);
  res.status(201).json({ok:true,doc:docPublicMeta(meta),pendingCount:store.pending.length});
});
app.post('/api/documents/pending/:id/assign', requirePrincipal, (req,res)=>{
  const {studentId,type}=req.body||{};
  if(!DOC_TYPES.includes(type)) return res.status(400).json({error:'Select document type.'});
  const data=loadData(); const student=data.students.find(s=>s.id===studentId);
  if(!student) return res.status(404).json({error:'Select a student.'});
  const store=loadDocuments(); store.pending=store.pending||[];
  const idx=store.pending.findIndex(m=>m&&m.id===req.params.id);
  if(idx<0) return res.status(404).json({error:'Pending file not found.'});
  const meta=store.pending[idx];
  store.docs[studentId]=store.docs[studentId]||{};
  const old=store.docs[studentId][type];
  store.docs[studentId][type]={...meta};
  store.pending.splice(idx,1); saveDocuments(store);
  if(old&&old.stored&&old.stored!==meta.stored){
    const stillUsed=Object.values(store.docs).some(types=>Object.values(types||{}).some(m=>m&&m.stored===old.stored))||store.pending.some(m=>m&&m.stored===old.stored)||(store.other||[]).some(m=>m&&m.stored===old.stored);
    if(!stillUsed) try{fs.unlinkSync(path.join(DOCUMENTS_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,pendingCount:store.pending.length});
});
app.delete('/api/documents/pending/:id', requirePrincipal, (req,res)=>{
  const store=loadDocuments(); store.pending=store.pending||[];
  const idx=store.pending.findIndex(m=>m&&m.id===req.params.id);
  if(idx>=0){ const old=store.pending[idx]; store.pending.splice(idx,1); saveDocuments(store);
    const stillUsed=Object.values(store.docs).some(types=>Object.values(types||{}).some(m=>m&&m.stored===old.stored))||store.pending.some(m=>m&&m.stored===old.stored)||(store.other||[]).some(m=>m&&m.stored===old.stored);
    if(!stillUsed&&old.stored) try{fs.unlinkSync(path.join(DOCUMENTS_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,pendingCount:store.pending.length});
});
app.post('/api/documents/pending/:id/other', requirePrincipal, (req,res)=>{
  const name=String((req.body||{}).name||'').trim().slice(0,120);
  const category=String((req.body||{}).category||'Other Documents').trim().slice(0,80)||'Other Documents';
  if(!name) return res.status(400).json({error:'Write a name for this document.'});
  const store=loadDocuments(); store.pending=store.pending||[]; store.other=store.other||[];
  const idx=store.pending.findIndex(m=>m&&m.id===req.params.id);
  if(idx<0) return res.status(404).json({error:'Pending file not found.'});
  const meta={...store.pending[idx],name,category};
  store.pending.splice(idx,1); store.other.unshift(meta); saveDocuments(store);
  res.json({ok:true,pendingCount:store.pending.length,otherCount:store.other.length});
});
app.delete('/api/documents/other/:id', requirePrincipal, (req,res)=>{
  const store=loadDocuments(); store.other=store.other||[];
  const idx=store.other.findIndex(m=>m&&m.id===req.params.id);
  if(idx>=0){ const old=store.other[idx]; store.other.splice(idx,1); saveDocuments(store);
    const stillUsed=Object.values(store.docs).some(types=>Object.values(types||{}).some(m=>m&&m.stored===old.stored))||(store.pending||[]).some(m=>m&&m.stored===old.stored)||store.other.some(m=>m&&m.stored===old.stored);
    if(!stillUsed&&old.stored) try{fs.unlinkSync(path.join(DOCUMENTS_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,otherCount:store.other.length});
});
app.delete('/api/documents/:studentId/:type', requirePrincipal, (req,res)=>{
  if(!DOC_TYPES.includes(req.params.type)) return res.status(400).json({error:'Invalid document type.'});
  const store=loadDocuments(); const old=store.docs[req.params.studentId]&&store.docs[req.params.studentId][req.params.type];
  if(old){ delete store.docs[req.params.studentId][req.params.type]; saveDocuments(store);
    const stillUsed=Object.values(store.docs).some(types=>Object.values(types||{}).some(m=>m&&m.stored===old.stored))||(store.pending||[]).some(m=>m&&m.stored===old.stored)||(store.other||[]).some(m=>m&&m.stored===old.stored);
    if(!stillUsed&&old.stored) try{fs.unlinkSync(path.join(DOCUMENTS_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true});
});

app.post('/api/documents/children', requirePrincipal, (req,res)=>{
  const b=req.body||{}; const name=String(b.name||'').trim(); const dob=String(b.dob||'').trim();
  if(!name||!/^\d{4}-\d{2}-\d{2}$/.test(dob)) return res.status(400).json({error:'Child name and date of birth are required.'});
  const store=loadDocuments();
  const child={id:crypto.randomUUID(),name,dob,fatherName:String(b.fatherName||'').trim(),motherName:String(b.motherName||'').trim(),gender:(b.gender==='Male'||b.gender==='Female')?b.gender:'',whatsappNumber:String(b.whatsappNumber||'').trim(),fatherCnic:String(b.fatherCnic||'').trim(),motherCnic:String(b.motherCnic||'').trim(),bformStudentId:String(b.bformStudentId||'').trim(),admittedStudentId:'',createdAt:new Date().toISOString()};
  store.children.push(child); saveDocuments(store);
  const age=docAgeYears(dob);
  res.status(201).json({...child,ageYears:age,admissionReady:age!==null&&age>=4,playGroup:age===3});
});
app.delete('/api/documents/children/:id', requirePrincipal, (req,res)=>{
  const store=loadDocuments(); store.children=store.children.filter(c=>c.id!==req.params.id); saveDocuments(store); res.json({ok:true});
});
app.post('/api/documents/link-child', requirePrincipal, (req,res)=>{
  const {childId,studentId}=req.body||{}; const store=loadDocuments(); const data=loadData();
  const child=store.children.find(c=>c.id===childId); const student=data.students.find(s=>s.id===studentId);
  if(!child||!student) return res.status(404).json({error:'Child or student not found.'});
  child.admittedStudentId=studentId;
  // Link saved family documents to the new student (same file, no re-upload).
  const src=store.docs[child.bformStudentId]||{};
  store.docs[studentId]=store.docs[studentId]||{};
  for(const t of ['fatherCnic','motherCnic','bform']) if(src[t]&&!store.docs[studentId][t]) store.docs[studentId][t]={...src[t]};
  saveDocuments(store); res.json({ok:true});
});

// ---- Old Papers (Services, Principal only) ----
// Old exam papers (PDF/image) saved as files in DATA_DIR/old-papers;
// metadata (class, date) in old-papers.json — class wise only, no subject.
// AI adjust on the client reads file name / PDF text and sends class+date;
// unclear papers are saved in class "Others" for manual adjust.
// Full Data Backup ZIP includes these files with the records.
const PAPERS_FILE = path.join(DATA_DIR, 'old-papers.json');
const PAPERS_DIR = path.join(DATA_DIR, 'old-papers');
const PAPER_CLASSES = [...CLASSES, 'Others'];
function loadPapers(){
  const clean=d=>{ const papers=(d&&Array.isArray(d.papers))?d.papers:[]; papers.forEach(m=>{ if(m) delete m.subject; }); return {papers}; };
  try{ const p=JSON.parse(fs.readFileSync(PAPERS_FILE,'utf8')); if(p&&typeof p==='object'&&!Array.isArray(p)) return clean(p); }catch(e){}
  try{ const p=JSON.parse(fs.readFileSync(PAPERS_FILE+'.bak','utf8')); if(p&&typeof p==='object') return clean(p); }catch(e){}
  return {papers:[]};
}
function savePapers(d){ fs.mkdirSync(DATA_DIR,{recursive:true}); saveJsonAtomic(PAPERS_FILE,d); }
function paperCleanClass(v){ const c=String(v||'').trim(); return PAPER_CLASSES.includes(c)?c:'Others'; }
function paperCleanDate(v){ const d=String(v||'').trim(); return /^\d{4}(-\d{2}-\d{2})?$/.test(d)?d:''; }
function paperPublicMeta(m){ return m?{id:m.id,title:m.title||'',className:m.className||'Others',date:m.date||'',fileName:m.fileName,mime:m.mime,size:m.size,uploadedAt:m.uploadedAt}:null; }
app.get('/api/old-papers', requirePrincipal, (req,res)=>{
  const store=loadPapers();
  res.json({papers:store.papers.map(paperPublicMeta)});
});
app.post('/api/old-papers/upload', requirePrincipal, (req,res)=>{
  const {fileName,mime,dataBase64,className,date}=req.body||{};
  const allowed={'application/pdf':'.pdf','image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
  if(!allowed[mime]) return res.status(400).json({error:'Only PDF, JPG, PNG or WebP paper is allowed.'});
  const buf=Buffer.from(String(dataBase64||''),'base64');
  if(!buf.length) return res.status(400).json({error:'File is empty.'});
  if(buf.length>25*1024*1024) return res.status(400).json({error:'File is too large. Maximum 25 MB.'});
  const store=loadPapers();
  const id=crypto.randomUUID(); const stored=id+allowed[mime];
  fs.mkdirSync(PAPERS_DIR,{recursive:true});
  fs.writeFileSync(path.join(PAPERS_DIR,stored),buf);
  const cleanName=String(fileName||'paper'+allowed[mime]).slice(0,140);
  const meta={id,stored,title:cleanName.replace(/\.[^.]+$/,'').slice(0,120),className:paperCleanClass(className),date:paperCleanDate(date),fileName:cleanName,mime,size:buf.length,uploadedAt:new Date().toISOString()};
  store.papers.unshift(meta); savePapers(store);
  res.status(201).json({ok:true,paper:paperPublicMeta(meta),count:store.papers.length});
});
app.put('/api/old-papers/:id', requirePrincipal, (req,res)=>{
  const store=loadPapers();
  const meta=store.papers.find(m=>m&&m.id===req.params.id);
  if(!meta) return res.status(404).json({error:'Paper not found.'});
  const b=req.body||{};
  if(b.className!==undefined) meta.className=paperCleanClass(b.className);
  delete meta.subject;
  if(b.date!==undefined) meta.date=paperCleanDate(b.date);
  if(b.title!==undefined&&String(b.title).trim()) meta.title=String(b.title).trim().slice(0,120);
  savePapers(store);
  res.json({ok:true,paper:paperPublicMeta(meta)});
});
app.get('/api/old-papers/file/:id', requirePrincipal, (req,res)=>{
  const store=loadPapers();
  const found=store.papers.find(m=>m&&m.id===req.params.id)||null;
  if(!found) return res.status(404).json({error:'Paper not found.'});
  const file=path.join(PAPERS_DIR,path.basename(found.stored||''));
  if(!fs.existsSync(file)) return res.status(404).json({error:'Paper file is missing.'});
  res.setHeader('Content-Type',found.mime||'application/octet-stream');
  res.setHeader('Content-Disposition',(req.query.download?'attachment':'inline')+'; filename="'+String(found.fileName||'paper').replace(/"/g,'')+'"');
  res.setHeader('Cache-Control','no-store');
  fs.createReadStream(file).pipe(res);
});
app.delete('/api/old-papers/:id', requirePrincipal, (req,res)=>{
  const store=loadPapers();
  const idx=store.papers.findIndex(m=>m&&m.id===req.params.id);
  if(idx>=0){ const old=store.papers[idx]; store.papers.splice(idx,1); savePapers(store);
    if(old.stored) try{fs.unlinkSync(path.join(PAPERS_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,count:store.papers.length});
});


// ---- Notes (Services, Principal only) ----
// Class notes (PDF/image) saved as files in DATA_DIR/notes;
// metadata (class, date) in notes.json — class wise only.
// AI adjust on the client reads file name / PDF text and sends
// class+date; unclear notes are saved in class "Others" for
// manual adjust. Full Data Backup ZIP includes these files.
const NOTES_FILE = path.join(DATA_DIR, 'notes.json');
const NOTES_DIR = path.join(DATA_DIR, 'notes');
function loadNotes(){
  try{ const p=JSON.parse(fs.readFileSync(NOTES_FILE,'utf8')); if(p&&typeof p==='object'&&!Array.isArray(p)) return {notes:Array.isArray(p.notes)?p.notes:[]}; }catch(e){}
  try{ const p=JSON.parse(fs.readFileSync(NOTES_FILE+'.bak','utf8')); if(p&&typeof p==='object') return {notes:Array.isArray(p.notes)?p.notes:[]}; }catch(e){}
  return {notes:[]};
}
function saveNotes(d){ fs.mkdirSync(DATA_DIR,{recursive:true}); saveJsonAtomic(NOTES_FILE,d); }
function notePublicMeta(m){ return m?{id:m.id,title:m.title||'',className:m.className||'Others',date:m.date||'',fileName:m.fileName,mime:m.mime,size:m.size,uploadedAt:m.uploadedAt}:null; }
app.get('/api/notes', requirePrincipal, (req,res)=>{
  const store=loadNotes();
  res.json({notes:store.notes.map(notePublicMeta)});
});
app.post('/api/notes/upload', requirePrincipal, (req,res)=>{
  const {fileName,mime,dataBase64,className,date}=req.body||{};
  const allowed={'application/pdf':'.pdf','image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
  if(!allowed[mime]) return res.status(400).json({error:'Only PDF, JPG, PNG or WebP notes are allowed.'});
  const buf=Buffer.from(String(dataBase64||''),'base64');
  if(!buf.length) return res.status(400).json({error:'File is empty.'});
  if(buf.length>25*1024*1024) return res.status(400).json({error:'File is too large. Maximum 25 MB.'});
  const store=loadNotes();
  const id=crypto.randomUUID(); const stored=id+allowed[mime];
  fs.mkdirSync(NOTES_DIR,{recursive:true});
  fs.writeFileSync(path.join(NOTES_DIR,stored),buf);
  const cleanName=String(fileName||'notes'+allowed[mime]).slice(0,140);
  const meta={id,stored,title:cleanName.replace(/\.[^.]+$/,'').slice(0,120),className:paperCleanClass(className),date:paperCleanDate(date),fileName:cleanName,mime,size:buf.length,uploadedAt:new Date().toISOString()};
  store.notes.unshift(meta); saveNotes(store);
  res.status(201).json({ok:true,note:notePublicMeta(meta),count:store.notes.length});
});
app.put('/api/notes/:id', requirePrincipal, (req,res)=>{
  const store=loadNotes();
  const meta=store.notes.find(m=>m&&m.id===req.params.id);
  if(!meta) return res.status(404).json({error:'Notes not found.'});
  const b=req.body||{};
  if(b.className!==undefined) meta.className=paperCleanClass(b.className);
  if(b.date!==undefined) meta.date=paperCleanDate(b.date);
  if(b.title!==undefined&&String(b.title).trim()) meta.title=String(b.title).trim().slice(0,120);
  saveNotes(store);
  res.json({ok:true,note:notePublicMeta(meta)});
});
app.get('/api/notes/file/:id', requirePrincipal, (req,res)=>{
  const store=loadNotes();
  const found=store.notes.find(m=>m&&m.id===req.params.id)||null;
  if(!found) return res.status(404).json({error:'Notes not found.'});
  const file=path.join(NOTES_DIR,path.basename(found.stored||''));
  if(!fs.existsSync(file)) return res.status(404).json({error:'Notes file is missing.'});
  res.setHeader('Content-Type',found.mime||'application/octet-stream');
  res.setHeader('Content-Disposition',(req.query.download?'attachment':'inline')+'; filename="'+String(found.fileName||'notes').replace(/"/g,'')+'"');
  res.setHeader('Cache-Control','no-store');
  fs.createReadStream(file).pipe(res);
});
app.delete('/api/notes/:id', requirePrincipal, (req,res)=>{
  const store=loadNotes();
  const idx=store.notes.findIndex(m=>m&&m.id===req.params.id);
  if(idx>=0){ const old=store.notes[idx]; store.notes.splice(idx,1); saveNotes(store);
    if(old.stored) try{fs.unlinkSync(path.join(NOTES_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,count:store.notes.length});
});

// ---- Important Documents (Services, Principal only) ----
// School licence, building, health, staff and other important school
// documents (image/PDF) saved as files in DATA_DIR/important-documents;
// metadata (name, category, date, expiry date, note) in
// important-documents.json. Full Data Backup ZIP includes these files.
const IMPORTANT_FILE = path.join(DATA_DIR, 'important-documents.json');
const IMPORTANT_DIR = path.join(DATA_DIR, 'important-documents');
const IMPORTANT_CATEGORIES = ['School Licence','Building','Health','Staff','PEF','Board / Exam','Bank','Other'];
function loadImportant(){
  try{ const p=JSON.parse(fs.readFileSync(IMPORTANT_FILE,'utf8')); if(p&&typeof p==='object'&&!Array.isArray(p)) return {documents:Array.isArray(p.documents)?p.documents:[]}; }catch(e){}
  try{ const p=JSON.parse(fs.readFileSync(IMPORTANT_FILE+'.bak','utf8')); if(p&&typeof p==='object') return {documents:Array.isArray(p.documents)?p.documents:[]}; }catch(e){}
  return {documents:[]};
}
function saveImportant(d){ fs.mkdirSync(DATA_DIR,{recursive:true}); saveJsonAtomic(IMPORTANT_FILE,d); }
function importantCleanCategory(v){ const c=String(v||'').trim(); return IMPORTANT_CATEGORIES.includes(c)?c:'Other'; }
function importantCleanDate(v){ const d=String(v||'').trim(); return /^\d{4}-\d{2}-\d{2}$/.test(d)&&!isNaN(Date.parse(d))?d:''; }
function importantPublicMeta(m){ return m?{id:m.id,name:m.name||'',category:m.category||'Other',date:m.date||'',expiryDate:m.expiryDate||'',note:m.note||'',fileName:m.fileName,mime:m.mime,size:m.size,uploadedAt:m.uploadedAt}:null; }
app.get('/api/important-documents', requirePrincipal, (req,res)=>{
  const store=loadImportant();
  res.json({documents:store.documents.map(importantPublicMeta),categories:IMPORTANT_CATEGORIES});
});
app.post('/api/important-documents/upload', requirePrincipal, (req,res)=>{
  const {name,category,date,expiryDate,note,fileName,mime,dataBase64}=req.body||{};
  const allowed={'application/pdf':'.pdf','image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
  if(!allowed[mime]) return res.status(400).json({error:'Only PDF, JPG, PNG or WebP document is allowed.'});
  const buf=Buffer.from(String(dataBase64||''),'base64');
  if(!buf.length) return res.status(400).json({error:'File is empty.'});
  if(buf.length>25*1024*1024) return res.status(400).json({error:'File is too large. Maximum 25 MB.'});
  const cleanDate=importantCleanDate(date), cleanExpiry=importantCleanDate(expiryDate);
  if(date&&!cleanDate) return res.status(400).json({error:'Document date is not correct.'});
  if(expiryDate&&!cleanExpiry) return res.status(400).json({error:'Expiry date is not correct.'});
  if(cleanDate&&cleanExpiry&&cleanExpiry<cleanDate) return res.status(400).json({error:'Expiry date cannot be before the document date.'});
  const store=loadImportant();
  const id=crypto.randomUUID(); const stored=id+allowed[mime];
  fs.mkdirSync(IMPORTANT_DIR,{recursive:true});
  fs.writeFileSync(path.join(IMPORTANT_DIR,stored),buf);
  const cleanName=String(fileName||'document'+allowed[mime]).slice(0,140);
  const meta={id,stored,name:String(name||'').trim().slice(0,140)||cleanName.replace(/\.[^.]+$/,'').slice(0,140),category:importantCleanCategory(category),date:cleanDate,expiryDate:cleanExpiry,note:String(note||'').trim().slice(0,300),fileName:cleanName,mime,size:buf.length,uploadedAt:new Date().toISOString()};
  store.documents.unshift(meta); saveImportant(store);
  res.status(201).json({ok:true,document:importantPublicMeta(meta),count:store.documents.length});
});
app.put('/api/important-documents/:id', requirePrincipal, (req,res)=>{
  const store=loadImportant();
  const meta=store.documents.find(m=>m&&m.id===req.params.id);
  if(!meta) return res.status(404).json({error:'Document not found.'});
  const b=req.body||{};
  const next={...meta};
  if(b.name!==undefined){ if(!String(b.name).trim()) return res.status(400).json({error:'Document name is required.'}); next.name=String(b.name).trim().slice(0,140); }
  if(b.category!==undefined) next.category=importantCleanCategory(b.category);
  if(b.date!==undefined){ next.date=importantCleanDate(b.date); if(b.date&&!next.date) return res.status(400).json({error:'Document date is not correct.'}); }
  if(b.expiryDate!==undefined){ next.expiryDate=importantCleanDate(b.expiryDate); if(b.expiryDate&&!next.expiryDate) return res.status(400).json({error:'Expiry date is not correct.'}); }
  if(b.note!==undefined) next.note=String(b.note||'').trim().slice(0,300);
  if(next.date&&next.expiryDate&&next.expiryDate<next.date) return res.status(400).json({error:'Expiry date cannot be before the document date.'});
  Object.assign(meta,next); saveImportant(store);
  res.json({ok:true,document:importantPublicMeta(meta)});
});
app.get('/api/important-documents/file/:id', requirePrincipal, (req,res)=>{
  const store=loadImportant();
  const found=store.documents.find(m=>m&&m.id===req.params.id)||null;
  if(!found) return res.status(404).json({error:'Document not found.'});
  const file=path.join(IMPORTANT_DIR,path.basename(found.stored||''));
  if(!fs.existsSync(file)) return res.status(404).json({error:'Document file is missing.'});
  res.setHeader('Content-Type',found.mime||'application/octet-stream');
  res.setHeader('Content-Disposition',(req.query.download?'attachment':'inline')+'; filename="'+String(found.fileName||'document').replace(/"/g,'')+'"');
  res.setHeader('Cache-Control','no-store');
  fs.createReadStream(file).pipe(res);
});
app.delete('/api/important-documents/:id', requirePrincipal, (req,res)=>{
  const store=loadImportant();
  const idx=store.documents.findIndex(m=>m&&m.id===req.params.id);
  if(idx>=0){ const old=store.documents[idx]; store.documents.splice(idx,1); saveImportant(store);
    if(old.stored) try{fs.unlinkSync(path.join(IMPORTANT_DIR,path.basename(old.stored)));}catch(e){}
  }
  res.json({ok:true,count:store.documents.length});
});

// ---- Data Backup (Principal only, 2026-12-24) ----
// Full backup: all record JSON files plus the actual student
// document files, old paper files and important document files
// download in one ZIP, so Restore
// brings everything back. PIN/password/secret, staff selfies and
// gallery/upload photos are never included.
const BACKUP_META_FILE = path.join(DATA_DIR, 'backup-meta.json');
// Only these record files can be backed up/restored (whitelist).
// gallery.json / staff-profiles.json are website records; their
// photos (uploads) are not included. Student document files and
// old paper files and important document files ARE included in
// the full backup ZIP.
const BACKUP_RECORD_FILES = [
  'data.json', 'booklet.json', 'booklet-previous.json', 'booklet-backup.json',
  'payments.json', 'staff-salary.json', 'result-settings.json', 'timetable.json',
  'certificates.json', 'issued-documents.json', 'stock-register.json',
  'income-expense.json', 'income-statements.json', 'date-sheets.json',
  'report-cards.json', 'holidays.json',
  'gallery.json', 'staff-profiles.json', 'documents.json', 'old-papers.json',
  'important-documents.json', 'notes.json'
];
function backupPakistanParts(date) {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Karachi', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
  }).formatToParts(date).reduce((o, p) => { o[p.type] = p.value; return o; }, {});
  return {
    date: parts.year + '-' + parts.month + '-' + parts.day,
    stamp: parts.year + parts.month + parts.day + '-' + parts.hour + parts.minute + parts.second
  };
}
function backupIsSecretKey(key) {
  const k = String(key || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  return ['pin', 'apppin', 'staffpin', 'password', 'passwd', 'secret', 'token',
    'accesstoken', 'refreshtoken', 'env'].includes(k)
    || k.includes('password') || k.includes('secret');
}
// Record of inside kahin PIN/password jaisi key ho to backup/restore
// from first hata two; remaining data bilkul waisa hi rehta is.
function backupStripSecrets(value, removed) {
  if (Array.isArray(value)) return value.map(v => backupStripSecrets(v, removed));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, v] of Object.entries(value)) {
      if (backupIsSecretKey(key)) { if (removed) removed.add(key); continue; }
      out[key] = backupStripSecrets(v, removed);
    }
    return out;
  }
  return value;
}
function loadBackupMeta() {
  try {
    const m = JSON.parse(fs.readFileSync(BACKUP_META_FILE, 'utf8'));
    if (m && typeof m === 'object' && m.lastBackupAt) return { lastBackupAt: String(m.lastBackupAt) };
  } catch (e) {}
  return { lastBackupAt: null };
}
function saveBackupMeta(lastBackupAt) {
  try { saveJsonAtomic(BACKUP_META_FILE, { lastBackupAt }); } catch (e) {}
}
app.get('/api/data-backup/status', requirePrincipal, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ ok: true, lastBackupAt: loadBackupMeta().lastBackupAt });
});
// ---- Full backup ZIP (records + document/paper files) ----
// ZIP is written with the store method (no compression; JPG/PDF files
// are already compressed) using only Node built-ins, so no new package
// is needed. Restore accepts this ZIP and the old records-only JSON.
const BACKUP_BINARY_DIRS = [
  { key: 'documentFiles', zipDir: 'files/student-documents', dir: DOCUMENTS_DIR },
  { key: 'paperFiles', zipDir: 'files/old-papers', dir: PAPERS_DIR },
  { key: 'noteFiles', zipDir: 'files/notes', dir: NOTES_DIR },
  { key: 'importantFiles', zipDir: 'files/important-documents', dir: IMPORTANT_DIR }
];
const BACKUP_BINARY_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.(jpg|jpeg|png|webp|pdf)$/i;
const CRC32_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c;
  }
  return t;
})();
function crc32Update(crc, buf) {
  let c = crc ^ -1;
  for (let i = 0; i < buf.length; i++) c = (c >>> 8) ^ CRC32_TABLE[(c ^ buf[i]) & 0xFF];
  return c ^ -1;
}
function zipDosDateTime(date) {
  const d = new Date(date);
  const year = Math.min(2107, Math.max(1980, d.getFullYear()));
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2),
    date: ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()
  };
}
function collectBackupRecords() {
  const files = {};
  const skippedFiles = [];
  const removedSecretKeys = new Set();
  for (const name of BACKUP_RECORD_FILES) {
    const file = path.join(DATA_DIR, name);
    if (!fs.existsSync(file)) continue;
    let parsed = null;
    try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) {
      try { parsed = JSON.parse(fs.readFileSync(file + '.bak', 'utf8')); } catch (e2) {}
    }
    if (parsed === null || typeof parsed !== 'object') { skippedFiles.push(name); continue; }
    files[name] = backupStripSecrets(parsed, removedSecretKeys);
  }
  return { files, skippedFiles };
}
function collectBackupBinaryFiles() {
  const entries = [];
  const counts = {};
  const skipped = [];
  for (const spec of BACKUP_BINARY_DIRS) {
    counts[spec.key] = 0;
    let names = [];
    try { names = fs.readdirSync(spec.dir).sort(); } catch (e) { names = []; }
    for (const name of names) {
      const full = path.join(spec.dir, name);
      let st = null;
      try { st = fs.statSync(full); } catch (e) {}
      if (!st || !st.isFile()) continue;
      if (!BACKUP_BINARY_NAME.test(name) || st.size >= 0xFFFFFFFF) { skipped.push(spec.zipDir + '/' + name); continue; }
      entries.push({ zipName: spec.zipDir + '/' + name, filePath: full, size: st.size, mtime: st.mtime });
      counts[spec.key]++;
    }
  }
  return { entries, counts, skipped };
}
async function zipWriteEntry(res, central, state, zipName, source) {
  const nameBuf = Buffer.from(zipName, 'utf8');
  const dt = zipDosDateTime(source.mtime || new Date());
  const offset = state.offset;
  const head = Buffer.alloc(30);
  head.writeUInt32LE(0x04034b50, 0);
  head.writeUInt16LE(20, 4);
  head.writeUInt16LE(0x0808, 6); // UTF-8 names + data descriptor
  head.writeUInt16LE(0, 8); // store
  head.writeUInt16LE(dt.time, 10);
  head.writeUInt16LE(dt.date, 12);
  head.writeUInt16LE(nameBuf.length, 26);
  res.write(head); res.write(nameBuf);
  state.offset += head.length + nameBuf.length;
  let crc = 0;
  let size = 0;
  const writeChunk = (chunk) => {
    crc = crc32Update(crc, chunk);
    size += chunk.length;
    state.offset += chunk.length;
    return res.write(chunk);
  };
  if (source.buffer) {
    if (!writeChunk(source.buffer)) await new Promise(r => res.once('drain', r));
  } else {
    for await (const chunk of fs.createReadStream(source.filePath)) {
      if (!writeChunk(chunk)) await new Promise(r => res.once('drain', r));
    }
  }
  const desc = Buffer.alloc(16);
  desc.writeUInt32LE(0x08074b50, 0);
  desc.writeUInt32LE(crc >>> 0, 4);
  desc.writeUInt32LE(size, 8);
  desc.writeUInt32LE(size, 12);
  res.write(desc);
  state.offset += desc.length;
  central.push({ nameBuf, dt, crc: crc >>> 0, size, offset });
}
function zipWriteCentral(res, central, state) {
  const centralStart = state.offset;
  for (const e of central) {
    const head = Buffer.alloc(46);
    head.writeUInt32LE(0x02014b50, 0);
    head.writeUInt16LE(20, 4);
    head.writeUInt16LE(20, 6);
    head.writeUInt16LE(0x0808, 8);
    head.writeUInt16LE(0, 10);
    head.writeUInt16LE(e.dt.time, 12);
    head.writeUInt16LE(e.dt.date, 14);
    head.writeUInt32LE(e.crc, 16);
    head.writeUInt32LE(e.size, 20);
    head.writeUInt32LE(e.size, 24);
    head.writeUInt16LE(e.nameBuf.length, 28);
    head.writeUInt32LE(e.offset, 42);
    res.write(head); res.write(e.nameBuf);
    state.offset += head.length + e.nameBuf.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length, 8);
  end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(state.offset - centralStart, 12);
  end.writeUInt32LE(centralStart, 16);
  res.write(end);
}
app.get('/api/data-backup/download', requirePrincipal, async (req, res) => {
  const { files, skippedFiles } = collectBackupRecords();
  const binary = collectBackupBinaryFiles();
  const now = new Date();
  const wrapper = {
    app: 'Madina Public School MPS App',
    type: 'mps-backup',
    version: 2,
    fullBackup: true,
    createdAt: now.toISOString(),
    school: 'Madina Public School',
    binaryCounts: binary.counts,
    files
  };
  if (skippedFiles.length) wrapper.skippedFiles = skippedFiles;
  if (binary.skipped.length) wrapper.skippedBinaryFiles = binary.skipped;
  res.set('Cache-Control', 'no-store');
  res.set('Content-Type', 'application/zip');
  res.set('Content-Disposition',
    'attachment; filename="madina-school-full-backup-' + backupPakistanParts(now).date + '.zip"');
  const central = [];
  const state = { offset: 0 };
  try {
    await zipWriteEntry(res, central, state, 'backup.json',
      { buffer: Buffer.from(JSON.stringify(wrapper, null, 2), 'utf8'), mtime: now });
    for (const entry of binary.entries) await zipWriteEntry(res, central, state, entry.zipName, entry);
    zipWriteCentral(res, central, state);
    res.end();
    saveBackupMeta(wrapper.createdAt);
  } catch (e) {
    console.error('Full backup download error:', e && e.message);
    try { res.destroy(); } catch (e2) {}
  }
});
function parseBackupZip(buf) {
  const bad = (msg) => { const e = new Error(msg); e.backupBad = true; throw e; };
  if (!Buffer.isBuffer(buf) || buf.length < 22) bad('This is not a correct backup ZIP file. Nothing was changed.');
  let eocd = -1;
  const minPos = Math.max(0, buf.length - 22 - 65536);
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) bad('This is not a correct backup ZIP file. Nothing was changed.');
  const count = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  if (count > 20000 || centralOffset + centralSize > buf.length)
    bad('This backup ZIP file is damaged. Nothing was changed.');
  const entries = [];
  let pos = centralOffset;
  let totalUncompressed = 0;
  for (let n = 0; n < count; n++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== 0x02014b50)
      bad('This backup ZIP file is damaged. Nothing was changed.');
    const method = buf.readUInt16LE(pos + 10);
    const crc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const size = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOffset = buf.readUInt32LE(pos + 42);
    const name = buf.toString('utf8', pos + 46, pos + 46 + nameLen);
    pos += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    totalUncompressed += size;
    if (totalUncompressed > 2 * 1024 * 1024 * 1024)
      bad('This backup ZIP file is too large. Nothing was changed.');
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50)
      bad('This backup ZIP file is damaged. Nothing was changed.');
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > buf.length)
      bad('This backup ZIP file is damaged. Nothing was changed.');
    const comp = buf.subarray(dataStart, dataStart + compSize);
    let data;
    try {
      if (method === 0) data = Buffer.from(comp);
      else if (method === 8) data = zlib.inflateRawSync(comp, { maxOutputLength: Math.max(size, 1) });
      else bad('This backup ZIP file uses an unsupported format. Nothing was changed.');
    } catch (e) {
      if (e.backupBad) throw e;
      bad('This backup ZIP file is damaged. Nothing was changed.');
    }
    if (data.length !== size || (crc32Update(0, data) >>> 0) !== crc)
      bad('This backup ZIP file is damaged (a file inside does not match). Nothing was changed.');
    entries.push({ name, data });
  }
  return entries;
}
function validateBackupWrapper(body) {
  const bad = (msg) => { const e = new Error(msg); e.backupBad = true; throw e; };
  if (!body || typeof body !== 'object' || Array.isArray(body) || body.type !== 'mps-backup')
    bad('This is not a Madina Public School backup file. Please select the backup file downloaded from Data Backup. Nothing was changed.');
  if (body.version !== 1 && body.version !== 2)
    bad('This backup file version is not supported. Please use a backup file downloaded from this app. Nothing was changed.');
  const files = body.files;
  if (!files || typeof files !== 'object' || Array.isArray(files) || !Object.keys(files).length)
    bad('This backup file has no data in it. Nothing was changed.');
  for (const name of Object.keys(files)) {
    if (!BACKUP_RECORD_FILES.includes(name))
      bad('This backup file contains an unknown file: ' + name + '. Restore was stopped and nothing was changed.');
    const v = files[name];
    if (v === null || typeof v !== 'object')
      bad('This backup file is damaged (' + name + ' data is not correct). Nothing was changed.');
  }
  return files;
}
function backupReferencedStoredNames(files) {
  const refs = { documentFiles: new Set(), paperFiles: new Set(), noteFiles: new Set(), importantFiles: new Set() };
  const docs = files['documents.json'];
  if (docs && typeof docs === 'object') {
    const add = (m) => { if (m && m.stored) refs.documentFiles.add(path.basename(String(m.stored))); };
    for (const types of Object.values(docs.docs || {})) for (const m of Object.values(types || {})) add(m);
    for (const m of (docs.pending || [])) add(m);
    for (const m of (docs.other || [])) add(m);
  }
  const papers = files['old-papers.json'];
  if (papers && typeof papers === 'object')
    for (const m of (papers.papers || [])) if (m && m.stored) refs.paperFiles.add(path.basename(String(m.stored)));
  const notes = files['notes.json'];
  if (notes && typeof notes === 'object')
    for (const m of (notes.notes || [])) if (m && m.stored) refs.noteFiles.add(path.basename(String(m.stored)));
  const important = files['important-documents.json'];
  if (important && typeof important === 'object')
    for (const m of (important.documents || [])) if (m && m.stored) refs.importantFiles.add(path.basename(String(m.stored)));
  return refs;
}
app.post('/api/data-backup/restore', requirePrincipal,
  express.raw({ type: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'], limit: '2gb' }),
  (req, res) => {
  let body = req.body;
  let binaryByKey = null; // null = old records-only JSON, files stay unchanged
  try {
    if (Buffer.isBuffer(body)) {
      const entries = parseBackupZip(body);
      binaryByKey = {};
      for (const spec of BACKUP_BINARY_DIRS) binaryByKey[spec.key] = [];
      let wrapperEntry = null;
      const seen = new Set();
      for (const entry of entries) {
        if (seen.has(entry.name)) { const e = new Error('This backup ZIP file is damaged (duplicate file). Nothing was changed.'); e.backupBad = true; throw e; }
        seen.add(entry.name);
        if (entry.name === 'backup.json') { wrapperEntry = entry; continue; }
        const spec = BACKUP_BINARY_DIRS.find(d => entry.name.startsWith(d.zipDir + '/'));
        const base = spec ? entry.name.slice(spec.zipDir.length + 1) : '';
        if (!spec || base !== path.basename(base) || !BACKUP_BINARY_NAME.test(base)) {
          const e = new Error('This backup ZIP file contains an unknown file: ' + entry.name + '. Restore was stopped and nothing was changed.');
          e.backupBad = true; throw e;
        }
        binaryByKey[spec.key].push({ name: base, data: entry.data });
      }
      if (!wrapperEntry) { const e = new Error('This ZIP file has no Madina Public School backup data in it. Nothing was changed.'); e.backupBad = true; throw e; }
      try { body = JSON.parse(wrapperEntry.data.toString('utf8')); }
      catch (e) { const err = new Error('This backup ZIP file is damaged (backup data is not correct). Nothing was changed.'); err.backupBad = true; throw err; }
      if (!body.fullBackup) binaryByKey = null;
      else {
        // Replace only the file folders this backup actually carries:
        // a folder counts as carried when binaryCounts names it (new
        // backups, even with 0 files) or the ZIP has files in it.
        // Older backups without importantFiles leave current
        // important document files unchanged.
        const bc = (body.binaryCounts && typeof body.binaryCounts === 'object') ? body.binaryCounts : {};
        for (const spec of BACKUP_BINARY_DIRS)
          if (!(spec.key in bc) && !binaryByKey[spec.key].length) delete binaryByKey[spec.key];
      }
    }
    const files = validateBackupWrapper(body);
    // Safety copy of current records AND document/paper files first.
    let safetyFolder = '';
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      const base = 'pre-restore-backup-' + backupPakistanParts(new Date()).stamp;
      safetyFolder = base;
      let n = 2;
      while (fs.existsSync(path.join(DATA_DIR, safetyFolder))) safetyFolder = base + '-' + (n++);
      fs.mkdirSync(path.join(DATA_DIR, safetyFolder), { recursive: true });
      for (const name of BACKUP_RECORD_FILES.concat(['backup-meta.json'])) {
        const src = path.join(DATA_DIR, name);
        if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DATA_DIR, safetyFolder, name));
      }
      if (binaryByKey) for (const spec of BACKUP_BINARY_DIRS) {
        if (!(spec.key in binaryByKey)) continue;
        if (fs.existsSync(spec.dir))
          fs.cpSync(spec.dir, path.join(DATA_DIR, safetyFolder, path.basename(spec.dir)), { recursive: true });
      }
    } catch (e) {
      return res.status(500).json({ error: 'Safety copy of current data could not be made, so restore was stopped. Nothing was changed.' });
    }
    const restoredFiles = [];
    let restoredBinaryFiles = 0;
    try {
      for (const name of Object.keys(files)) {
        saveJsonAtomic(path.join(DATA_DIR, name), backupStripSecrets(files[name], null));
        restoredFiles.push(name);
      }
      if (binaryByKey) for (const spec of BACKUP_BINARY_DIRS) {
        if (!(spec.key in binaryByKey)) continue;
        fs.rmSync(spec.dir, { recursive: true, force: true });
        fs.mkdirSync(spec.dir, { recursive: true });
        for (const f of binaryByKey[spec.key]) {
          fs.writeFileSync(path.join(spec.dir, f.name), f.data);
          restoredBinaryFiles++;
        }
      }
    } catch (e) {
      // Best-effort rollback from the safety copy.
      try {
        for (const name of BACKUP_RECORD_FILES.concat(['backup-meta.json'])) {
          const src = path.join(DATA_DIR, safetyFolder, name);
          if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DATA_DIR, name));
        }
        if (binaryByKey) for (const spec of BACKUP_BINARY_DIRS) {
          if (!(spec.key in binaryByKey)) continue;
          const src = path.join(DATA_DIR, safetyFolder, path.basename(spec.dir));
          fs.rmSync(spec.dir, { recursive: true, force: true });
          if (fs.existsSync(src)) fs.cpSync(src, spec.dir, { recursive: true });
          else fs.mkdirSync(spec.dir, { recursive: true });
        }
      } catch (e2) {}
      return res.status(500).json({ error: 'Restore could not finish. Current data safety copy is saved on the server in folder ' + safetyFolder + '.' });
    }
    let missingReferencedFiles = 0;
    if (binaryByKey) {
      const refs = backupReferencedStoredNames(files);
      for (const spec of BACKUP_BINARY_DIRS) {
        if (!(spec.key in binaryByKey)) continue;
        const present = new Set(binaryByKey[spec.key].map(f => f.name));
        for (const name of refs[spec.key]) if (!present.has(name)) missingReferencedFiles++;
      }
    }
    const createdAt = body.createdAt && !isNaN(Date.parse(body.createdAt))
      ? new Date(body.createdAt).toISOString() : null;
    if (createdAt) saveBackupMeta(createdAt);
    res.json({
      ok: true,
      fullBackup: Boolean(binaryByKey),
      restoredFiles,
      restoredBinaryFiles,
      documentFiles: binaryByKey && binaryByKey.documentFiles ? binaryByKey.documentFiles.length : null,
      paperFiles: binaryByKey && binaryByKey.paperFiles ? binaryByKey.paperFiles.length : null,
      noteFiles: binaryByKey && binaryByKey.noteFiles ? binaryByKey.noteFiles.length : null,
      importantFiles: binaryByKey && binaryByKey.importantFiles ? binaryByKey.importantFiles.length : null,
      missingReferencedFiles,
      keptFiles: BACKUP_RECORD_FILES.filter(n => !restoredFiles.includes(n)),
      safetyFolder,
      lastBackupAt: loadBackupMeta().lastBackupAt
    });
  } catch (e) {
    if (e && e.backupBad) return res.status(400).json({ error: e.message });
    console.error('Data backup restore error:', e && e.message);
    return res.status(500).json({ error: 'Restore could not finish. Nothing was changed.' });
  }
});

const server = app.listen(PORT, () => {
  console.log(`Madina Public School app running on port ${PORT}`);
});

server.requestTimeout = 15 * 60 * 1000;
server.headersTimeout = 16 * 60 * 1000;
server.timeout = 15 * 60 * 1000;
server.keepAliveTimeout = 75000;
