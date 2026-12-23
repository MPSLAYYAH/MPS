const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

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
].map((name, i) => ({ id: 'staff-' + (i + 1), name, role: 'Teacher', whatsappNumber: '' }))
  .concat([
    { id: 'staff-12', name: 'M Ibrahim', role: 'Peon', whatsappNumber: '' },
    { id: 'staff-13', name: 'M Adnan', role: 'Security Guard', whatsappNumber: '' }
  ]);

function loadData() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(DATA_FILE)) {
      const empty = { students: [], attendance: {}, staff: DEFAULT_STAFF };
      fs.writeFileSync(DATA_FILE, JSON.stringify(empty, null, 2));
      return empty;
    }
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    if (!Array.isArray(parsed.students)) parsed.students = [];
    if (!Array.isArray(parsed.staff)) parsed.staff = [];
    if (!parsed.attendance || typeof parsed.attendance !== 'object') parsed.attendance = {};
    if (parsed.staff.length === 0) {
      parsed.staff = DEFAULT_STAFF;
      fs.writeFileSync(DATA_FILE, JSON.stringify(parsed, null, 2));
    }
    return parsed;
  } catch (e) {
    return { students: [], attendance: {}, staff: [] };
  }
}

function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

// Convert a Pakistani mobile number to wa.me international format.
// 0305xxxxxxx -> 92305xxxxxxx ; 92305... stays ; +92305... -> 92305...
function toWaNumber(raw) {
  let n = String(raw || '').replace(/[^0-9]/g, '');
  if (n.startsWith('00')) n = n.slice(2);
  if (n.startsWith('0')) n = '92' + n.slice(1);
  return n;
}

app.use(express.json({ limit: '8mb' }));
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
app.get('/api/auth-status', (req, res) => res.json({ pinSet: Boolean(APP_PIN), staffPinSet: Boolean(STAFF_PIN) }));

// POST /api/login { pin } -> { token }  (token is random, not the PIN)
app.post('/api/login', (req, res) => {
  if (!APP_PIN) return res.status(503).json({ error: 'PIN not set. Set APP_PIN in Render Environment.' });
  const { pin, role: wantRole } = req.body || {};
  let role = '';
  if (wantRole === 'principal' && pinMatches(pin, APP_PIN)) role = 'principal';
  else if (wantRole === 'staff' && pinMatches(pin, STAFF_PIN)) role = 'staff';
  else if (!wantRole && pinMatches(pin, APP_PIN)) role = 'principal';
  else if (!wantRole && pinMatches(pin, STAFF_PIN)) role = 'staff';
  if (!role) return res.status(401).json({ error: 'Wrong PIN. Please try again.' });
  const token = crypto.randomBytes(32).toString('hex');
  tokens.set(token, role);
  res.json({ token, role });
});

app.post('/api/logout', (req, res) => {
  const token = req.get('x-app-token') || '';
  if (token) tokens.delete(token);
  res.json({ ok: true });
});

// Everything below needs the PIN token.
app.use('/api', requireAuth);

app.get('/api/classes', (req, res) => res.json(CLASSES));

// Student picture: saved as a file under DATA_DIR/uploads (persistent /data
// on Railway), served only to the Principal via an authenticated route.
function saveStudentPhoto(dataUrl, oldPhoto) {
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!m) return null;
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > 5 * 1024 * 1024) return null;
  const ext = m[1] === 'jpeg' ? 'jpg' : m[1];
  const name = 'student-' + crypto.randomUUID() + '.' + ext;
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  fs.writeFileSync(path.join(UPLOAD_DIR, name), buf);
  if (oldPhoto) { try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(oldPhoto))); } catch (e) {} }
  return name;
}
function publicStudent(s, role) {
  const { photo, ...rest } = s;
  const out = { ...rest, hasPhoto: Boolean(photo) };
  if (role !== 'principal') { delete out.whatsappNumber; delete out.bFormNo; delete out.fatherCnic; delete out.motherCnic; delete out.dateOfBirth; delete out.admissionDate; delete out.subjectGroup; delete out.nadraStatus; delete out.lastStatus; }
  return out;
}

// ---- Students ----
app.get('/api/students', (req, res) => {
  const data = loadData();
  let list = data.students;
  if (req.query.class) list = list.filter((s) => s.class === req.query.class);
  res.json(list.map((s) => publicStudent(s, req.role)));
});

app.post('/api/students', requirePrincipal, (req, res) => {
  const { name, fatherName, class: cls, registrationNo, whatsappNumber, gender, bFormNo, fatherCnic, dateOfBirth, admissionDate, motherCnic, subjectGroup, nadraStatus, lastStatus, picture } = req.body || {};
  if (!name || !cls) return res.status(400).json({ error: 'Name and Class are required.' });
  if (!CLASSES.includes(cls)) return res.status(400).json({ error: 'Invalid class.' });
  const data = loadData();
  const student = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    fatherName: String(fatherName || '').trim(),
    class: cls,
    registrationNo: String(registrationNo || '').trim(),
    whatsappNumber: String(whatsappNumber || '').trim(),
    gender: gender === 'Female' ? 'Female' : 'Male',
    bFormNo: String(bFormNo || '').trim(),
    fatherCnic: String(fatherCnic || '').trim(),
    dateOfBirth: String(dateOfBirth || '').trim(),
    admissionDate: String(admissionDate || '').trim(),
    motherCnic: String(motherCnic || '').trim(),
    subjectGroup: String(subjectGroup || '').trim(),
    nadraStatus: String(nadraStatus || '').trim(),
    lastStatus: String(lastStatus || '').trim(),
    photo: picture ? (saveStudentPhoto(picture) || '') : '',
  };
  data.students.push(student);
  saveData(data);
  res.status(201).json(publicStudent(student, 'principal'));
});

app.put('/api/students/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  const idx = data.students.findIndex((s) => s.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Student not found.' });
  const { name, fatherName, class: cls, registrationNo, whatsappNumber, gender, bFormNo, fatherCnic, dateOfBirth, admissionDate, motherCnic, subjectGroup, nadraStatus, lastStatus, picture } = req.body || {};
  if (cls && !CLASSES.includes(cls)) return res.status(400).json({ error: 'Invalid class.' });
  data.students[idx] = {
    ...data.students[idx],
    ...(name !== undefined ? { name: String(name).trim() } : {}),
    ...(fatherName !== undefined ? { fatherName: String(fatherName).trim() } : {}),
    ...(cls !== undefined ? { class: cls } : {}),
    ...(registrationNo !== undefined ? { registrationNo: String(registrationNo).trim() } : {}),
    ...(whatsappNumber !== undefined ? { whatsappNumber: String(whatsappNumber).trim() } : {}),
    ...(gender !== undefined ? { gender: gender === 'Female' ? 'Female' : 'Male' } : {}),
    ...(bFormNo !== undefined ? { bFormNo: String(bFormNo).trim() } : {}),
    ...(fatherCnic !== undefined ? { fatherCnic: String(fatherCnic).trim() } : {}),
    ...(dateOfBirth !== undefined ? { dateOfBirth: String(dateOfBirth).trim() } : {}),
    ...(admissionDate !== undefined ? { admissionDate: String(admissionDate).trim() } : {}),
    ...(motherCnic !== undefined ? { motherCnic: String(motherCnic).trim() } : {}),
    ...(subjectGroup !== undefined ? { subjectGroup: String(subjectGroup).trim() } : {}),
    ...(nadraStatus !== undefined ? { nadraStatus: String(nadraStatus).trim() } : {}),
    ...(lastStatus !== undefined ? { lastStatus: String(lastStatus).trim() } : {}),
    ...(picture ? { photo: saveStudentPhoto(picture, data.students[idx].photo) || data.students[idx].photo || '' } : {}),
  };
  saveData(data);
  res.json(publicStudent(data.students[idx], 'principal'));
});

app.get('/api/students/:id/photo', requirePrincipal, (req, res) => {
  const data = loadData();
  const st = data.students.find((x) => x.id === req.params.id);
  if (!st || !st.photo) return res.status(404).end();
  res.sendFile(path.join(UPLOAD_DIR, path.basename(st.photo)), (err) => { if (err && !res.headersSent) res.status(404).end(); });
});

app.delete('/api/students/:id', requirePrincipal, (req, res) => {
  const data = loadData();
  const gone = data.students.find((x) => x.id === req.params.id);
  if (gone && gone.photo) { try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(gone.photo))); } catch (e) {} }
  const before = data.students.length;
  data.students = data.students.filter((s) => s.id !== req.params.id);
  if (data.students.length === before) return res.status(404).json({ error: 'Student not found.' });
  saveData(data);
  res.json({ ok: true });
});

// ---- Attendance ----
// GET /api/attendance?date=YYYY-MM-DD&class=Prep
app.get('/api/attendance', (req, res) => {
  const { date, class: cls } = req.query;
  if (!date) return res.status(400).json({ error: 'date is required.' });
  const data = loadData();
  const day = data.attendance[date] || {};
  let students = data.students;
  if (cls) students = students.filter((s) => s.class === cls);
  res.json({
    date,
    records: students.map((s) => ({ studentId: s.id, status: day[s.id] || '' })),
  });
});

// POST /api/attendance  { date, class, records: { studentId: "Present"|"Absent" } }
app.post('/api/attendance', (req, res) => {
  const { date, records } = req.body || {};
  if (!date || !records || typeof records !== 'object') {
    return res.status(400).json({ error: 'date and records are required.' });
  }
  const data = loadData();
  if (!data.attendance[date]) data.attendance[date] = {};
  for (const [studentId, status] of Object.entries(records)) {
    if (status === 'Present' || status === 'Absent') data.attendance[date][studentId] = status;
  }
  saveData(data);
  res.json({ ok: true, date });
});

// GET /api/absent?date=YYYY-MM-DD[&class=Prep]
app.get('/api/absent', requirePrincipal, (req, res) => {
  const { date, class: cls } = req.query;
  if (!date) return res.status(400).json({ error: 'date is required.' });
  const data = loadData();
  const day = data.attendance[date] || {};
  let absent = data.students.filter((s) => day[s.id] === 'Absent');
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
  const students = (data.students || []).filter(s => !cls || s.class === cls);
  const out = students.map(s => {
    let present=0, absent=0;
    Object.entries(data.attendance || {}).forEach(([date, recs]) => {
      if (date < from) return;
      if (recs[s.id]==='Present') present++;
      else if (recs[s.id]==='Absent') absent++;
    });
    const total = present+absent;
    return { id:s.id, name:s.name, class:s.class, present, absent, total, percent: total?Math.round(present/total*100):0 };
  });
  res.json({ period, from, students: out });
});

// ---- Staff (separate from students) ----
app.get('/api/staff', requirePrincipal, (req, res) => {
  const data = loadData();
  res.json((data.staff || []).map(s => ({ ...s, waNumber: toWaNumber(s.whatsappNumber) })));
});
app.post('/api/staff', requirePrincipal, (req, res) => {
  const { name, role, whatsappNumber, classIncharge } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Name is required.' });
  const data = loadData();
  if (!Array.isArray(data.staff)) data.staff = [];
  const member = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    role: String(role || '').trim(),
    whatsappNumber: String(whatsappNumber || '').trim(),
    classIncharge: String(classIncharge || '').trim(),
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
  const { name, role, whatsappNumber, classIncharge } = req.body || {};
  data.staff[idx] = {
    ...data.staff[idx],
    ...(name !== undefined ? { name: String(name).trim() } : {}),
    ...(role !== undefined ? { role: String(role).trim() } : {}),
    ...(whatsappNumber !== undefined ? { whatsappNumber: String(whatsappNumber).trim() } : {}),
    ...(classIncharge !== undefined ? { classIncharge: String(classIncharge).trim() } : {}),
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

app.listen(PORT, () => {
  console.log(`Madina Public School app running on port ${PORT}`);
});
