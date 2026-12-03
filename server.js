import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createClient } from '@supabase/supabase-js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '8mb' }));

// =============================================================================
// 1. SUPABASE SERVER-SIDE CLIENT (CONFIGURED VIA PROCESS.ENV)
// =============================================================================
const RAW_SUPABASE_URL = (process.env.SUPABASE_URL || '').trim();
const SUPABASE_URL = RAW_SUPABASE_URL.replace(/\/rest\/v1\/?$/i, '');
const SUPABASE_KEY = (
  process.env.SUPABASE_ANON_KEY ||
  process.env.SUPABASE_PUBLISHABLE_KEY ||
  ''
).trim();

const supabase =
  SUPABASE_URL && SUPABASE_KEY
    ? createClient(SUPABASE_URL, SUPABASE_KEY, {
        auth: { persistSession: false, autoRefreshToken: false }
      })
    : null;

// =============================================================================
// 2. PASSWORD HASHING & SERVER-SIDE BEARER SESSION STORE
// =============================================================================
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const authSessions = new Map(); // token -> { user, expiresAt }

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyPassword(plain, stored) {
  if (typeof stored !== 'string' || !stored) return false;
  if (stored.startsWith('scrypt$')) {
    const parts = stored.split('$');
    if (parts.length !== 3) return false;
    const [, salt, hashHex] = parts;
    const derivedHex = crypto.scryptSync(String(plain), salt, 64).toString('hex');
    return timingSafeEqualStr(derivedHex, hashHex);
  }
  return timingSafeEqualStr(String(plain), stored);
}

function sanitizeUser(user) {
  if (!user || typeof user !== 'object') return null;
  const { password, ...safe } = user;
  return safe;
}

function createAuthToken(user) {
  const token = crypto.randomBytes(32).toString('hex');
  authSessions.set(token, {
    user: sanitizeUser(user),
    expiresAt: Date.now() + SESSION_TTL_MS
  });
  return token;
}

function getBearerToken(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return null;
  return header.slice(7).trim() || null;
}

function requireAuth(req, res, next) {
  const token = getBearerToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  const session = authSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) authSessions.delete(token);
    return res.status(401).json({ error: 'Session expired or invalid' });
  }
  req.authToken = token;
  req.authUser = session.user;
  return next();
}

// =============================================================================
// 3. STRICT TABLE & COLUMN ALLOWLISTS + RESILIENT SUPABASE HELPERS
// =============================================================================
const ALLOWED_TABLES = new Set([
  'users',
  'questions',
  'exams',
  'exam_sessions',
  'violation_logs'
]);

const TABLE_COLUMNS = {
  users: new Set([
    'role',
    'identifier',
    'password',
    'name',
    'class_name',
    'proctor_name',
    'is_active',
    'active_session_id'
  ]),
  questions: new Set([
    'question_type',
    'subject',
    'question_text',
    'image_url',
    'option_a',
    'option_b',
    'option_c',
    'option_d',
    'correct_option',
    'rubric',
    'points'
  ]),
  exams: new Set([
    'title',
    'subject',
    'class_name',
    'duration_minutes',
    'start_time',
    'end_time',
    'token',
    'is_active',
    'question_ids',
    'exam_settings'
  ]),
  exam_sessions: new Set([
    'exam_id',
    'student_id',
    'student_name',
    'student_nisn',
    'class_name',
    'status',
    'answers',
    'flags',
    'essay_scores',
    'essay_notes',
    'correct_count',
    'total_questions',
    'score',
    'current_q_index',
    'elapsed_seconds',
    'started_at',
    'finished_at'
  ]),
  violation_logs: new Set([
    'exam_id',
    'exam_title',
    'student_nisn',
    'student_name',
    'class_name',
    'violation_type',
    'violation_count',
    'action_taken',
    'occurred_at'
  ])
};

const SAFE_IMAGE_DATA_URL_RE = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;

function isSafeImageUrl(url) {
  if (!url) return true;
  if (typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!trimmed) return true;
  if (SAFE_IMAGE_DATA_URL_RE.test(trimmed)) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function pickAllowedFields(table, input) {
  const allowed = TABLE_COLUMNS[table];
  if (!allowed || !input || typeof input !== 'object' || Array.isArray(input)) {
    return null;
  }
  const clean = {};
  for (const [key, value] of Object.entries(input)) {
    if (allowed.has(key) && value !== undefined) {
      clean[key] = value;
    }
  }
  return clean;
}

function parseNumericId(raw) {
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) return null;
  const num = Number(raw);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

async function sbInsertSafe(table, payload, selectSingle = true) {
  if (!supabase) return { data: null, error: new Error('Supabase not configured') };
  const cleanPayload = { ...payload };
  for (let attempt = 0; attempt < 8; attempt++) {
    const query = supabase.from(table).insert(cleanPayload);
    const res = selectSingle ? await query.select().single() : await query;
    if (!res.error) return res;
    const msg = String(res.error.message || '');
    const missingColMatch =
      msg.match(/Could not find the '([^']+)' column/i) ||
      msg.match(/column "([^"]+)" of relation/i);
    if (
      missingColMatch &&
      missingColMatch[1] &&
      Object.prototype.hasOwnProperty.call(cleanPayload, missingColMatch[1])
    ) {
      delete cleanPayload[missingColMatch[1]];
      continue;
    }
    return res;
  }
  return { data: null, error: new Error('Max retries reached') };
}

async function sbUpdateSafe(table, payload, matchCol, matchVal) {
  if (!supabase) return { data: null, error: new Error('Supabase not configured') };
  const cleanPayload = { ...payload };
  for (let attempt = 0; attempt < 8; attempt++) {
    const res = await supabase.from(table).update(cleanPayload).eq(matchCol, matchVal);
    if (!res.error) return res;
    const msg = String(res.error.message || '');
    const missingColMatch =
      msg.match(/Could not find the '([^']+)' column/i) ||
      msg.match(/column "([^"]+)" of relation/i);
    if (
      missingColMatch &&
      missingColMatch[1] &&
      Object.prototype.hasOwnProperty.call(cleanPayload, missingColMatch[1])
    ) {
      delete cleanPayload[missingColMatch[1]];
      continue;
    }
    return res;
  }
  return { data: null, error: new Error('Max retries reached') };
}

function isExamActive(ex) {
  if (!ex) return false;
  if (ex.exam_settings && typeof ex.exam_settings.isActive === 'boolean') {
    return ex.exam_settings.isActive;
  }
  if (typeof ex.is_active === 'boolean') return ex.is_active;
  return true;
}

// =============================================================================
// 4. API ROUTES — HEALTH, AUTH & SUPABASE DATABASE PROXY
// =============================================================================
app.get('/api/db/health', async (_req, res) => {
  if (!supabase) {
    return res.json({
      configured: false,
      connected: false,
      reason: 'missing_env'
    });
  }

  try {
    const { error } = await supabase.from('users').select('id').limit(1);
    if (!error) {
      return res.json({
        configured: true,
        connected: true,
        reason: 'ok'
      });
    }
    const code = String(error.code || '');
    const msg = String(error.message || '');
    if (code === 'PGRST205' || /Could not find the table/i.test(msg)) {
      return res.json({
        configured: true,
        connected: false,
        reason: 'missing_tables'
      });
    }
    return res.json({
      configured: true,
      connected: false,
      reason: 'connection_error'
    });
  } catch {
    return res.json({
      configured: true,
      connected: false,
      reason: 'connection_error'
    });
  }
});

app.post('/api/auth/login', async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured', reason: 'missing_env' });
  }

  const identifier = String(req.body?.identifier || '').trim();
  const password = String(req.body?.password || '').trim();

  if (!identifier || !password) {
    return res.status(400).json({ error: 'Username/NISN dan password wajib diisi.' });
  }

  try {
    const { data: users, error } = await supabase
      .from('users')
      .select('*')
      .ilike('identifier', identifier)
      .limit(5);

    if (error) {
      const code = String(error.code || '');
      if (code === 'PGRST205') {
        return res.status(503).json({ error: 'Tabel Supabase belum dibuat.', reason: 'missing_tables' });
      }
      return res.status(500).json({ error: 'Gagal menghubungi database Supabase.' });
    }

    const matched = (users || []).find(
      (u) => String(u.identifier || '').toLowerCase() === identifier.toLowerCase()
    );

    if (!matched || !verifyPassword(password, matched.password)) {
      return res.status(401).json({ error: 'Username / NISN atau password salah. Silakan periksa kembali.' });
    }

    if (matched.is_active === false) {
      return res.status(403).json({ error: 'Akun Anda sedang dinonaktifkan oleh Admin sekolah.' });
    }

    const sessionId = `sess_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const updatePayload = { active_session_id: sessionId };

    // Upgrade legacy plaintext password to scrypt hash automatically on login
    if (typeof matched.password === 'string' && !matched.password.startsWith('scrypt$')) {
      updatePayload.password = hashPassword(password);
    }

    await sbUpdateSafe('users', updatePayload, 'id', matched.id);
    matched.active_session_id = sessionId;

    const safeUser = sanitizeUser(matched);
    const token = createAuthToken(safeUser);
    return res.json({ token, user: safeUser });
  } catch {
    return res.status(500).json({ error: 'Terjadi kesalahan saat proses login.' });
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    if (supabase && req.authUser?.id) {
      await sbUpdateSafe('users', { active_session_id: null }, 'id', req.authUser.id);
    }
  } finally {
    authSessions.delete(req.authToken);
  }
  return res.json({ ok: true });
});

app.get('/api/db/sync', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }

  const requestedTable = String(req.query.table || 'all').trim();
  if (requestedTable !== 'all' && !ALLOWED_TABLES.has(requestedTable)) {
    return res.status(400).json({ error: 'Invalid table name' });
  }

  try {
    const role = req.authUser.role;
    const pullAll = requestedTable === 'all';
    const [uRes, qRes, eRes, sRes, vRes] = await Promise.all([
      pullAll || requestedTable === 'users'
        ? supabase.from('users').select('*').order('id', { ascending: true })
        : Promise.resolve({ data: null }),
      pullAll || requestedTable === 'questions'
        ? supabase.from('questions').select('*').order('id', { ascending: true })
        : Promise.resolve({ data: null }),
      pullAll || requestedTable === 'exams'
        ? supabase.from('exams').select('*').order('id', { ascending: true })
        : Promise.resolve({ data: null }),
      pullAll || requestedTable === 'exam_sessions'
        ? supabase.from('exam_sessions').select('*').order('id', { ascending: false })
        : Promise.resolve({ data: null }),
      pullAll || requestedTable === 'violation_logs'
        ? supabase.from('violation_logs').select('*').order('id', { ascending: false })
        : Promise.resolve({ data: null })
    ]);

    const pulledAt = new Date().toISOString();
    const safeUsers = Array.isArray(uRes.data) ? uRes.data.map(sanitizeUser) : null;

    if (role === 'siswa') {
      const studentClass = String(req.authUser.class_name || '').trim().toLowerCase();
      const visibleUsers = safeUsers
        ? safeUsers.filter((u) => u.role === 'guru' || String(u.identifier) === String(req.authUser.identifier))
        : undefined;
      const visibleExams = Array.isArray(eRes.data)
        ? eRes.data.filter((ex) => {
            if (!isExamActive(ex)) return false;
            const target = String(ex.class_name || '').trim().toLowerCase();
            return !target || target === 'semua' || target === 'all' || target === studentClass;
          })
        : undefined;
      const ownSessions = Array.isArray(sRes.data)
        ? sRes.data.filter((s) => String(s.student_nisn) === String(req.authUser.identifier))
        : undefined;
      const ownViolations = Array.isArray(vRes.data)
        ? vRes.data.filter((v) => String(v.student_nisn) === String(req.authUser.identifier))
        : undefined;
      return res.json({
        table: requestedTable,
        pulledAt,
        ...(visibleUsers !== undefined ? { users: visibleUsers } : {}),
        ...(Array.isArray(qRes.data) ? { questions: qRes.data } : {}),
        ...(visibleExams !== undefined ? { exams: visibleExams } : {}),
        ...(ownSessions !== undefined ? { sessions: ownSessions } : {}),
        ...(ownViolations !== undefined ? { violationLogs: ownViolations } : {})
      });
    }

    const payload = {
      table: requestedTable,
      pulledAt
    };
    if (safeUsers !== null) payload.users = safeUsers;
    if (Array.isArray(qRes.data)) payload.questions = qRes.data;
    if (Array.isArray(eRes.data)) payload.exams = eRes.data;
    if (Array.isArray(sRes.data)) payload.sessions = sRes.data;
    if (Array.isArray(vRes.data)) payload.violationLogs = vRes.data;

    return res.json(payload);
  } catch {
    return res.status(500).json({ error: 'Gagal memuat data dari Supabase.' });
  }
});

app.post('/api/db/push', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }

  const role = req.authUser.role;
  if (role !== 'guru' && role !== 'admin') {
    return res.status(403).json({ error: 'Hanya Guru atau Admin yang dapat mengirim data ke Supabase.' });
  }

  const requestedTable = String(req.body?.table || 'all').trim();
  if (requestedTable !== 'all' && !ALLOWED_TABLES.has(requestedTable)) {
    return res.status(400).json({ error: 'Nama tabel tidak valid.' });
  }

  const inputData = req.body?.data && typeof req.body.data === 'object' ? req.body.data : {};
  const MAX_ROWS_PER_TABLE = 500;
  const pushAll = requestedTable === 'all';

  const summary = {
    users: { inserted: 0, updated: 0, skipped: 0 },
    questions: { inserted: 0, updated: 0, skipped: 0 },
    exams: { inserted: 0, updated: 0, skipped: 0 },
    exam_sessions: { inserted: 0, updated: 0, skipped: 0 },
    violation_logs: { inserted: 0, updated: 0, skipped: 0 }
  };

  try {
    const [uExist, qExist, eExist, sExist, vExist] = await Promise.all([
      supabase.from('users').select('id, identifier, role'),
      supabase.from('questions').select('id'),
      supabase.from('exams').select('id'),
      supabase.from('exam_sessions').select('id'),
      supabase.from('violation_logs').select('id')
    ]);

    const existingUsersByIdentifier = new Map();
    const existingUserIds = new Set();
    (uExist.data || []).forEach((u) => {
      existingUsersByIdentifier.set(String(u.identifier), u);
      existingUserIds.add(Number(u.id));
    });
    const existingQuestionIds = new Set((qExist.data || []).map((r) => Number(r.id)));
    const existingExamIds = new Set((eExist.data || []).map((r) => Number(r.id)));
    const existingSessionIds = new Set((sExist.data || []).map((r) => Number(r.id)));
    const existingViolationIds = new Set((vExist.data || []).map((r) => Number(r.id)));

    const userIdMap = new Map();
    const questionIdMap = new Map();
    const examIdMap = new Map();

    // 1. Push Users
    if (pushAll || requestedTable === 'users') {
      const rows = Array.isArray(inputData.users) ? inputData.users.slice(0, MAX_ROWS_PER_TABLE) : [];
      for (const raw of rows) {
        const clean = pickAllowedFields('users', raw);
        const identifier = String(clean?.identifier || '').trim();
        const name = String(clean?.name || '').trim();
        if (!clean || !identifier || !name) {
          summary.users.skipped += 1;
          continue;
        }
        const incomingRole = String(clean.role || 'siswa').trim();
        if (!['admin', 'guru', 'siswa'].includes(incomingRole)) {
          summary.users.skipped += 1;
          continue;
        }

        const existing = existingUsersByIdentifier.get(identifier);
        if (role === 'guru') {
          if (incomingRole !== 'siswa' || (existing && existing.role !== 'siswa')) {
            summary.users.skipped += 1;
            continue;
          }
          clean.role = 'siswa';
        } else {
          clean.role = incomingRole;
        }

        const rawPwd = typeof clean.password === 'string' ? clean.password.trim() : '';
        if (existing) {
          const updatePayload = {
            name: clean.name,
            class_name: clean.class_name ?? '',
            proctor_name: clean.proctor_name ?? '',
            is_active: clean.is_active !== false
          };
          if (role === 'admin') updatePayload.role = clean.role;
          if (rawPwd && !rawPwd.startsWith('scrypt$')) {
            updatePayload.password = hashPassword(rawPwd);
          }
          const { error } = await sbUpdateSafe('users', updatePayload, 'id', existing.id);
          if (error) {
            summary.users.skipped += 1;
          } else {
            summary.users.updated += 1;
            if (raw?.id !== undefined) userIdMap.set(String(raw.id), Number(existing.id));
          }
        } else {
          if (!rawPwd || rawPwd.startsWith('scrypt$')) {
            summary.users.skipped += 1;
            continue;
          }
          const insertPayload = {
            role: clean.role,
            identifier,
            password: hashPassword(rawPwd),
            name,
            class_name: clean.class_name ?? '',
            proctor_name: clean.proctor_name ?? '',
            is_active: clean.is_active !== false
          };
          const { data, error } = await sbInsertSafe('users', insertPayload, true);
          if (error || !data?.id) {
            summary.users.skipped += 1;
          } else {
            summary.users.inserted += 1;
            existingUsersByIdentifier.set(identifier, { id: data.id, identifier, role: clean.role });
            existingUserIds.add(Number(data.id));
            if (raw?.id !== undefined) userIdMap.set(String(raw.id), Number(data.id));
          }
        }
      }
    }

    // 2. Push Questions
    if (pushAll || requestedTable === 'questions') {
      const rows = Array.isArray(inputData.questions) ? inputData.questions.slice(0, MAX_ROWS_PER_TABLE) : [];
      for (const raw of rows) {
        const clean = pickAllowedFields('questions', raw);
        if (!clean || !String(clean.question_text || '').trim() || !String(clean.subject || '').trim()) {
          summary.questions.skipped += 1;
          continue;
        }
        if (!isSafeImageUrl(clean.image_url)) {
          summary.questions.skipped += 1;
          continue;
        }
        const numId = parseNumericId(String(raw?.id ?? ''));
        if (numId && existingQuestionIds.has(numId)) {
          const { error } = await sbUpdateSafe('questions', clean, 'id', numId);
          if (error) {
            summary.questions.skipped += 1;
          } else {
            summary.questions.updated += 1;
            questionIdMap.set(String(raw.id), numId);
          }
        } else {
          const { data, error } = await sbInsertSafe('questions', clean, true);
          if (error || !data?.id) {
            summary.questions.skipped += 1;
          } else {
            summary.questions.inserted += 1;
            existingQuestionIds.add(Number(data.id));
            if (raw?.id !== undefined) questionIdMap.set(String(raw.id), Number(data.id));
          }
        }
      }
    }

    // 3. Push Exams
    if (pushAll || requestedTable === 'exams') {
      const rows = Array.isArray(inputData.exams) ? inputData.exams.slice(0, MAX_ROWS_PER_TABLE) : [];
      for (const raw of rows) {
        const clean = pickAllowedFields('exams', raw);
        if (!clean || !String(clean.title || '').trim() || !String(clean.subject || '').trim() || !String(clean.token || '').trim()) {
          summary.exams.skipped += 1;
          continue;
        }
        if (Array.isArray(clean.question_ids)) {
          clean.question_ids = clean.question_ids.map((qid) => {
            const mapped = questionIdMap.get(String(qid));
            return mapped !== undefined ? mapped : qid;
          });
        }
        const numId = parseNumericId(String(raw?.id ?? ''));
        if (numId && existingExamIds.has(numId)) {
          const { error } = await sbUpdateSafe('exams', clean, 'id', numId);
          if (error) {
            summary.exams.skipped += 1;
          } else {
            summary.exams.updated += 1;
            examIdMap.set(String(raw.id), numId);
          }
        } else {
          const { data, error } = await sbInsertSafe('exams', clean, true);
          if (error || !data?.id) {
            summary.exams.skipped += 1;
          } else {
            summary.exams.inserted += 1;
            existingExamIds.add(Number(data.id));
            if (raw?.id !== undefined) examIdMap.set(String(raw.id), Number(data.id));
          }
        }
      }
    }

    // 4. Push Exam Sessions
    if (pushAll || requestedTable === 'exam_sessions') {
      const rows = Array.isArray(inputData.sessions) ? inputData.sessions.slice(0, MAX_ROWS_PER_TABLE) : [];
      for (const raw of rows) {
        const clean = pickAllowedFields('exam_sessions', raw);
        const nisn = String(clean?.student_nisn || '').trim();
        const sName = String(clean?.student_name || '').trim();
        if (!clean || !nisn || !sName) {
          summary.exam_sessions.skipped += 1;
          continue;
        }
        if (clean.exam_id !== undefined && clean.exam_id !== null) {
          const remappedExam = examIdMap.get(String(clean.exam_id)) ?? Number(clean.exam_id);
          clean.exam_id = existingExamIds.has(Number(remappedExam)) ? Number(remappedExam) : null;
        }
        const mappedStudent =
          (clean.student_id !== undefined && clean.student_id !== null
            ? userIdMap.get(String(clean.student_id)) ?? Number(clean.student_id)
            : null) ?? existingUsersByIdentifier.get(nisn)?.id ?? null;
        clean.student_id = mappedStudent && existingUserIds.has(Number(mappedStudent)) ? Number(mappedStudent) : null;

        const numId = parseNumericId(String(raw?.id ?? ''));
        if (numId && existingSessionIds.has(numId)) {
          const { error } = await sbUpdateSafe('exam_sessions', clean, 'id', numId);
          if (error) summary.exam_sessions.skipped += 1;
          else summary.exam_sessions.updated += 1;
        } else {
          const { data, error } = await sbInsertSafe('exam_sessions', clean, true);
          if (error || !data?.id) {
            summary.exam_sessions.skipped += 1;
          } else {
            summary.exam_sessions.inserted += 1;
            existingSessionIds.add(Number(data.id));
          }
        }
      }
    }

    // 5. Push Violation Logs
    if (pushAll || requestedTable === 'violation_logs') {
      const rows = Array.isArray(inputData.violationLogs) ? inputData.violationLogs.slice(0, MAX_ROWS_PER_TABLE) : [];
      for (const raw of rows) {
        const clean = pickAllowedFields('violation_logs', raw);
        if (!clean || !String(clean.student_nisn || '').trim() || !String(clean.student_name || '').trim() || !String(clean.violation_type || '').trim()) {
          summary.violation_logs.skipped += 1;
          continue;
        }
        if (clean.exam_id !== undefined && clean.exam_id !== null) {
          const remappedExam = examIdMap.get(String(clean.exam_id)) ?? Number(clean.exam_id);
          clean.exam_id = existingExamIds.has(Number(remappedExam)) ? Number(remappedExam) : null;
        }
        const numId = parseNumericId(String(raw?.id ?? ''));
        if (numId && existingViolationIds.has(numId)) {
          const { error } = await sbUpdateSafe('violation_logs', clean, 'id', numId);
          if (error) summary.violation_logs.skipped += 1;
          else summary.violation_logs.updated += 1;
        } else {
          const { data, error } = await sbInsertSafe('violation_logs', clean, true);
          if (error || !data?.id) {
            summary.violation_logs.skipped += 1;
          } else {
            summary.violation_logs.inserted += 1;
            existingViolationIds.add(Number(data.id));
          }
        }
      }
    }

    const totalInserted = Object.values(summary).reduce((acc, s) => acc + s.inserted, 0);
    const totalUpdated = Object.values(summary).reduce((acc, s) => acc + s.updated, 0);
    const totalSkipped = Object.values(summary).reduce((acc, s) => acc + s.skipped, 0);

    return res.json({
      table: requestedTable,
      pushedAt: new Date().toISOString(),
      summary,
      totalInserted,
      totalUpdated,
      totalSkipped,
      totalSent: totalInserted + totalUpdated
    });
  } catch {
    return res.status(500).json({ error: 'Gagal mengirim data ke Supabase.' });
  }
});

app.post('/api/db/:table', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }

  const { table } = req.params;
  if (!ALLOWED_TABLES.has(table)) {
    return res.status(400).json({ error: 'Invalid table name' });
  }

  const role = req.authUser.role;
  const cleanPayload = pickAllowedFields(table, req.body);
  if (!cleanPayload || Object.keys(cleanPayload).length === 0) {
    return res.status(400).json({ error: 'Invalid payload' });
  }

  // Role-based access control
  if (table === 'questions' || table === 'exams') {
    if (role !== 'guru' && role !== 'admin') {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (table === 'questions' && !isSafeImageUrl(cleanPayload.image_url)) {
      return res.status(400).json({ error: 'Invalid image URL' });
    }
  } else if (table === 'users') {
    if (role === 'siswa') {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (role === 'guru' && cleanPayload.role && cleanPayload.role !== 'siswa') {
      return res.status(403).json({ error: 'Guru hanya dapat menambahkan akun siswa.' });
    }
    if (!cleanPayload.password) {
      return res.status(400).json({ error: 'Password wajib diisi.' });
    }
    cleanPayload.password = hashPassword(cleanPayload.password);
  } else if (table === 'exam_sessions') {
    if (role === 'siswa') {
      cleanPayload.student_nisn = req.authUser.identifier;
      cleanPayload.student_id = req.authUser.id;
      cleanPayload.student_name = req.authUser.name;
      cleanPayload.class_name = req.authUser.class_name || cleanPayload.class_name || '';
      delete cleanPayload.essay_scores;
      delete cleanPayload.essay_notes;
    }
  } else if (table === 'violation_logs') {
    if (role === 'siswa') {
      cleanPayload.student_nisn = req.authUser.identifier;
      cleanPayload.student_name = req.authUser.name;
      cleanPayload.class_name = req.authUser.class_name || cleanPayload.class_name || '';
    }
  }

  const selectSingle = req.query.selectSingle !== 'false';
  const result = await sbInsertSafe(table, cleanPayload, selectSingle);
  if (result.error) {
    return res.status(400).json({ error: result.error.message || 'Insert failed' });
  }

  const data = table === 'users' && result.data ? sanitizeUser(result.data) : result.data;
  return res.status(201).json({ data });
});

app.patch('/api/db/:table/:id', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }

  const { table, id } = req.params;
  if (!ALLOWED_TABLES.has(table)) {
    return res.status(400).json({ error: 'Invalid table name' });
  }

  const numericId = parseNumericId(id);
  if (!numericId) {
    return res.status(400).json({ error: 'Invalid record ID' });
  }

  const role = req.authUser.role;
  const cleanPayload = pickAllowedFields(table, req.body);
  if (!cleanPayload || Object.keys(cleanPayload).length === 0) {
    return res.status(400).json({ error: 'Invalid payload' });
  }

  // Role-based access control & ownership checks
  if (table === 'questions' || table === 'exams' || table === 'violation_logs') {
    if (role !== 'guru' && role !== 'admin') {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (table === 'questions' && Object.prototype.hasOwnProperty.call(cleanPayload, 'image_url')) {
      if (!isSafeImageUrl(cleanPayload.image_url)) {
        return res.status(400).json({ error: 'Invalid image URL' });
      }
    }
  } else if (table === 'users') {
    if (role === 'siswa') {
      if (Number(req.authUser.id) !== numericId) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      // Students may only update their own active_session_id
      for (const k of Object.keys(cleanPayload)) {
        if (k !== 'active_session_id') delete cleanPayload[k];
      }
    } else if (role === 'guru') {
      const { data: targetUser } = await supabase
        .from('users')
        .select('id, role')
        .eq('id', numericId)
        .single();
      const isSelf = Number(req.authUser.id) === numericId;
      const isStudent = targetUser && targetUser.role === 'siswa';
      if (!isSelf && !isStudent) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (isSelf) {
        delete cleanPayload.role;
        delete cleanPayload.is_active;
      }
    }

    if (Object.prototype.hasOwnProperty.call(cleanPayload, 'password')) {
      if (String(cleanPayload.password || '').trim()) {
        cleanPayload.password = hashPassword(cleanPayload.password);
      } else {
        delete cleanPayload.password;
      }
    }

    if (Object.keys(cleanPayload).length === 0) {
      return res.json({ ok: true });
    }
  } else if (table === 'exam_sessions') {
    if (role === 'siswa') {
      const { data: existing } = await supabase
        .from('exam_sessions')
        .select('id, student_nisn')
        .eq('id', numericId)
        .single();
      if (!existing || String(existing.student_nisn) !== String(req.authUser.identifier)) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      delete cleanPayload.essay_scores;
      delete cleanPayload.essay_notes;
      delete cleanPayload.student_nisn;
      delete cleanPayload.student_id;
    }
  }

  const result = await sbUpdateSafe(table, cleanPayload, 'id', numericId);
  if (result.error) {
    return res.status(400).json({ error: result.error.message || 'Update failed' });
  }

  return res.json({ ok: true });
});

app.delete('/api/db/:table/:id', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }

  const { table, id } = req.params;
  if (!ALLOWED_TABLES.has(table)) {
    return res.status(400).json({ error: 'Invalid table name' });
  }

  const numericId = parseNumericId(id);
  if (!numericId) {
    return res.status(400).json({ error: 'Invalid record ID' });
  }

  const role = req.authUser.role;
  if (role !== 'guru' && role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  if (table === 'users' && role === 'guru') {
    const { data: targetUser } = await supabase
      .from('users')
      .select('id, role')
      .eq('id', numericId)
      .single();
    if (!targetUser || targetUser.role !== 'siswa') {
      return res.status(403).json({ error: 'Forbidden' });
    }
  }

  const { error } = await supabase.from(table).delete().eq('id', numericId);
  if (error) {
    return res.status(400).json({ error: error.message || 'Delete failed' });
  }

  return res.json({ ok: true });
});

app.post('/api/db/storage/question-images', requireAuth, async (req, res) => {
  if (!supabase) {
    return res.status(503).json({ error: 'Supabase not configured' });
  }
  if (req.authUser.role !== 'guru' && req.authUser.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const dataUrl = String(req.body?.dataUrl || '');
  const match = dataUrl.match(/^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
  if (!match) {
    return res.status(400).json({ error: 'Format gambar tidak valid (gunakan PNG/JPG/WEBP/GIF).' });
  }

  const mimeType = match[1].toLowerCase();
  const extMap = {
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/webp': 'webp',
    'image/gif': 'gif'
  };
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length > 5 * 1024 * 1024) {
    return res.status(400).json({ error: 'Ukuran gambar maksimal 5 MB.' });
  }

  const safeName = `q_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${extMap[mimeType] || 'png'}`;
  const { error } = await supabase.storage
    .from('question-images')
    .upload(safeName, buffer, { contentType: mimeType, upsert: false });

  if (error) {
    return res.status(400).json({ error: error.message || 'Upload failed' });
  }

  const { data } = supabase.storage.from('question-images').getPublicUrl(safeName);
  return res.json({ publicUrl: data?.publicUrl || '' });
});

// =============================================================================
// 5. STATIC FRONTEND ROUTES
// =============================================================================
app.use(express.static(path.join(__dirname, 'public')));

app.get(['/', '/index.html'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT}`);
});
