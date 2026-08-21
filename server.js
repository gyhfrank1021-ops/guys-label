// server.js - Guys label 作品展示站后端（零依赖 Node，含注册/登录/权限/个人作品）
// 功能：静态托管前端 + 认证(注册/登录/me) + 用户公开信息 + /api/works 增删改查(门禁/个人过滤) + /uploads 媒体
// 存储：data/works.json(作品) data/users.json(用户) data/.secret(令牌签名密钥)
// 安全：密码 scrypt+salt 哈希；登录令牌 HMAC 无状态签名(30天有效)

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOADS_DIR = path.join(ROOT, 'uploads');
const DATA_FILE = path.join(DATA_DIR, 'works.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SECRET_FILE = path.join(DATA_DIR, '.secret');
const PORT = process.env.PORT || 3000;

const MAX_USERS = 50;
const TOKEN_TTL = 1000 * 60 * 60 * 24 * 30;
// ===== 存储限制（环境变量可覆盖，单位 MB）=====
const MAX_IMAGE_MB = Number(process.env.MAX_IMAGE_MB) || 10;
const MAX_VIDEO_MB = Number(process.env.MAX_VIDEO_MB) || 50;
const QUOTA_PER_USER_MB = Number(process.env.QUOTA_PER_USER_MB) || 200;
const QUOTA_TOTAL_MB = Number(process.env.QUOTA_TOTAL_MB) || 2560;
const MAX_WORKS_PER_USER = Number(process.env.MAX_WORKS_PER_USER) || 30;
const MAX_IMAGE = MAX_IMAGE_MB * 1024 * 1024;
const MAX_VIDEO = MAX_VIDEO_MB * 1024 * 1024;
const QUOTA_PER_USER = QUOTA_PER_USER_MB * 1024 * 1024;
const QUOTA_TOTAL = QUOTA_TOTAL_MB * 1024 * 1024;
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD = 'admin888';

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// ===== 令牌密钥（持久化，跨重启/休眠有效）=====
let SECRET = null;
function ensureSecret() {
  if (fs.existsSync(SECRET_FILE)) {
    SECRET = fs.readFileSync(SECRET_FILE, 'utf8').trim();
  } else {
    SECRET = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(SECRET_FILE, SECRET);
  }
}

// ===== 密码哈希 =====
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function verifyPassword(pw, stored) {
  const [salt, hash] = (stored || '').split(':');
  if (!salt || !hash) return false;
  const h = crypto.scryptSync(pw, salt, 64).toString('hex');
  return h === hash;
}

// ===== 令牌（无状态 HMAC 签名）=====
function makeToken(userId) {
  const expiry = Date.now() + TOKEN_TTL;
  const payload = userId + '.' + expiry;
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
  return payload + '.' + sig;
}
function verifyToken(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [uid, exp, sig] = parts;
  const expect = crypto.createHmac('sha256', SECRET).update(uid + '.' + exp).digest('hex');
  if (sig !== expect) return null;
  if (Date.now() > Number(exp)) return null;
  return uid;
}

// ===== 数据读写 =====
function readWorks() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    return raw ? JSON.parse(raw) : [];
  } catch (e) {
    return [];
  }
}
function writeWorks(arr) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(arr, null, 2));
}
function readUsers() {
  try {
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    return raw ? JSON.parse(raw) : [];
  } catch (e) {
    return [];
  }
}
function writeUsers(arr) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(arr, null, 2));
}

// ===== 浏览统计（data/stats.json）=====
const STATS_FILE = path.join(DATA_DIR, 'stats.json');
function readStats() {
  try {
    const raw = fs.readFileSync(STATS_FILE, 'utf8');
    return raw ? JSON.parse(raw) : { total: 0, days: {} };
  } catch (e) {
    return { total: 0, days: {} };
  }
}
function writeStats(s) {
  fs.writeFileSync(STATS_FILE, JSON.stringify(s));
}
function trackView() {
  const s = readStats();
  const today = new Date().toISOString().slice(0, 10);
  s.total = (s.total || 0) + 1;
  s.days = s.days || {};
  s.days[today] = (s.days[today] || 0) + 1;
  writeStats(s);
}
function ensureAdmin() {
  const users = readUsers();
  if (!users.find((u) => u.role === 'admin')) {
    users.push({
      id: crypto.randomBytes(6).toString('hex'),
      username: ADMIN_USERNAME,
      nickname: '管理员',
      pw: hashPassword(ADMIN_PASSWORD),
      role: 'admin',
      createdAt: Date.now(),
    });
    writeUsers(users);
    console.log('[init] 已创建管理员账号  ' + ADMIN_USERNAME + ' / ' + ADMIN_PASSWORD + '  （请尽快修改密码）');
  }
}
function publicUser(u) {
  return { id: u.id, username: u.username, nickname: u.nickname, role: u.role, avatar: u.avatar || null };
}

// ===== 媒体落盘 =====
function saveBase64(dataUrl, kind) {
  const m = /^data:(.+?);base64,(.+)$/.exec(dataUrl);
  if (!m) throw new Error('无效的媒体数据');
  const mime = m[1];
  const buf = Buffer.from(m[2], 'base64');
  const isVideo = mime.startsWith('video/');
  const isImage = mime.startsWith('image/');
  if (isVideo && buf.length > MAX_VIDEO) throw new Error('视频过大（上限 ' + MAX_VIDEO_MB + 'MB）');
  if (isImage && buf.length > MAX_IMAGE) throw new Error('图片过大（上限 ' + MAX_IMAGE_MB + 'MB）');
  if (kind === 'cover' && !isImage) throw new Error('封面仅支持图片');
  let ext = (mime.split('/')[1] || 'bin').replace('+xml', '').replace('jpeg', 'jpg');
  const name = crypto.randomBytes(10).toString('hex') + '.' + ext;
  fs.writeFileSync(path.join(UPLOADS_DIR, name), buf);
  return { src: '/uploads/' + name, size: buf.length };
}
function delFile(rel) {
  if (!rel || !rel.startsWith('/uploads/')) return;
  const p = path.join(UPLOADS_DIR, path.basename(rel));
  try {
    fs.unlinkSync(p);
  } catch (e) {}
}

// ===== 存储配额工具 =====
function dataUrlSize(dataUrl) {
  if (!dataUrl) return 0;
  const m = /^data:(.+?);base64,(.+)$/.exec(String(dataUrl));
  if (!m) return 0;
  return Buffer.from(m[2], 'base64').length;
}
// 媒体总字节数（多图按 images 求和，单文件按 size）
function mediaSize(m) {
  if (!m) return 0;
  if (Array.isArray(m.images)) return m.images.reduce((s, im) => s + (im.size || 0), 0);
  return m.size || 0;
}
function workSize(w) {
  if (!w) return 0;
  return mediaSize(w.media) + (w.coverSize || 0);
}
function delMediaFiles(m) {
  if (!m) return;
  if (Array.isArray(m.images)) m.images.forEach((im) => delFile(im.src));
  else delFile(m.src);
}
function delWorkFiles(w) {
  if (!w) return;
  delMediaFiles(w.media);
  delFile(w.cover);
}
function quotaOf(u) {
  const works = readWorks();
  const mine = works.filter((w) => w.createdBy === u.id);
  const used = mine.reduce((s, w) => s + workSize(w), 0);
  return {
    perUserMB: QUOTA_PER_USER_MB,
    maxWorks: MAX_WORKS_PER_USER,
    count: mine.length,
    usedMB: Math.round((used / 1048576) * 10) / 10,
  };
}

// ===== 工具 =====
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 80 * 1024 * 1024) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      data += chunk;
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function fail(res, code, msg) {
  sendJson(res, code || 400, { error: msg });
}
function authUser(req) {
  const h = req.headers['authorization'] || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : h;
  const uid = verifyToken(token);
  if (!uid) return null;
  return readUsers().find((u) => u.id === uid) || null;
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.ico': 'image/x-icon',
};

// ===== 服务器 =====
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;

  // ===== 认证 API =====
  if (pathname === '/api/auth/register' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const username = String(body.username || '').trim();
      const nickname = String(body.nickname || '').trim();
      const password = String(body.password || '');
      if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
        return fail(res, 400, '用户名需为 3-20 位字母/数字/下划线');
      if (nickname.length < 1 || nickname.length > 20)
        return fail(res, 400, '昵称需为 1-20 个字符');
      if (password.length < 6) return fail(res, 400, '密码至少 6 位');
      const users = readUsers();
      if (users.find((u) => u.username === username)) return fail(res, 409, '用户名已存在');
      const userCount = users.filter((u) => u.role !== 'admin').length;
      if (userCount >= MAX_USERS) return fail(res, 403, '注册人数已达上限（' + MAX_USERS + ' 人）');
      const user = {
        id: crypto.randomBytes(6).toString('hex'),
        username,
        nickname,
        pw: hashPassword(password),
        role: 'user',
        createdAt: Date.now(),
      };
      users.push(user);
      writeUsers(users);
      return sendJson(res, 201, { token: makeToken(user.id), user: publicUser(user), quota: quotaOf(user) });
    } catch (e) {
      return fail(res, 400, e.message);
    }
  }

  if (pathname === '/api/auth/login' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      const user = readUsers().find((u) => u.username === username);
      if (!user || !verifyPassword(password, user.pw)) return fail(res, 401, '用户名或密码错误');
      return sendJson(res, 200, { token: makeToken(user.id), user: publicUser(user), quota: quotaOf(user) });
    } catch (e) {
      return fail(res, 400, e.message);
    }
  }

  if (pathname === '/api/auth/me' && req.method === 'GET') {
    const u = authUser(req);
    if (!u) return fail(res, 401, '未登录或登录已失效');
    return sendJson(res, 200, { user: publicUser(u), quota: quotaOf(u) });
  }

  // 修改密码（登录后可操作；旧密码校验 + 新密码哈希）
  if (pathname === '/api/auth/change-password' && req.method === 'POST') {
    try {
      const u = authUser(req);
      if (!u) return fail(res, 401, '请先登录');
      const body = await readJsonBody(req);
      const oldPw = String(body.oldPassword || '');
      const newPw = String(body.newPassword || '');
      if (!verifyPassword(oldPw, u.pw)) return fail(res, 400, '原密码不正确');
      if (newPw.length < 6) return fail(res, 400, '新密码至少 6 位');
      if (oldPw === newPw) return fail(res, 400, '新密码不能与原密码相同');
      const users = readUsers();
      const idx = users.findIndex((x) => x.id === u.id);
      if (idx < 0) return fail(res, 404, '用户不存在');
      users[idx].pw = hashPassword(newPw);
      writeUsers(users);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return fail(res, 400, e.message);
    }
  }

  // 上传/更换头像（登录后；仅图片，替换时清理旧文件）
  if (pathname === '/api/auth/avatar' && req.method === 'POST') {
    try {
      const u = authUser(req);
      if (!u) return fail(res, 401, '请先登录');
      const body = await readJsonBody(req);
      const dataUrl = String(body.dataUrl || '');
      if (!dataUrl.startsWith('data:image/')) return fail(res, 400, '头像仅支持图片文件');
      const saved = saveBase64(dataUrl, 'cover'); // kind='cover' 强制图片校验
      const users = readUsers();
      const idx = users.findIndex((x) => x.id === u.id);
      if (idx < 0) return fail(res, 404, '用户不存在');
      if (users[idx].avatar) delFile(users[idx].avatar); // 替换旧头像
      users[idx].avatar = saved.src;
      writeUsers(users);
      return sendJson(res, 200, { avatar: saved.src });
    } catch (e) {
      return fail(res, 400, e.message);
    }
  }

  // 修改昵称（登录后；1-20 字符）
  if (pathname === '/api/auth/nickname' && req.method === 'POST') {
    try {
      const u = authUser(req);
      if (!u) return fail(res, 401, '请先登录');
      const body = await readJsonBody(req);
      const nickname = String(body.nickname || '').trim();
      if (nickname.length < 1 || nickname.length > 20) return fail(res, 400, '昵称需为 1-20 个字符');
      const users = readUsers();
      const idx = users.findIndex((x) => x.id === u.id);
      if (idx < 0) return fail(res, 404, '用户不存在');
      users[idx].nickname = nickname;
      writeUsers(users);
      // 历史作品同步改名（author 按作者快照，改昵称后批量更新）
      const works = readWorks();
      let changed = 0;
      works.forEach((w) => {
        if (w.createdBy === u.id) {
          w.author = nickname;
          changed++;
        }
      });
      if (changed) writeWorks(works);
      return sendJson(res, 200, { user: publicUser(users[idx]), updatedWorks: changed });
    } catch (e) {
      return fail(res, 400, e.message);
    }
  }

  // 剩余可注册名额（公开，无需登录）
  if (pathname === '/api/auth/slots' && req.method === 'GET') {
    const users = readUsers();
    const used = users.filter((u) => u.role !== 'admin').length;
    return sendJson(res, 200, {
      max: MAX_USERS,
      registered: used,
      remaining: Math.max(0, MAX_USERS - used),
    });
  }

  // 用户公开信息（公开可查，游客也能看作者主页）
  const um = /^\/api\/users\/([\w]+)$/.exec(pathname);
  if (um && req.method === 'GET') {
    const target = readUsers().find((x) => x.id === um[1]);
    if (!target) return fail(res, 404, '用户不存在');
    return sendJson(res, 200, publicUser(target));
  }

  // ===== 管理员：用户管理 =====
  // 列出全部用户（仅管理员）
  if (pathname === '/api/auth/users' && req.method === 'GET') {
    const u = authUser(req);
    if (!u) return fail(res, 401, '请先登录');
    if (u.role !== 'admin') return fail(res, 403, '仅管理员可查看用户列表');
    return sendJson(res, 200, readUsers().map(publicUser));
  }

  // 删除用户（仅管理员；级联删除其作品与媒体，自动释放名额）
  const dum = /^\/api\/auth\/users\/([\w]+)$/.exec(pathname);
  if (dum && req.method === 'DELETE') {
    const u = authUser(req);
    if (!u) return fail(res, 401, '请先登录');
    if (u.role !== 'admin') return fail(res, 403, '仅管理员可删除用户');
    const targetId = dum[1];
    if (targetId === u.id) return fail(res, 403, '不能删除管理员账号自身');
    const users = readUsers();
    const idx = users.findIndex((x) => x.id === targetId);
    if (idx < 0) return fail(res, 404, '用户不存在');
    const target = users[idx];
    if (target.role === 'admin') return fail(res, 403, '不能删除其他管理员账号');
    // 级联删除该用户作品与媒体文件
    const works = readWorks();
    const owned = works.filter((w) => w.createdBy === targetId);
    owned.forEach((w) => {
      delWorkFiles(w);
    });
    delFile(target.avatar); // 清理头像文件
    writeWorks(works.filter((w) => w.createdBy !== targetId));
    users.splice(idx, 1);
    writeUsers(users);
    return sendJson(res, 200, { ok: true, removedWorks: owned.length });
  }

  // 浏览统计（仅管理员）
  if (pathname === '/api/stats' && req.method === 'GET') {
    const u = authUser(req);
    if (!u) return fail(res, 401, '请先登录');
    if (u.role !== 'admin') return fail(res, 403, '仅管理员可查看统计');
    const s = readStats();
    const today = new Date().toISOString().slice(0, 10);
    return sendJson(res, 200, {
      total: s.total || 0,
      today: (s.days && s.days[today]) || 0,
    });
  }

  // ===== 作品 API（列表/互动公开，上传/编辑/删除需登录）=====
  if (pathname.startsWith('/api/works')) {
    // 公开路径：列表浏览、浏览量、点赞（游客可用）
    const isPublic =
      (pathname === '/api/works' && req.method === 'GET') ||
      /\/view$/.test(pathname) ||
      /\/like$/.test(pathname);
    const u = isPublic ? null : authUser(req);
    if (!isPublic && !u) return fail(res, 401, '请先登录');

    if (pathname === '/api/works' && req.method === 'GET') {
      let list = readWorks();
      const uid = url.searchParams.get('user');
      if (uid) list = list.filter((w) => w.createdBy === uid);
      // 附带作者头像（authorAvatar），前端卡片直接使用
      const users = readUsers();
      const byId = {};
      users.forEach((x) => {
        byId[x.id] = x;
      });
      list = list.map((w) => {
        const { comments, viewers, ...rest } = w; // 列表不返回评论/浏览明细，只给计数
        return {
          ...rest,
          commentCount: (comments || []).length,
          authorAvatar: (byId[w.createdBy] && byId[w.createdBy].avatar) || null,
        };
      });
      return sendJson(res, 200, list);
    }

    if (pathname === '/api/works' && req.method === 'POST') {
      try {
        const body = await readJsonBody(req);
        const isImages = Array.isArray(body.images) && body.images.length > 0;
        if (!body.name || (!body.media && !isImages)) return fail(res, 400, '缺少作品名称 / 媒体');
        const works = readWorks();
        const mine = works.filter((w) => w.createdBy === u.id);
        // ① 每人作品数量上限
        if (mine.length >= MAX_WORKS_PER_USER)
          return fail(res, 403, '作品数量已达上限（每人 ' + MAX_WORKS_PER_USER + ' 个）');
        // ② 预计算新作品体积（多图按 images 求和 / 单文件 + 可选 cover），先校验配额再落盘
        const newMediaSize = isImages
          ? body.images.reduce((s, im) => s + dataUrlSize(im && im.src), 0)
          : dataUrlSize(body.media && body.media.src);
        const newCoverSize = dataUrlSize(body.cover);
        const used = mine.reduce((s, w) => s + workSize(w), 0);
        if (used + newMediaSize + newCoverSize > QUOTA_PER_USER)
          return fail(res, 403, '个人存储配额不足（每人上限 ' + QUOTA_PER_USER_MB + 'MB）');
        // ③ 全站总量硬顶
        const totalUsed = works.reduce((s, w) => s + workSize(w), 0);
        if (totalUsed + newMediaSize + newCoverSize > QUOTA_TOTAL)
          return fail(res, 403, '服务器存储空间已满');
        const work = buildWork(body);
        work.createdBy = u.id;
        work.createdByName = u.username;
        work.author = u.nickname || u.username; // 作者名强制关联昵称
        works.unshift(work);
        writeWorks(works);
        return sendJson(res, 201, work);
      } catch (e) {
        return fail(res, 400, e.message);
      }
    }

    if (pathname === '/api/works' && req.method === 'DELETE') {
      // 清空全部仅管理员
      if (u.role !== 'admin') return fail(res, 403, '仅管理员可清空全部作品');
      const works = readWorks();
      works.forEach((w) => {
        delWorkFiles(w);
      });
      writeWorks([]);
      return sendJson(res, 200, { ok: true, removed: works.length });
    }

    // ===== 作品互动：浏览（去重）/ 点赞（公开，游客可用）=====
    const vm = /^\/api\/works\/([\w]+)\/view$/.exec(pathname);
    if (vm && req.method === 'POST') {
      try {
        const body = await readJsonBody(req);
        const works = readWorks();
        const idx = works.findIndex((w) => w.id === vm[1]);
        if (idx < 0) return fail(res, 404, '作品不存在');
        const w = works[idx];
        w.viewers = w.viewers || [];
        w.views = w.views || 0;
        // 同一用户/设备仅计一次浏览
        const id = String(body.clientId || '');
        let counted = false;
        if (id && w.viewers.indexOf(id) < 0) {
          w.viewers.push(id);
          w.views += 1;
          counted = true;
        }
        writeWorks(works);
        return sendJson(res, 200, { views: w.views, counted });
      } catch (e) {
        return fail(res, 400, e.message);
      }
    }

    const lkm = /^\/api\/works\/([\w]+)\/like$/.exec(pathname);
    if (lkm && req.method === 'POST') {
      try {
        const body = await readJsonBody(req);
        const works = readWorks();
        const idx = works.findIndex((w) => w.id === lkm[1]);
        if (idx < 0) return fail(res, 404, '作品不存在');
        const w = works[idx];
        w.likes = w.likes || [];
        const id = String(body.clientId || '');
        if (!id) return fail(res, 400, '缺少标识');
        const pos = w.likes.indexOf(id);
        if (pos >= 0) w.likes.splice(pos, 1);
        else w.likes.push(id);
        writeWorks(works);
        return sendJson(res, 200, { liked: pos < 0, likeCount: w.likes.length });
      } catch (e) {
        return fail(res, 400, e.message);
      }
    }

    const m = /^\/api\/works\/([\w]+)$/.exec(pathname);
    if (m) {
      const id = m[1];
      if (req.method === 'PUT') {
        try {
          const body = await readJsonBody(req);
          const works = readWorks();
          const idx = works.findIndex((w) => w.id === id);
          if (idx < 0) return sendJson(res, 404, { error: '作品不存在' });
          if (u.role !== 'admin' && works[idx].createdBy !== u.id)
            return fail(res, 403, '无权编辑该作品');
          const old = works[idx];
          // 预计算编辑后该作品体积（保持旧值直到实际保存）
          let newMediaSize = mediaSize(old.media);
          let newCoverSize = old.coverSize || 0;
          if (Array.isArray(body.images) && body.images.length > 0) {
            // 多图：新增项按 data 体积，保留项按携带的 size
            newMediaSize = body.images.reduce(
              (s, im) => s + (im.src && im.src.startsWith('data:') ? dataUrlSize(im.src) : im.size || 0),
              0
            );
          } else if (body.media && body.media.src && body.media.src.startsWith('data:')) {
            newMediaSize = dataUrlSize(body.media.src);
          }
          if (body.cover && body.cover.startsWith('data:')) newCoverSize = dataUrlSize(body.cover);
          else if (body.cover === null) newCoverSize = 0;
          // 配额校验（按作品属主计算，管理员代编辑时也检查属主配额）
          const ownerId = works[idx].createdBy;
          const othersUsed = works
            .filter((w) => w.createdBy === ownerId && w.id !== id)
            .reduce((s, w) => s + workSize(w), 0);
          if (othersUsed + newMediaSize + newCoverSize > QUOTA_PER_USER)
            return fail(res, 403, '个人存储配额不足（每人上限 ' + QUOTA_PER_USER_MB + 'MB）');
          const totalUsed = works.reduce((s, w) => s + workSize(w), 0);
          if (totalUsed - workSize(old) + newMediaSize + newCoverSize > QUOTA_TOTAL)
            return fail(res, 403, '服务器存储空间已满');
          let media = body.media;
          if (Array.isArray(body.images) && body.images.length > 0) {
            // 多图：新增(data:)落盘，已有(/uploads/)保留；删除被移除的旧图文件
            const oldImgs =
              (old.media && old.media.images) || (old.media && old.media.src ? [old.media] : []);
            const saved = body.images.map((im) => {
              if (im.src && im.src.startsWith('data:')) {
                const s = saveBase64(im.src, 'media');
                return { src: s.src, fileName: im.fileName || null, width: im.width || null, height: im.height || null, size: s.size };
              }
              return { src: im.src, fileName: im.fileName || null, width: im.width || null, height: im.height || null, size: im.size || 0 };
            });
            const oldSrcs = new Set(oldImgs.map((im) => im.src));
            const newSrcs = new Set(saved.map((im) => im.src));
            oldSrcs.forEach((src) => {
              if (!newSrcs.has(src)) delFile(src);
            });
            media = {
              type: 'image',
              src: saved[0].src,
              fileName: saved[0].fileName,
              width: saved[0].width,
              height: saved[0].height,
              size: saved[0].size,
              images: saved,
            };
          } else if (media && media.src && media.src.startsWith('data:')) {
            delMediaFiles(old.media);
            const saved = saveBase64(media.src, 'media');
            media = { ...media, src: saved.src, size: saved.size };
          }
          let cover = body.cover;
          if (cover && cover.startsWith('data:')) {
            delFile(old.cover);
            const savedCover = saveBase64(cover, 'cover');
            cover = savedCover.src;
          } else if (cover === null) {
            delFile(old.cover);
          }
          works[idx] = {
            ...old,
            name: body.name !== undefined ? String(body.name).trim() : old.name,
            desc: body.desc !== undefined ? String(body.desc).trim() : old.desc,
            author: u.nickname || u.username, // 编辑时作者名仍为昵称
            media: media || old.media,
            cover: cover === undefined ? old.cover : cover,
            coverSize: newCoverSize,
            orientation: body.orientation !== undefined ? String(body.orientation) : old.orientation,
            updatedAt: Date.now(),
          };
          writeWorks(works);
          return sendJson(res, 200, works[idx]);
        } catch (e) {
          return fail(res, 400, e.message);
        }
      }

      if (req.method === 'DELETE') {
        const works = readWorks();
        const idx = works.findIndex((w) => w.id === id);
        if (idx < 0) return sendJson(res, 404, { error: '作品不存在' });
        if (u.role !== 'admin' && works[idx].createdBy !== u.id)
          return fail(res, 403, '无权删除该作品');
        delWorkFiles(works[idx]);
        works.splice(idx, 1);
        writeWorks(works);
        return sendJson(res, 200, { ok: true });
      }
    }
    return fail(res, 404, 'Not Found');
  }

  // ===== 媒体静态 =====
  if (pathname.startsWith('/uploads/')) {
    const fp = path.join(UPLOADS_DIR, path.basename(pathname));
    if (fs.existsSync(fp) && fs.statSync(fp).isFile()) {
      res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
      return fs.createReadStream(fp).pipe(res);
    }
    res.writeHead(404);
    return res.end('not found');
  }

  // ===== 前端静态 =====
  let fp = pathname === '/' ? path.join(ROOT, 'index.html') : path.join(ROOT, pathname);
  if (pathname === '/') trackView(); // 页面浏览统计
  fp = path.normalize(fp);
  if (!fp.startsWith(ROOT)) {
    res.writeHead(403);
    return res.end('forbidden');
  }
  if (fs.existsSync(fp) && fs.statSync(fp).isFile()) {
    res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'text/plain' });
    return fs.createReadStream(fp).pipe(res);
  }
  res.writeHead(404);
  res.end('not found');
});

function buildWork(body) {
  const id = crypto.randomBytes(6).toString('hex');
  let media = body.media;
  let coverSize = 0;
  if (Array.isArray(body.images) && body.images.length > 0) {
    // 多图作品：media.images 存全部，media.src/width/height/size 取第一张（兼容旧逻辑）
    const saved = body.images.map((im) => {
      const s = saveBase64(im.src, 'media');
      return { src: s.src, fileName: im.fileName || null, width: im.width || null, height: im.height || null, size: s.size };
    });
    media = {
      type: 'image',
      src: saved[0].src,
      fileName: saved[0].fileName,
      width: saved[0].width,
      height: saved[0].height,
      size: saved[0].size,
      images: saved,
    };
  } else if (media && media.src && media.src.startsWith('data:')) {
    const saved = saveBase64(media.src, 'media');
    media = { ...media, src: saved.src, size: saved.size };
  }
  let cover = body.cover;
  if (cover && cover.startsWith('data:')) {
    const savedCover = saveBase64(cover, 'cover');
    cover = savedCover.src;
    coverSize = savedCover.size;
  }
  return {
    id,
    name: String(body.name || '').trim(),
    desc: String(body.desc || '').trim(),
    media: media || null,
    cover: cover || null,
    coverSize,
    orientation: String(body.orientation || 'auto'),
    views: 0,
    viewers: [], // 去重：已浏览过的用户/设备标识
    likes: [],
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };
}

ensureSecret();
ensureAdmin();
server.listen(PORT, () => {
  console.log('Guys label 共享版(含登录/个人界面)已启动: http://localhost:' + PORT);
});
