// ===== STATE =====
let currentUser = null;
let sessionToken = null;
let logs = [];
let stats = { total: 0, success: 0, denied: 0, users: new Set() };
let sessionStats = { filesOpened: 0, filesSaved: 0 };
let recentFiles = [];
let loginAttempts = {};
const MAX_ATTEMPTS = 3;
const LOCKOUT_TIME = 30000; // 30 seconds

// ===== SHA256 Helper =====
async function sha256(message) {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ===== USERS DB (with hashed passwords) =====
// Passwords: admin123, dev456, guest789
let USERS_DB = null;

async function initUsers() {
  const stored = localStorage.getItem('securecall_users');
  if (stored) {
    USERS_DB = JSON.parse(stored);
  } else {
    USERS_DB = {
      admin: {
        password: await sha256('admin123'),
        role: 'admin',
        uid: 0,
        label: 'Administrator',
        lastLogin: null
      },
      dev: {
        password: await sha256('dev456'),
        role: 'dev',
        uid: 1001,
        label: 'Developer',
        lastLogin: null
      },
      guest: {
        password: await sha256('guest789'),
        role: 'guest',
        uid: 1002,
        label: 'Guest',
        lastLogin: null
      }
    };
    saveUsers();
  }
}

function saveUsers() {
  localStorage.setItem('securecall_users', JSON.stringify(USERS_DB));
}

// Syscalls allowed per role
const PERMISSIONS = {
  admin: ['open','read','write','close','fork','exec','kill','socket','mmap','chmod'],
  dev:   ['open','read','write','close','fork','socket','mmap'],
  guest: ['open','read','close']
};

// ===== HELPERS =====
function genToken() {
  return [...Array(32)].map(() => Math.random().toString(36)[2]).join('').toUpperCase();
}
function now() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false }) + '.' +
    String(new Date().getMilliseconds()).padStart(3, '0');
}
function fullTimestamp() {
  return new Date().toLocaleString('en-GB', { hour12: false });
}
function randPid() {
  return Math.floor(1000 + Math.random() * 60000);
}

// ===== SMOOTH SCROLL =====
function showSection(id) {
  document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' });
}

// ===== AUTHENTICATION =====
async function authenticate() {
  if (!USERS_DB) return;
  const username = document.getElementById('authUser').value.trim();
  const password  = document.getElementById('authPass').value;
  const role      = document.getElementById('authRole').value;

  if (!username || !password) {
    showAuthError('Please enter username and password.');
    return;
  }

  // Check lockout
  const attemptInfo = loginAttempts[username] || { count: 0, lockedUntil: 0 };
  if (Date.now() < attemptInfo.lockedUntil) {
    const remaining = Math.ceil((attemptInfo.lockedUntil - Date.now()) / 1000);
    showAuthError(`⛔ Account locked! Try again in ${remaining} seconds.`);
    return;
  }

  const userRecord = USERS_DB[username];
  const hashedInput = await sha256(password);

  if (!userRecord || userRecord.password !== hashedInput) {
    attemptInfo.count = (attemptInfo.count || 0) + 1;
    const remaining = MAX_ATTEMPTS - attemptInfo.count;
    if (attemptInfo.count >= MAX_ATTEMPTS) {
      attemptInfo.lockedUntil = Date.now() + LOCKOUT_TIME;
      attemptInfo.count = 0;
      showAuthError(`⛔ Too many failed attempts! Locked for 30 seconds.`);
    } else {
      showAuthError(`❌ Invalid credentials. ${remaining} attempt(s) remaining.`);
    }
    loginAttempts[username] = attemptInfo;
    addLog('AUTH', username || 'unknown', role, 'login_failed', '—', 0, 'denied', 'Invalid credentials');
    return;
  }

  if (userRecord.role !== role) {
    showAuthError(`❌ Role mismatch. User "${username}" is ${userRecord.role}, not ${role}.`);
    return;
  }

  // Reset attempts on success
  loginAttempts[username] = { count: 0, lockedUntil: 0 };

  currentUser = { ...userRecord, username };
  sessionToken = genToken();
  const expiry = new Date(Date.now() + 30 * 60000).toLocaleTimeString();

  // Update last login
  USERS_DB[username].lastLogin = fullTimestamp();
  saveUsers();

  // Update UI
  hideAuthError();
  document.getElementById('authStatus').textContent = 'Authenticated ✔';
  document.getElementById('authStatus').className = 'badge green';
  document.getElementById('authInfo').style.display = 'block';
  document.getElementById('authInfoUser').textContent = username + ' (' + userRecord.label + ')';
  document.getElementById('authInfoRole').textContent = 'Role: ' + role;
  document.getElementById('sessionToken').textContent = sessionToken.slice(0,16) + '...';
  document.getElementById('sessionExpiry').textContent = expiry;
  document.getElementById('syscallAuthBadge').textContent = '🔓 Authenticated as ' + username;
  document.getElementById('syscallAuthBadge').className = 'badge green';
  document.querySelector('.auth-form').style.display = 'none';

  // Show last login info
  const lastLoginEl = document.getElementById('lastLoginInfo');
  if (lastLoginEl) {
    const prev = USERS_DB[username].lastLogin;
    lastLoginEl.textContent = prev ? `Last login: ${prev}` : 'First login ever';
    lastLoginEl.style.display = 'block';
  }

  stats.users.add(username);
  updateStats();
  addLog('AUTH', username, role, 'authenticate', '—', 0, 'success', 'Session started');
  updateSessionStats();
}

function showAuthError(msg) {
  let el = document.getElementById('authErrorMsg');
  if (!el) {
    el = document.createElement('div');
    el.id = 'authErrorMsg';
    el.style.cssText = 'color:#ff6b6b;background:#1a0a0a;border:1px solid #ff6b6b;border-radius:8px;padding:10px 16px;margin:10px 0;font-size:0.9rem;';
    document.querySelector('.auth-form').appendChild(el);
  }
  el.textContent = msg;
  el.style.display = 'block';
}
function hideAuthError() {
  const el = document.getElementById('authErrorMsg');
  if (el) el.style.display = 'none';
}

function logout() {
  addLog('AUTH', currentUser.username, currentUser.role, 'logout', '—', 0, 'success', 'Session ended');
  currentUser = null;
  sessionToken = null;
  sessionStats = { filesOpened: 0, filesSaved: 0 };
  recentFiles = [];
  document.getElementById('authStatus').textContent = 'Not Authenticated';
  document.getElementById('authStatus').className = 'badge';
  document.getElementById('authInfo').style.display = 'none';
  document.querySelector('.auth-form').style.display = 'block';
  document.getElementById('syscallAuthBadge').textContent = 'Login Required';
  document.getElementById('syscallAuthBadge').className = 'badge';
  document.getElementById('authUser').value = '';
  document.getElementById('authPass').value = '';
  const lastLoginEl = document.getElementById('lastLoginInfo');
  if (lastLoginEl) lastLoginEl.style.display = 'none';
  updateSessionStats();
}

// ===== CHANGE PASSWORD =====
async function changePassword() {
  if (!currentUser) { alert('Please login first.'); return; }
  const modal = document.getElementById('changePassModal');
  if (modal) modal.style.display = 'flex';
}

async function submitChangePassword() {
  const oldPass = document.getElementById('oldPassInput').value;
  const newPass = document.getElementById('newPassInput').value;
  const confirmPass = document.getElementById('confirmPassInput').value;
  const msgEl = document.getElementById('changePassMsg');

  if (!oldPass || !newPass || !confirmPass) {
    msgEl.textContent = '⚠ All fields are required.'; msgEl.style.color = '#f59e0b'; return;
  }
  if (newPass.length < 4) {
    msgEl.textContent = '⚠ New password must be at least 4 characters.'; msgEl.style.color = '#f59e0b'; return;
  }
  if (newPass !== confirmPass) {
    msgEl.textContent = '❌ Passwords do not match.'; msgEl.style.color = '#ff6b6b'; return;
  }

  const oldHash = await sha256(oldPass);
  if (USERS_DB[currentUser.username].password !== oldHash) {
    msgEl.textContent = '❌ Current password is incorrect.'; msgEl.style.color = '#ff6b6b'; return;
  }

  USERS_DB[currentUser.username].password = await sha256(newPass);
  currentUser.password = USERS_DB[currentUser.username].password;
  saveUsers();
  addLog('AUTH', currentUser.username, currentUser.role, 'change_password', '—', 0, 'success', 'Password updated');
  msgEl.textContent = '✔ Password changed successfully!'; msgEl.style.color = '#2cb67d';
  document.getElementById('oldPassInput').value = '';
  document.getElementById('newPassInput').value = '';
  document.getElementById('confirmPassInput').value = '';
  setTimeout(() => closeModal('changePassModal'), 1500);
}

// ===== CREATE USER (Admin only) =====
function createUser() {
  if (!currentUser || currentUser.role !== 'admin') {
    alert('⛔ Admin only!'); return;
  }
  const modal = document.getElementById('createUserModal');
  if (modal) {
    modal.style.display = 'flex';
    document.getElementById('createUserMsg').textContent = '';
  }
}

async function submitCreateUser() {
  const username = document.getElementById('newUsername').value.trim();
  const password = document.getElementById('newUserPass').value;
  const role = document.getElementById('newUserRole').value;
  const msgEl = document.getElementById('createUserMsg');

  if (!username || !password) {
    msgEl.textContent = '⚠ Username and password required.'; msgEl.style.color = '#f59e0b'; return;
  }
  if (password.length < 4) {
    msgEl.textContent = '⚠ Password must be at least 4 characters.'; msgEl.style.color = '#f59e0b'; return;
  }
  if (USERS_DB[username]) {
    msgEl.textContent = '❌ Username already exists!'; msgEl.style.color = '#ff6b6b'; return;
  }

  USERS_DB[username] = {
    password: await sha256(password),
    role: role,
    uid: 2000 + Object.keys(USERS_DB).length,
    label: role.charAt(0).toUpperCase() + role.slice(1),
    lastLogin: null
  };
  saveUsers();
  addLog('AUTH', currentUser.username, currentUser.role, 'create_user', username, 0, 'success', `Created ${role} account`);
  msgEl.textContent = `✔ User "${username}" created!`; msgEl.style.color = '#2cb67d';
  document.getElementById('newUsername').value = '';
  document.getElementById('newUserPass').value = '';
  setTimeout(() => closeModal('createUserModal'), 1500);
}

// ===== RECENT FILES =====
function addRecentFile(filename) {
  recentFiles = [filename, ...recentFiles.filter(f => f !== filename)].slice(0, 5);
  updateRecentFiles();
}
function updateRecentFiles() {
  const el = document.getElementById('recentFilesList');
  if (!el) return;
  if (recentFiles.length === 0) {
    el.innerHTML = '<span style="color:#94a1b2;font-size:0.85rem;">No recent files yet.</span>';
    return;
  }
  el.innerHTML = recentFiles.map(f =>
    `<div style="padding:4px 0;color:#ccd6f6;font-size:0.85rem;font-family:'JetBrains Mono',monospace;">📄 ${f}</div>`
  ).join('');
}

// ===== SESSION STATS =====
function updateSessionStats() {
  const el = document.getElementById('sessionStatsDisplay');
  if (!el) return;
  el.innerHTML = `
    <span>📂 Opened: <strong style="color:#7f5af0;">${sessionStats.filesOpened}</strong></span>
    <span>💾 Saved: <strong style="color:#2cb67d;">${sessionStats.filesSaved}</strong></span>
  `;
}

// ===== MODAL HELPERS =====
function closeModal(id) {
  const modal = document.getElementById(id);
  if (modal) modal.style.display = 'none';
}
window.addEventListener('click', (e) => {
  ['changePassModal', 'createUserModal'].forEach(id => {
    const modal = document.getElementById(id);
    if (modal && e.target === modal) modal.style.display = 'none';
  });
});

// ===== FILE UPLOAD HANDLER =====
let uploadedFileData = null;

function handleFileUpload(event) {
  const file = event.target.files[0];
  if (!file) return;

  const infoEl = document.getElementById('uploadedFileInfo');
  const argsEl = document.getElementById('callArgs');

  // Set path-like name in args field
  argsEl.value = `/upload/${file.name}`;

  // Read file content
  const reader = new FileReader();
  reader.onload = (e) => {
    uploadedFileData = {
      name: file.name,
      size: file.size,
      type: file.type || 'text/plain',
      content: e.target.result,
      lastModified: new Date(file.lastModified).toLocaleString('en-GB', { hour12: false })
    };

    infoEl.style.display = 'block';
    infoEl.innerHTML = `
      ✔ File loaded: <strong>${file.name}</strong><br>
      Size: ${(file.size / 1024).toFixed(2)} KB &nbsp;|&nbsp;
      Type: ${file.type || 'unknown'} &nbsp;|&nbsp;
      Modified: ${uploadedFileData.lastModified}
    `;

    // Auto-select best syscall based on file
    const callTypeEl = document.getElementById('callType');
    if (file.type.startsWith('text') || file.name.endsWith('.txt') || file.name.endsWith('.log')) {
      callTypeEl.value = 'read';
    } else {
      callTypeEl.value = 'open';
    }

    addRecentFile(`/upload/${file.name}`);
  };

  reader.onerror = () => {
    infoEl.style.display = 'block';
    infoEl.style.color = '#ff6b6b';
    infoEl.textContent = '❌ Failed to read file.';
  };

  reader.readAsText(file);
}


function executeCall() {
  const outputEl = document.getElementById('callOutput');

  if (!currentUser) {
    outputEl.innerHTML = '<span style="color:#ff6b6b;">⛔ ERROR: Authentication required. Please login first.</span>';
    return;
  }

  const callType = document.getElementById('callType').value;
  const callArgs = document.getElementById('callArgs').value.trim() || '/tmp/default';
  const flags    = [];
  if (document.getElementById('flagReadonly').checked) flags.push('O_RDONLY');
  if (document.getElementById('flagWrite').checked)    flags.push('O_WRONLY');
  if (document.getElementById('flagCreate').checked)   flags.push('O_CREAT');
  if (document.getElementById('flagAsync').checked)    flags.push('O_ASYNC');

  const flagStr  = flags.length ? flags.join(' | ') : '0';
  const pid      = randPid();
  const uid      = currentUser.uid;
  const allowed  = PERMISSIONS[currentUser.role];

  stats.total++;

  // SECURITY CHECKS
  if (!allowed.includes(callType)) {
    const msg = `PERMISSION DENIED: Role '${currentUser.role}' cannot execute ${callType}()`;
    outputEl.innerHTML = `<span style="color:#ff6b6b;">⛔ [${now()}] ${msg}</span>\n<span style="color:#94a1b2;">  Required role: Admin\n  Your role: ${currentUser.role}\n  Action: blocked and logged</span>`;
    stats.denied++;
    addLog('SYSCALL', currentUser.username, currentUser.role, callType, callArgs, pid, 'denied', msg);
    updateStats();
    return;
  }

  const sensitiveRead = ['/etc/shadow', '/etc/passwd', '/boot/', '/proc/1', '/root/'];
  const sensitiveWrite = ['/etc/', '/bin/', '/usr/bin/', '/sbin/', '/boot/'];
  let warning = '';

  if (['read','open'].includes(callType) && sensitiveRead.some(p => callArgs.startsWith(p)) && currentUser.role !== 'admin') {
    stats.denied++;
    const msg = `ACCESS BLOCKED: Reading '${callArgs}' requires root (UID 0). Current UID: ${uid}`;
    outputEl.innerHTML = `<span style="color:#ff6b6b;">⛔ [${now()}] ${msg}</span>`;
    addLog('SYSCALL', currentUser.username, currentUser.role, callType, callArgs, pid, 'denied', msg);
    updateStats();
    return;
  }

  if (['write','chmod'].includes(callType) && sensitiveWrite.some(p => callArgs.startsWith(p)) && currentUser.role !== 'admin') {
    stats.denied++;
    const msg = `ACCESS BLOCKED: Writing to '${callArgs}' requires root privilege.`;
    outputEl.innerHTML = `<span style="color:#ff6b6b;">⛔ [${now()}] ${msg}</span>`;
    addLog('SYSCALL', currentUser.username, currentUser.role, callType, callArgs, pid, 'denied', msg);
    updateStats();
    return;
  }

  if (callType === 'exec' && (callArgs.includes('bash') || callArgs.includes('sh'))) {
    warning = '⚠ Warning: Shell execution detected. Proceeding with elevated audit level.';
  }

  // SUCCESS
  stats.success++;
  const fd = Math.floor(3 + Math.random() * 1000);
  const returnVal = callType === 'fork' ? randPid() : (callType === 'open' ? fd : 0);

  let successDetail = '';
  if (callType === 'open')   { successDetail = `fd = ${fd}`; sessionStats.filesOpened++; addRecentFile(callArgs); }
  if (callType === 'read')   {
    if (uploadedFileData && callArgs.startsWith('/upload/')) {
      const preview = uploadedFileData.content.slice(0, 300).replace(/</g,'&lt;').replace(/>/g,'&gt;');
      successDetail = `bytes_read = ${uploadedFileData.size}`;
      const output = [
        `<span style="color:#2cb67d;">✔ [${now()}] ${callType}() — SUCCESS</span>`,
        `<span style="color:#94a1b2;">`,
        `  User:      ${currentUser.username} (${currentUser.label})`,
        `  UID/GID:   ${uid} / ${uid}`,
        `  PID:       ${pid}`,
        `  Syscall:   ${callType}(${callArgs}, ${flagStr})`,
        `  Return:    ${successDetail}`,
        `  Timestamp: ${fullTimestamp()}`,
        `  Audit:     Logged ✔`,
        `</span>`,
        `<span style="color:#7f5af0;font-size:0.82rem;">── File Preview ──────────────────</span>`,
        `<span style="color:#ccd6f6;font-size:0.8rem;font-family:'JetBrains Mono',monospace;">${preview}${uploadedFileData.content.length > 300 ? '\n... (truncated)' : ''}</span>`
      ].join('\n');
      outputEl.innerHTML = output;
      addLog('SYSCALL', currentUser.username, currentUser.role, callType, callArgs, pid, 'success', successDetail);
      updateStats();
      updateSessionStats();
      return;
    }
    successDetail = `bytes_read = ${Math.floor(Math.random()*4096)}`;
  }
  if (callType === 'write')  { successDetail = `bytes_written = ${Math.floor(Math.random()*1024)}`; sessionStats.filesSaved++; }
  if (callType === 'fork')   successDetail = `child_pid = ${returnVal}`;
  if (callType === 'exec')   successDetail = `execve() success, replacing image`;
  if (callType === 'kill')   successDetail = `signal delivered`;
  if (callType === 'socket') successDetail = `sock_fd = ${fd}`;
  if (callType === 'mmap')   successDetail = `addr = 0x${Math.floor(Math.random() * 0xFFFFFF).toString(16).padStart(8,'0')}`;
  if (callType === 'chmod')  successDetail = `mode changed`;
  if (callType === 'close')  successDetail = `fd closed`;

  const output = [
    `<span style="color:#2cb67d;">✔ [${now()}] ${callType}() — SUCCESS</span>`,
    `<span style="color:#94a1b2;">`,
    `  User:      ${currentUser.username} (${currentUser.label})`,
    `  UID/GID:   ${uid} / ${uid}`,
    `  PID:       ${pid}`,
    `  Syscall:   ${callType}(${callArgs}, ${flagStr})`,
    `  Return:    ${returnVal}  (${successDetail})`,
    `  Timestamp: ${fullTimestamp()}`,
    `  Audit:     Logged ✔`,
    warning ? `  ${warning}` : '',
    `</span>`
  ].filter(Boolean).join('\n');

  outputEl.innerHTML = output;
  addLog('SYSCALL', currentUser.username, currentUser.role, callType, callArgs, pid,
    warning ? 'warning' : 'success', successDetail);
  updateStats();
  updateSessionStats();
}

// ===== LOGS =====
function addLog(type, user, role, syscall, args, pid, status, note) {
  const entry = {
    type, user, role, syscall, args, pid, status, note,
    timestamp: fullTimestamp(),
    id: logs.length + 1
  };
  logs.unshift(entry);
  renderLogs(currentFilter);
}

let currentFilter = 'all';

function filterLogs(filter) {
  currentFilter = filter;
  renderLogs(filter);
}

function renderLogs(filter) {
  const tbody = document.getElementById('logTableBody');
  const empty = document.getElementById('logEmpty');
  const filtered = filter === 'all' ? logs : logs.filter(l => l.status === filter);

  if (filtered.length === 0) {
    tbody.innerHTML = '';
    empty.style.display = 'block';
    return;
  }
  empty.style.display = 'none';
  tbody.innerHTML = filtered.map(l => `
    <tr>
      <td>${l.timestamp}</td>
      <td><strong>${l.user}</strong></td>
      <td>${l.role}</td>
      <td style="color:var(--purple-light);font-weight:600;">${l.syscall}()</td>
      <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${l.args}">${l.args}</td>
      <td>${l.pid || '—'}</td>
      <td class="log-status-${l.status}">${statusIcon(l.status)} ${l.status.toUpperCase()}</td>
    </tr>
  `).join('');
}

function statusIcon(s) {
  return s === 'success' ? '✔' : s === 'denied' ? '⛔' : '⚠';
}

function clearLogs() {
  if (confirm('Clear all logs?')) {
    logs = [];
    renderLogs('all');
  }
}

function exportLogs() {
  const headers = ['Timestamp','User','Role','Syscall','Arguments','PID','Status','Note'];
  const rows = logs.map(l => [l.timestamp, l.user, l.role, l.syscall+'()', l.args, l.pid || '', l.status, l.note]);
  const csv = [headers, ...rows].map(r => r.map(c => `"${c}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'syscall_audit_log_' + Date.now() + '.csv';
  a.click();
}

// ===== STATS =====
function updateStats() {
  document.getElementById('statTotal').textContent = stats.total;
  document.getElementById('statSuccess').textContent = stats.success;
  document.getElementById('statDenied').textContent = stats.denied;
  document.getElementById('statUsers').textContent = stats.users.size;
}

// ===== NAVBAR SCROLL =====
window.addEventListener('scroll', () => {
  const nav = document.getElementById('navbar');
  nav.style.boxShadow = window.scrollY > 40 ? '0 4px 30px rgba(0,0,0,0.5)' : '';
});

// ===== TERMINAL ANIMATION =====
(function terminalAnim() {
  const lines = [
    ['$ syscall --auth --user admin', '✔ Authentication successful'],
    ['$ syscall open /etc/passwd', '✔ Access granted | PID: 4829 | UID: 0'],
    ['$ syscall write /var/log/app.log', '✔ Write operation logged | bytes: 512'],
    ['$ syscall fork', '✔ Child process spawned | PID: 7331'],
    ['$ syscall read /home/dev/config.json', '✔ bytes_read: 2048'],
    ['$ syscall chmod /tmp/script.sh 755', '✔ Mode changed successfully'],
  ];
  let i = 0;
  const body = document.getElementById('terminalBody');
  if (!body) return;
  setInterval(() => {
    const pair = lines[i % lines.length];
    body.innerHTML = `
      <div class="t-line"><span class="t-prompt">$</span><span class="t-cmd"> ${pair[0].slice(2)}</span></div>
      <div class="t-line t-output">${pair[1]}</div>
      <div class="t-line"><span class="t-prompt">$</span><span class="t-cmd typing"> _</span></div>
    `;
    i++;
  }, 2800);
})();

// ===== PRELOAD SAMPLE LOGS =====
(function seedLogs() {
  const samples = [
    { user:'admin', role:'admin', syscall:'open',  args:'/etc/passwd', pid:3821, status:'success', note:'fd=5' },
    { user:'dev',   role:'dev',   syscall:'read',  args:'/home/dev/app.log', pid:3940, status:'success', note:'bytes_read=1024' },
    { user:'guest', role:'guest', syscall:'write', args:'/etc/hosts', pid:4100, status:'denied',  note:'Write not permitted for guest' },
    { user:'dev',   role:'dev',   syscall:'fork',  args:'—', pid:4201, status:'success', note:'child_pid=4202' },
    { user:'guest', role:'guest', syscall:'exec',  args:'/bin/bash', pid:4300, status:'denied',  note:'exec() requires Admin role' },
  ];
  samples.forEach(s => {
    logs.push({ ...s, timestamp: new Date(Date.now() - Math.random()*3600000).toLocaleString('en-GB',{hour12:false}), id: logs.length+1 });
    stats.total++;
    if (s.status === 'success') stats.success++;
    else stats.denied++;
    stats.users.add(s.user);
  });
  renderLogs('all');
  updateStats();
})();

// ===== INIT =====
initUsers().then(() => {
  updateSessionStats();
  updateRecentFiles();
});
