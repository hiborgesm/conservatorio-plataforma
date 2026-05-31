// auth.js - Autenticación ConservatorioPlataforma
// Depende de: nada (script independiente)

const API_URL = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
  ? 'http://localhost:3000'
  : 'https://uniconnect-api.onrender.com';

// =============================================
// TOKEN MANAGEMENT
// =============================================

function getToken() {
  return localStorage.getItem('token');
}

function getUser() {
  try {
    return JSON.parse(localStorage.getItem('user'));
  } catch {
    return null;
  }
}

function isAuthenticated() {
  const token = getToken();
  if (!token) return false;
  try {
    const payload = JSON.parse(atob(token.split('.')[1]));
    return payload.exp * 1000 > Date.now();
  } catch {
    return false;
  }
}

function getUserRole() {
  const user = getUser();
  return user ? user.role : null;
}

function isStudent() { return getUserRole() === 'student'; }
function isTeacher() { return getUserRole() === 'teacher'; }
function isAdmin()   { return getUserRole() === 'admin'; }

function logout() {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location.href = '/';
}

// =============================================
// API CALLS
// =============================================

async function apiCall(endpoint, options = {}) {
  const token = getToken();
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const response = await fetch(`${API_URL}${endpoint}`, {
    ...options,
    headers
  });

  if (response.status === 401) {
    logout();
    throw new Error('Sesión expirada');
  }

  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Error de conexión');
  return data;
}

// =============================================
// LOGIN
// =============================================

async function handleLogin(institutionalId, password) {
  const response = await fetch(`${API_URL}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ institutionalId, password })
  });

  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Error al iniciar sesión');

  localStorage.setItem('token', data.token);
  localStorage.setItem('user', JSON.stringify(data.user));
  return data.user;
}

// =============================================
// AUTH GUARD
// =============================================

function requireAuth() {
  if (!isAuthenticated()) {
    window.location.href = '/';
    return false;
  }
  return true;
}

function requireRole(role) {
  if (!requireAuth()) return false;
  if (getUserRole() !== role && getUserRole() !== 'admin') {
    window.location.href = '/dashboard.html';
    return false;
  }
  return true;
}

// =============================================
// INIT
// =============================================

// Redirect to dashboard if already logged in (login page only)
if (window.location.pathname === '/' || window.location.pathname.endsWith('index.html')) {
  if (isAuthenticated()) {
    window.location.href = '/dashboard.html';
  }

  // Bind login form
  document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('loginForm');
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = form.querySelector('button');
        btn.disabled = true;
        btn.textContent = 'Ingresando...';

        try {
          const idInput = document.getElementById('institutionalId');
          const passInput = document.getElementById('password');
          await handleLogin(idInput.value, passInput.value);
          window.location.href = '/dashboard.html';
        } catch (err) {
          const errorDiv = document.getElementById('errorMessage');
          if (errorDiv) {
            errorDiv.textContent = err.message;
            errorDiv.style.display = 'block';
          } else {
            alert(err.message);
          }
        } finally {
          btn.disabled = false;
          btn.textContent = 'Ingresar a la Plataforma';
        }
      });
    }
  });
}

// Auth guard for dashboard pages
if (window.location.pathname.includes('dashboard')) {
  requireAuth();
}
