const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const db = require('../db');
const { guestOnly } = require('../middleware/auth');
const { unggahAvatar, hapusAvatar } = require('../middleware/avatar');

const router = express.Router();
// Alamat login tambahan selain /login. Ubah lewat info-toko.js (jalurLogin: ['/masuk.php']) bila perlu.
const JALUR_LOGIN = ['/login', ...(require('../info-toko').jalurLogin || ['/wp-login.php'])];

router.get('/register', guestOnly, (req, res) =>
  res.render('auth/register', { title: 'Daftar', error: null, form: {} }));

// Daftar: nama, email, alamat, foto profil (opsional), password
router.post('/register', guestOnly, unggahAvatar, async (req, res) => {
  const nama = (req.body.nama || '').trim();
  const email = (req.body.email || '').trim().toLowerCase();
  const alamat = (req.body.alamat || '').trim();
  const password = req.body.password || '';
  const konfirmasi = req.body.konfirmasi || '';
  const tampilkan = (error) => {
    if (req.file) hapusAvatar(req.file.filename);
    return res.status(400).render('auth/register', { title: 'Daftar', error, form: { nama, email, alamat } });
  };

  if (req.uploadError) return tampilkan(req.uploadError);
  if (nama.length < 2) return tampilkan('Nama minimal 2 karakter.');
  if (!/^\S+@\S+\.\S+$/.test(email)) return tampilkan('Format email belum benar.');
  if (alamat.length < 10) return tampilkan('Alamat minimal 10 karakter (jalan, nomor, kota).');
  if (password.length < 6) return tampilkan('Password minimal 6 karakter.');
  if (password !== konfirmasi) return tampilkan('Konfirmasi password tidak sama.');
  if (await db.one('SELECT id FROM users WHERE email = ?', [email]))
    return tampilkan('Email sudah terdaftar. Silakan masuk.');

  const hash = await bcrypt.hash(password, 10);
  try {
    await db.query('INSERT INTO users (nama, email, password, alamat, avatar) VALUES (?, ?, ?, ?, ?)',
      [nama, email, hash, alamat, req.file ? req.file.filename : null]);
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return tampilkan('Email sudah terdaftar. Silakan masuk.');
    throw e;
  }
  req.session.flash = { type: 'success', text: 'Akun berhasil dibuat. Silakan masuk.' };
  res.redirect('/login');
});

router.get(JALUR_LOGIN, guestOnly, (req, res) =>
  res.render('auth/login', { title: 'Masuk', error: null, form: {}, query: req.query }));

router.post('/login', guestOnly, async (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const password = req.body.password || '';
  const gagal = (error) =>
    res.status(401).render('auth/login', { title: 'Masuk', error, form: { email } });

  const u = await db.one('SELECT * FROM users WHERE email = ?', [email]);
  if (!u || !(await bcrypt.compare(password, u.password))) return gagal('Email atau password salah.');
  if (u.status !== 'aktif') return gagal('Akun Anda dinonaktifkan. Hubungi admin.');

  req.session.regenerate((err) => {
    if (err) return gagal('Terjadi kesalahan. Coba lagi.');
    req.session.user = { id: u.id, nama: u.nama, email: u.email, role: u.role, avatar: u.avatar };
    res.redirect('/');
  });
});

router.get('/auth/google', guestOnly, (req, res) => {
  const { GOOGLE_CLIENT_ID, GOOGLE_CALLBACK_URL } = process.env;
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CALLBACK_URL) {
    return res.redirect('/login?error=google_not_configured');
  }

  const state = crypto.randomBytes(16).toString('hex');
  req.session.googleOAuthState = state;

  const params = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: GOOGLE_CALLBACK_URL,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    prompt: 'select_account',
  });

  return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

router.get('/auth/google/callback', guestOnly, async (req, res) => {
  try {
    const { code, state } = req.query;
    if (!code || !state || state !== req.session.googleOAuthState) {
      return res.redirect('/login?error=google_state');
    }
    delete req.session.googleOAuthState;

    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: process.env.GOOGLE_CALLBACK_URL,
        grant_type: 'authorization_code',
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      return res.redirect('/login?error=google_token');
    }

    const userRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const profile = await userRes.json();
    if (!userRes.ok || !profile.email) {
      return res.redirect('/login?error=google_profile');
    }

    const email = String(profile.email).trim().toLowerCase();
    const nama = (profile.name || email.split('@')[0]).trim();

    let u = await db.one('SELECT * FROM users WHERE email = ?', [email]);
    if (!u) {
      const randomHash = await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10);
      await db.query(
        'INSERT INTO users (nama, email, password, alamat, avatar) VALUES (?, ?, ?, ?, ?)',
        [nama, email, randomHash, '', null]
      );
      u = await db.one('SELECT * FROM users WHERE email = ?', [email]);
    }

    if (!u) return res.redirect('/login?error=google_user');
    if (u.status && u.status !== 'aktif') {
      return res.redirect('/login?error=account_inactive');
    }

    return req.session.regenerate((err) => {
      if (err) return res.redirect('/login?error=session_error');
      req.session.user = {
        id: u.id,
        nama: u.nama,
        email: u.email,
        role: u.role || 'user',
        avatar: u.avatar || null,
      };
      return res.redirect('/');
    });
  } catch (e) {
    console.error('Google OAuth error:', e);
    return res.redirect('/login?error=google_callback');
  }
});

router.post('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

module.exports = router;