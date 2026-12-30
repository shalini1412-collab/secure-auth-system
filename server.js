require('dotenv').config();
const express = require('express'), mongoose = require('mongoose'), bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'), cookie = require('cookie-parser'), helmet = require('helmet');
const rateLimit = require('express-rate-limit'), crypto = require('crypto');
const { MONGO_URI, JWT_SECRET, PORT = 3000 } = process.env;
if (!MONGO_URI || !JWT_SECRET) throw new Error('Set MONGO_URI and JWT_SECRET in .env');

const User = mongoose.model('User', new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  otpHash: String, otpExpires: Date, otpTries: Number,
  tokenVersion: { type: Number, default: 0 }
}));

const app = express();
app.set('trust proxy', 1);
app.use(helmet(), express.json({ limit: '10kb' }), cookie(), express.static('public'));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 100 }));
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);

// Strings only, which also blocks NoSQL operator injection
function creds(body = {}) {
  const { email, password } = body;
  if (typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email)) return null;
  if (typeof password !== 'string' || password.length < 8 || password.length > 72) return null;
  return { email: email.toLowerCase(), password };
}

const auth = wrap(async (req, res, next) => {
  let data;
  try { data = jwt.verify(req.cookies.token, JWT_SECRET); }
  catch { return res.status(401).json({ message: 'Please log in' }); }
  const user = await User.findById(data.id);
  if (!user || user.tokenVersion !== data.v) return res.status(401).json({ message: 'Session ended' });
  req.user = user; next();
});

app.post('/api/register', wrap(async (req, res) => {
  const c = creds(req.body);
  if (!c) return res.status(400).json({ message: 'Valid email and 8-72 character password needed' });
  if (await User.findOne({ email: c.email })) return res.status(409).json({ message: 'Could not register' });
  await User.create({ email: c.email, password: await bcrypt.hash(c.password, 12) });
  res.json({ message: 'Registered. Now log in.' });
}));

app.post('/api/login', wrap(async (req, res) => {
  const c = creds(req.body);
  const user = c && await User.findOne({ email: c.email });
  if (!user || !await bcrypt.compare(c.password, user.password))
    return res.status(401).json({ message: 'Wrong email or password' });
  const token = jwt.sign({ id: user.id, v: user.tokenVersion }, JWT_SECRET, { expiresIn: '30m' });
  res.cookie('token', token, { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 1800000 });
  res.json({ message: 'Logged in' });
}));

app.post('/api/forgot', wrap(async (req, res) => {
  const email = String(req.body?.email || '').toLowerCase();
  const user = await User.findOne({ email });
  if (user) {
    const otp = String(crypto.randomInt(100000, 1000000));
    Object.assign(user, { otpHash: await bcrypt.hash(otp, 10), otpExpires: Date.now() + 600000, otpTries: 0 });
    await user.save();
    console.log(`Demo OTP for ${email}: ${otp}`);
  }
  res.json({ message: 'If the account exists, an OTP was generated' });
}));

app.post('/api/reset', wrap(async (req, res) => {
  const c = creds(req.body), otp = String(req.body?.otp || '');
  // Count the attempt atomically before checking the OTP
  const user = c && await User.findOneAndUpdate(
    { email: c.email, otpExpires: { $gt: new Date() }, otpTries: { $lt: 5 } },
    { $inc: { otpTries: 1 } });
  if (!user || !user.otpHash || !await bcrypt.compare(otp, user.otpHash))
    return res.status(400).json({ message: 'Invalid or expired OTP' });
  await User.updateOne({ _id: user._id }, {
    password: await bcrypt.hash(c.password, 12),
    $unset: { otpHash: 1, otpExpires: 1 }, $inc: { tokenVersion: 1 } });
  res.json({ message: 'Password changed. Log in again.' });
}));

app.get('/api/me', auth, (req, res) => res.json({ email: req.user.email, role: req.user.role }));
app.get('/api/admin/users', auth, wrap(async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ message: 'Admins only' });
  res.json(await User.find().select('email role -_id'));
}));
app.post('/api/logout', auth, wrap(async (req, res) => {
  await User.updateOne({ _id: req.user._id }, { $inc: { tokenVersion: 1 } });
  res.clearCookie('token').json({ message: 'Logged out' });
}));
app.use((err, req, res, next) => { console.error(err.message); res.status(err.status || 500).json({ message: 'Request failed' }); });

mongoose.connect(MONGO_URI).then(() => app.listen(PORT, () => console.log('http://localhost:' + PORT)));
