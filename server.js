require('dotenv').config();
const express = require('express');
const http = require('http');
const socketIO = require('socket.io');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');
const nodemailer = require('nodemailer');
const multer = require('multer');
const { Client, GatewayIntentBits } = require('discord.js');

const app = express();
const server = http.createServer(app);
const io = socketIO(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json());
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));

const storage = multer.diskStorage({
  destination: 'uploads/',
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname)
});
const upload = multer({ storage });

// ===== MODELOS =====
const userSchema = new mongoose.Schema({
  institutionalId: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  firstName: String, lastName: String,
  role: { type: String, enum: ['student', 'teacher', 'admin'], required: true },
  avatar: String, discordId: String,
  enrolledCourses: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Course' }],
  createdAt: { type: Date, default: Date.now }
});

const courseSchema = new mongoose.Schema({
  name: String, code: { type: String, required: true, unique: true },
  description: String, objectives: [String], totalHours: Number,
  schedule: String, semester: String,
  teacher: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  students: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  materials: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Material' }],
  isActive: { type: Boolean, default: true }
});

const materialSchema = new mongoose.Schema({
  title: String,
  type: { type: String, enum: ['editorial', 'archivo_sonoro', 'libre_acceso', 'apunte'] },
  description: String, url: String, filePath: String,
  course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
  uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  uploadDate: { type: Date, default: Date.now },
  tags: [String], downloads: { type: Number, default: 0 }
});

const assignmentSchema = new mongoose.Schema({
  title: String, description: String,
  course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
  teacher: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  dueDate: Date, maxScore: Number, allowedFormats: [String],
  submissions: [{
    student: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    filePath: String, submittedAt: Date,
    score: Number, feedback: String,
    status: { type: String, enum: ['pending', 'graded', 'late'], default: 'pending' }
  }],
  createdAt: { type: Date, default: Date.now }
});

const projectSchema = new mongoose.Schema({
  title: String, description: String,
  rubric: { criteria: [{ name: String, description: String, maxPoints: Number, weight: Number }] },
  course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
  submissionStart: Date, submissionEnd: Date, maxScore: Number,
  submissions: [{
    student: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    filePath: String, submittedAt: Date, score: Number,
    evaluation: [{ criteriaName: String, points: Number, comment: String }],
    overallFeedback: String
  }]
});

const forumSchema = new mongoose.Schema({
  course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
  threads: [{
    title: String, content: String,
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    createdAt: { type: Date, default: Date.now },
    tags: [String], isPinned: { type: Boolean, default: false },
    replies: [{
      content: String, author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
      createdAt: { type: Date, default: Date.now },
      likes: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }]
    }]
  }]
});

const calendarEventSchema = new mongoose.Schema({
  title: String, description: String,
  type: { type: String, enum: ['class', 'exam', 'deadline', 'session', 'meeting'] },
  course: { type: mongoose.Schema.Types.ObjectId, ref: 'Course' },
  startDate: Date, endDate: Date, isRecurring: Boolean,
  recurrencePattern: String, discordChannelId: String,
  notifyBefore: Number, createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});

const User = mongoose.model('User', userSchema);
const Course = mongoose.model('Course', courseSchema);
const Material = mongoose.model('Material', materialSchema);
const Assignment = mongoose.model('Assignment', assignmentSchema);
const Project = mongoose.model('Project', projectSchema);
const Forum = mongoose.model('Forum', forumSchema);
const CalendarEvent = mongoose.model('CalendarEvent', calendarEventSchema);

// ===== MIDDLEWARE =====
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Acceso denegado' });
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token inválido' });
    req.user = user; next();
  });
};

const isTeacher = (req, res, next) => {
  if (req.user.role !== 'teacher' && req.user.role !== 'admin')
    return res.status(403).json({ error: 'Acceso solo para docentes' });
  next();
};

// ===== AUTENTICACIÓN =====
app.post('/api/auth/register', async (req, res) => {
  try {
    const { institutionalId, email, password, firstName, lastName, role } = req.body;
    const existing = await User.findOne({ $or: [{ institutionalId }, { email }] });
    if (existing) return res.status(400).json({ error: 'El usuario ya existe' });
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const user = new User({ institutionalId, email, password: hashedPassword, firstName, lastName, role: role || 'student' });
    await user.save();
    res.status(201).json({ message: 'Usuario creado', id: user._id });
  } catch (error) {
    res.status(500).json({ error: 'Error al registrar' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { institutionalId, password } = req.body;
    const user = await User.findOne({ $or: [{ institutionalId }, { email: institutionalId }] });
    if (!user) return res.status(401).json({ error: 'Credenciales inválidas' });
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(401).json({ error: 'Credenciales inválidas' });
    const token = jwt.sign(
      { id: user._id, institutionalId: user.institutionalId, email: user.email, role: user.role },
      process.env.JWT_SECRET, { expiresIn: '12h' }
    );
    res.json({ token, user: { id: user._id, institutionalId: user.institutionalId, firstName: user.firstName, lastName: user.lastName, email: user.email, role: user.role, avatar: user.avatar } });
  } catch (error) { res.status(500).json({ error: 'Error al iniciar sesión' }); }
});

// ===== CURSOS =====
app.get('/api/courses', authenticateToken, async (req, res) => {
  const courses = await Course.find({ $or: [{ teacher: req.user.id }, { students: req.user.id }] }).populate('teacher', 'firstName lastName email');
  res.json(courses);
});

app.get('/api/courses/:id', authenticateToken, async (req, res) => {
  const course = await Course.findById(req.params.id).populate('teacher', 'firstName lastName').populate('students', 'firstName lastName').populate('materials');
  res.json(course);
});

app.post('/api/courses', authenticateToken, isTeacher, async (req, res) => {
  const { name, code, description, objectives, totalHours, schedule, semester } = req.body;
  const course = new Course({ name, code, description, objectives, totalHours, schedule, semester, teacher: req.user.id });
  await course.save();
  res.status(201).json(course);
});

// ===== CALIFICACIONES =====
app.get('/api/grades', authenticateToken, async (req, res) => {
  if (req.user.role === 'teacher') {
    const courses = await Course.find({ teacher: req.user.id });
    const assignments = await Assignment.find({ course: { $in: courses.map(c => c._id) } }).populate('submissions.student', 'firstName lastName').populate('course', 'name code');
    res.json({ courses, assignments });
  } else {
    const assignments = await Assignment.find({ 'submissions.student': req.user.id }).populate('course', 'name code');
    res.json(assignments.map(a => ({ course: a.course, assignment: a.title, score: a.submissions.find(s => s.student.toString() === req.user.id)?.score, maxScore: a.maxScore })));
  }
});

// ===== MATERIALES =====
app.get('/api/materials', authenticateToken, async (req, res) => {
  const query = {};
  if (req.query.course) query.course = req.query.course;
  if (req.query.type) query.type = req.query.type;
  const materials = await Material.find(query).populate('uploadedBy', 'firstName lastName').populate('course', 'name code').sort({ uploadDate: -1 });
  res.json(materials);
});

app.post('/api/materials', authenticateToken, isTeacher, upload.single('file'), async (req, res) => {
  const { title, type, description, course, tags } = req.body;
  const material = new Material({ title, type, description, course, uploadedBy: req.user.id, tags: tags?.split(','), filePath: req.file?.path, url: req.body.url });
  await material.save();
  io.to(`course-${course}`).emit('new-material', { title, course, type });
  res.status(201).json(material);
});

// ===== TAREAS =====
app.get('/api/assignments', authenticateToken, async (req, res) => {
  const query = {};
  if (req.query.course) query.course = req.query.course;
  const assignments = await Assignment.find(query).populate('course', 'name code').populate('teacher', 'firstName lastName');
  res.json(assignments);
});

app.post('/api/assignments', authenticateToken, isTeacher, async (req, res) => {
  const assignment = new Assignment({ ...req.body, teacher: req.user.id });
  await assignment.save();
  io.to(`course-${req.body.course}`).emit('new-assignment', assignment);
  res.status(201).json(assignment);
});

app.post('/api/assignments/:id/submit', authenticateToken, upload.single('file'), async (req, res) => {
  const assignment = await Assignment.findById(req.params.id);
  const isLate = new Date() > new Date(assignment.dueDate);
  assignment.submissions.push({ student: req.user.id, filePath: req.file?.path, submittedAt: new Date(), status: isLate ? 'late' : 'pending' });
  await assignment.save();
  res.json({ message: 'Tarea entregada' });
});

// ===== FOROS =====
app.get('/api/forums/:courseId', authenticateToken, async (req, res) => {
  let forum = await Forum.findOne({ course: req.params.courseId }).populate('threads.author', 'firstName lastName').populate('threads.replies.author', 'firstName lastName');
  if (!forum) { forum = new Forum({ course: req.params.courseId, threads: [] }); await forum.save(); }
  res.json(forum);
});

app.post('/api/forums/:courseId/threads', authenticateToken, async (req, res) => {
  const forum = await Forum.findOne({ course: req.params.courseId });
  forum.threads.push({ title: req.body.title, content: req.body.content, author: req.user.id, tags: req.body.tags });
  await forum.save();
  io.to(`course-${req.params.courseId}`).emit('new-thread', { title: req.body.title, courseId: req.params.courseId });
  res.status(201).json(forum);
});

// ===== CALENDARIO =====
app.get('/api/calendar', authenticateToken, async (req, res) => {
  const query = {};
  if (req.query.start && req.query.end) query.startDate = { $gte: new Date(req.query.start), $lte: new Date(req.query.end) };
  const events = await CalendarEvent.find(query).populate('course', 'name code').populate('createdBy', 'firstName lastName');
  res.json(events);
});

app.post('/api/calendar', authenticateToken, isTeacher, async (req, res) => {
  const event = new CalendarEvent({ ...req.body, createdBy: req.user.id });
  await event.save();
  if (event.notifyBefore) {
    setTimeout(() => { io.to(`course-${event.course}`).emit('calendar-notification', { title: event.title, startDate: event.startDate }); }, event.notifyBefore * 60000);
  }
  res.status(201).json(event);
});

// ===== SOCKET.IO =====
io.on('connection', (socket) => {
  console.log('Usuario conectado:', socket.id);
  socket.on('join-course', (courseId) => socket.join(`course-${courseId}`));
  socket.on('leave-course', (courseId) => socket.leave(`course-${courseId}`));
  socket.on('disconnect', () => console.log('Usuario desconectado:', socket.id));
});

// ===== HEALTH =====
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date(), mongodb: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected' });
});

// ===== INICIO =====
const PORT = process.env.PORT || 3000;
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/uniconnect')
  .then(() => server.listen(PORT, () => console.log(`UniConnect corriendo en http://localhost:${PORT}`)))
  .catch(err => console.error('Error de conexion:', err));
