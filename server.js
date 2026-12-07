require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createDatabase } = require('./database/setup');
const { createAuthentication, requireManager, requireAdmin, issuer, audience } = require('./middleware/auth');
function createApp(database, secret = process.env.JWT_SECRET, expiresIn = process.env.JWT_EXPIRES_IN || '24h') {
  if (!secret || secret.length < 32 || secret.startsWith('replace-')) throw new Error('Set a random JWT_SECRET of at least 32 characters in .env.');
  // Validate expiry configuration before accepting registrations or logins.
  jwt.sign({ configCheck: true }, secret, { algorithm: 'HS256', expiresIn });
  const { User, Project, Task } = database;
  const app = express();
  const requireAuth = createAuthentication(User, secret);
  const fail = (res, status, message) => res.status(status).json({ error: message });
  const publicUser = user => ({ id: user.id, name: user.name, email: user.email, role: user.role });
  const tokenFor = user => jwt.sign(publicUser(user), secret, { algorithm: 'HS256', expiresIn, issuer, audience });
  const text = value => typeof value === 'string' && value.trim().length > 0 && value.trim().length <= 200;
  const validEmail = value => typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
  const validId = value => /^[1-9]\d*$/.test(String(value)) && Number.isSafeInteger(Number(value));
  const statuses = ['pending', 'in_progress', 'completed'];
  const body = (req, res, next) => {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) return fail(res, 400, 'Provide a JSON object.');
    next();
  };
  app.disable('x-powered-by');
  app.use(express.json({ limit: '20kb' }));
  app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  app.post('/api/register', body, async (req, res) => {
    const { name, email, password, role = 'employee' } = req.body;
    if (role !== 'employee') return fail(res, 403, 'Public registration can only create employee accounts.');
    if (!text(name) || !validEmail(email) || typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password) > 72) return fail(res, 400, 'Provide a name, valid email, and password of at least 8 characters and at most 72 UTF-8 bytes.');
    const normalizedEmail = email.toLowerCase();
    if (await User.findOne({ where: { email: normalizedEmail } })) return fail(res, 400, 'Email is already registered.');
    const user = await User.create({ name: name.trim(), email: normalizedEmail, password: await bcrypt.hash(password, 12), role });
    res.status(201).json({ message: 'Registration successful.', token: tokenFor(user), user: publicUser(user) });
  });
  app.post('/api/login', body, async (req, res) => {
    if (!validEmail(req.body.email) || typeof req.body.password !== 'string' || Buffer.byteLength(req.body.password) > 72) return fail(res, 401, 'Incorrect email or password.');
    const user = await User.findOne({ where: { email: req.body.email.toLowerCase() } });
    if (!user || !await bcrypt.compare(req.body.password, user.password)) return fail(res, 401, 'Incorrect email or password.');
    res.json({ message: 'Login successful.', token: tokenFor(user), user: publicUser(user) });
  });
  app.post('/api/logout', (req, res) => res.json({ message: 'Logged out. Delete the token from your client. It remains valid until expiration.' }));
  app.use('/api', requireAuth);
  app.get('/api/me', (req, res) => res.json({ user: publicUser(req.user) }));
  app.get('/api/users', requireAdmin, async (req, res) => res.json(await User.findAll({ attributes: ['id', 'name', 'email', 'role'], order: [['id', 'ASC']] })));
  app.put('/api/users/:id/role', requireAdmin, body, async (req, res) => {
    if (!['employee', 'manager', 'admin'].includes(req.body.role)) return fail(res, 400, 'Role must be employee, manager, or admin.');
    const user = validId(req.params.id) ? await User.findByPk(req.params.id) : null;
    if (!user) return fail(res, 404, 'User not found.');
    // Keep existing assignments consistent with the role permissions.
    if (user.role !== req.body.role && (await Project.count({ where: { managerId: user.id } }) || await Task.count({ where: { assignedTo: user.id } }))) return fail(res, 409, 'Remove or reassign existing projects/tasks before changing this role.');
    if (user.role === 'admin' && req.body.role !== 'admin' && await User.count({ where: { role: 'admin' } }) === 1) return fail(res, 409, 'Keep at least one administrator.');
    await user.update({ role: req.body.role });
    res.json(publicUser(user));
  });
  async function getProject(id) { return validId(id) ? Project.findByPk(id) : null; }
  async function canViewProject(project, user) {
    return user.role !== 'employee' || await Task.count({ where: { projectId: project.id, assignedTo: user.id } }) > 0;
  }
  function canManage(project, user) { return user.role === 'admin' || project.managerId === user.id; }
  app.get('/api/projects', async (req, res) => {
    const options = { order: [['id', 'ASC']] };
    if (req.user.role === 'employee') options.include = [{ model: Task, attributes: [], where: { assignedTo: req.user.id }, required: true }];
    res.json(await Project.findAll(options));
  });
  app.get('/api/projects/:id', async (req, res) => {
    const project = await getProject(req.params.id);
    if (!project) return fail(res, 404, 'Project not found.');
    if (!await canViewProject(project, req.user)) return fail(res, 403, 'You are not assigned to this project.');
    res.json(project);
  });
  app.post('/api/projects', requireManager, body, async (req, res) => {
    if (!text(req.body.name) || (req.body.description !== undefined && typeof req.body.description !== 'string')) return fail(res, 400, 'Provide a name and optional description string.');
    // Managers cannot create projects in someone else's name.
    res.status(201).json(await Project.create({ name: req.body.name.trim(), description: req.body.description ?? '', managerId: req.user.id }));
  });
  app.put('/api/projects/:id', requireManager, body, async (req, res) => {
    const project = await getProject(req.params.id);
    if (!project) return fail(res, 404, 'Project not found.');
    if (!canManage(project, req.user)) return fail(res, 403, 'Only this project manager or an admin may edit it.');
    if (!text(req.body.name) || (req.body.description !== undefined && typeof req.body.description !== 'string')) return fail(res, 400, 'Provide a name and optional description string.');
    res.json(await project.update({ name: req.body.name.trim(), description: req.body.description ?? '' }));
  });
  app.delete('/api/projects/:id', requireAdmin, async (req, res) => {
    const project = await getProject(req.params.id);
    if (!project) return fail(res, 404, 'Project not found.');
    await project.destroy(); res.json({ message: 'Project and its tasks deleted.' });
  });
  app.get('/api/projects/:id/tasks', async (req, res) => {
    const project = await getProject(req.params.id);
    if (!project) return fail(res, 404, 'Project not found.');
    if (!await canViewProject(project, req.user)) return fail(res, 403, 'You are not assigned to this project.');
    const where = { projectId: project.id };
    if (req.user.role === 'employee') where.assignedTo = req.user.id;
    res.json(await Task.findAll({ where, order: [['id', 'ASC']] }));
  });
  app.post('/api/projects/:id/tasks', requireManager, body, async (req, res) => {
    const project = await getProject(req.params.id);
    if (!project) return fail(res, 404, 'Project not found.');
    if (!canManage(project, req.user)) return fail(res, 403, 'Only this project manager or an admin may assign tasks.');
    if (!text(req.body.title) || !validId(req.body.assignedTo)) return fail(res, 400, 'Provide a title and a positive employee ID in assignedTo.');
    const employee = await User.findByPk(req.body.assignedTo);
    if (!employee || employee.role !== 'employee') return fail(res, 400, 'assignedTo must identify an existing employee.');
    if (req.body.status !== undefined && !statuses.includes(req.body.status)) return fail(res, 400, 'Invalid task status.');
    res.status(201).json(await Task.create({ title: req.body.title.trim(), assignedTo: employee.id, projectId: project.id, status: req.body.status ?? 'pending' }));
  });
  app.get('/api/tasks', async (req, res) => res.json(await Task.findAll({ where: req.user.role === 'employee' ? { assignedTo: req.user.id } : {}, order: [['id', 'ASC']] })));
  app.put('/api/tasks/:id', body, async (req, res) => {
    const task = validId(req.params.id) ? await Task.findByPk(req.params.id, { include: Project }) : null;
    if (!task) return fail(res, 404, 'Task not found.');
    if (req.user.role === 'employee') {
      if (task.assignedTo !== req.user.id) return fail(res, 403, 'You may only update your own task status.');
      if (Object.keys(req.body).length !== 1 || !statuses.includes(req.body.status)) return fail(res, 400, 'Employees may send only status: pending, in_progress, or completed.');
      await task.update({ status: req.body.status });
    } else {
      if (!canManage(task.Project, req.user)) return fail(res, 403, 'Only this project manager or an admin may edit this task.');
      if (!Object.keys(req.body).length || Object.keys(req.body).some(key => !['title', 'status', 'assignedTo'].includes(key))) return fail(res, 400, 'Send title, status, and/or assignedTo.');
      if (req.body.title !== undefined && !text(req.body.title)) return fail(res, 400, 'Invalid title.');
      if (req.body.status !== undefined && !statuses.includes(req.body.status)) return fail(res, 400, 'Invalid status.');
      if (req.body.assignedTo !== undefined) {
        const employee = validId(req.body.assignedTo) ? await User.findByPk(req.body.assignedTo) : null;
        if (!employee || employee.role !== 'employee') return fail(res, 400, 'assignedTo must identify an existing employee.');
      }
      const values = {};
      for (const key of ['title', 'status', 'assignedTo']) if (req.body[key] !== undefined) values[key] = key === 'title' ? req.body[key].trim() : req.body[key];
      await task.update(values);
    }
    res.json({ id: task.id, title: task.title, status: task.status, projectId: task.projectId, assignedTo: task.assignedTo });
  });
  app.delete('/api/tasks/:id', requireManager, async (req, res) => {
    const task = validId(req.params.id) ? await Task.findByPk(req.params.id, { include: Project }) : null;
    if (!task) return fail(res, 404, 'Task not found.');
    if (!canManage(task.Project, req.user)) return fail(res, 403, 'Only this project manager or an admin may delete this task.');
    await task.destroy(); res.json({ message: 'Task deleted.' });
  });
  app.use((req, res) => fail(res, 404, 'Endpoint not found.'));
  app.use((error, req, res, next) => {
    if (error.type === 'entity.parse.failed') return fail(res, 400, 'Provide valid JSON.');
    if (error.type === 'entity.too.large') return fail(res, 413, 'Request body is too large.');
    if (error.name === 'SequelizeUniqueConstraintError') return fail(res, 400, 'Email is already registered.');
    if (['SequelizeValidationError', 'SequelizeForeignKeyConstraintError'].includes(error.name)) return fail(res, 400, 'Invalid data or related record.');
    console.error('Request failed:', error.message);
    fail(res, 500, 'Something went wrong. Please try again.');
  });
  return app;
}
if (require.main === module) {
  const database = createDatabase();
  (async () => {
    try {
      const app = createApp(database);
      await database.sequelize.authenticate(); await database.sequelize.sync();
      const server = app.listen(process.env.PORT || 3000, () => console.log(`API listening on port ${process.env.PORT || 3000}`));
      for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(async () => { await database.sequelize.close(); process.exit(0); }));
    } catch (error) { console.error('Startup failed:', error.message); await database.sequelize.close(); process.exitCode = 1; }
  })();
}
module.exports = { createApp };
