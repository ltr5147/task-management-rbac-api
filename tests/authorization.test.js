const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { createDatabase } = require('../database/setup');
const { seed } = require('../database/seed');
const { createApp } = require('../server');
const { issuer, audience } = require('../middleware/auth');
const database = createDatabase(':memory:');
const secret = 'test-secret-at-least-32-characters-long';
const app = createApp(database, secret, '24h');
const tokens = {};
const users = {};
const call = (method, url, role) => request(app)[method](url).set('Authorization', `Bearer ${tokens[role]}`);
before(async () => {
  await seed(database);
  await seed(database);
  assert.equal(await database.User.count(), 3);
  assert.equal(await database.Project.count(), 1);
  assert.equal(await database.Task.count(), 1);
  for (const [role, email] of [['employee', 'john@company.com'], ['manager', 'sarah@company.com'], ['admin', 'mike@company.com']]) {
    const response = await request(app).post('/api/login').send({ email, password: 'password123' }).expect(200);
    tokens[role] = response.body.token;
    users[role] = response.body.user;
    assert.equal(response.headers['set-cookie'], undefined);
    assert.equal(response.body.user.password, undefined);
    const decoded = jwt.verify(tokens[role], secret, { algorithms: ['HS256'], issuer, audience });
    assert.equal(decoded.role, role);
    assert.equal(typeof decoded.name, 'string');
    assert.equal(decoded.exp - decoded.iat, 86400);
  }
});
after(async () => { await database.sequelize.close(); });

test('missing, invalid, expired, forged, and wrong-algorithm JWTs return 401', async () => {
  await request(app).get('/api/projects').expect(401);
  await request(app).get('/api/projects').set('Authorization', tokens.employee).expect(401);
  const payload = { ...users.employee };
  for (const token of ['bad', jwt.sign(payload, secret, { expiresIn: -1, issuer, audience }), jwt.sign(payload, 'wrong-secret', { issuer, audience }), jwt.sign(payload, secret, { algorithm: 'HS384', issuer, audience })]) {
    await request(app).get('/api/projects').set('Authorization', `Bearer ${token}`).expect(401);
  }
  await request(app).post('/api/login').send({ email: 'john@company.com', password: 'wrong' }).expect(401);
});

test('registration hashes passwords and cannot grant privileged roles', async () => {
  await request(app).post('/api/register').send({ name: 'Hacker', email: 'hack@example.com', password: 'password123', role: 'admin' }).expect(403);
  await request(app).post('/api/register').send({}).expect(400);
  const result = await request(app).post('/api/register').send({ name: 'New Employee', email: 'new@example.com', password: 'password123' }).expect(201);
  assert.equal(result.body.user.role, 'employee');
  assert.equal(jwt.verify(result.body.token, secret).role, 'employee');
  const user = await database.User.findByPk(result.body.user.id);
  assert.notEqual(user.password, 'password123');
  assert.equal(await bcrypt.compare('password123', user.password), true);
  await request(app).post('/api/register').send({ name: 'Again', email: 'NEW@example.com', password: 'password123' }).expect(400);
});

test('all three roles have the required project, task, and admin permissions', async () => {
  const existing = await database.Project.findOne();
  const task = await database.Task.findOne();
  await call('get', '/api/projects', 'employee').expect(200);
  await call('get', `/api/projects/${existing.id}`, 'employee').expect(200);
  await call('put', `/api/tasks/${task.id}`, 'employee').send({ status: 'completed' }).expect(200);
  await call('put', `/api/tasks/${task.id}`, 'employee').send({ status: 'completed', assignedTo: users.admin.id }).expect(400);
  await call('post', '/api/projects', 'employee').send({ name: 'Forbidden' }).expect(403);
  await call('put', `/api/projects/${existing.id}`, 'employee').send({ name: 'Forbidden' }).expect(403);
  await call('post', `/api/projects/${existing.id}/tasks`, 'employee').send({}).expect(403);
  await call('delete', `/api/tasks/${task.id}`, 'employee').expect(403);
  await call('get', '/api/users', 'employee').expect(403);
  await call('get', '/api/users', 'manager').expect(403);
  const listed = await call('get', '/api/users', 'admin').expect(200);
  assert.equal(listed.body.some(user => 'password' in user), false);
  await call('post', '/api/projects', 'manager').send({ name: '' }).expect(400);
  const project = (await call('post', '/api/projects', 'manager').send({ name: 'Manager project' }).expect(201)).body;
  await call('get', `/api/projects/${project.id}`, 'employee').expect(403);
  await call('put', `/api/projects/${project.id}`, 'manager').send({ name: 'Updated' }).expect(200);
  await call('post', `/api/projects/${project.id}/tasks`, 'manager').send({ title: 'Invalid assignment', assignedTo: users.admin.id }).expect(400);
  const assigned = (await call('post', `/api/projects/${project.id}/tasks`, 'manager').send({ title: 'Employee work', assignedTo: users.employee.id }).expect(201)).body;
  await call('get', `/api/projects/${project.id}`, 'employee').expect(200);
  await call('get', `/api/projects/${project.id}/tasks`, 'employee').expect(200);
  await call('put', `/api/tasks/${assigned.id}`, 'manager').send({ title: 'Updated task', status: 'in_progress' }).expect(200);
  await call('get', '/api/tasks', 'manager').expect(200);
  await call('delete', `/api/projects/${project.id}`, 'manager').expect(403);
  await call('delete', `/api/tasks/${assigned.id}`, 'manager').expect(200);
  const cascade = (await call('post', `/api/projects/${project.id}/tasks`, 'admin').send({ title: 'Cascade test', assignedTo: users.employee.id }).expect(201)).body;
  await call('delete', `/api/projects/${project.id}`, 'admin').expect(200);
  assert.equal(await database.Task.findByPk(cascade.id), null);
  await call('delete', '/api/projects/999999', 'admin').expect(404);
  await call('get', '/api/me', 'admin').expect(200);
});

test('other employees cannot access tasks, manager boundaries hold, and role changes apply immediately', async () => {
  const employee = await database.User.findOne({ where: { email: 'new@example.com' } });
  const login = await request(app).post('/api/login').send({ email: employee.email, password: 'password123' }).expect(200);
  tokens.other = login.body.token;
  const task = await database.Task.findOne();
  assert.deepEqual((await call('get', '/api/projects', 'other').expect(200)).body, []);
  assert.deepEqual((await call('get', '/api/tasks', 'other').expect(200)).body, []);
  await call('put', `/api/tasks/${task.id}`, 'other').send({ status: 'completed' }).expect(403);
  await call('put', `/api/users/${employee.id}/role`, 'employee').send({ role: 'admin' }).expect(403);
  await call('put', `/api/users/${employee.id}/role`, 'admin').send({ role: 'invalid' }).expect(400);
  await call('put', `/api/users/${employee.id}/role`, 'admin').send({ role: 'manager' }).expect(200);
  // Token still says employee; database role is now manager.
  const project = (await call('post', '/api/projects', 'other').send({ name: 'Other team' }).expect(201)).body;
  await call('put', `/api/projects/${project.id}`, 'manager').send({ name: 'Unauthorized edit' }).expect(403);
  await call('post', `/api/projects/${project.id}/tasks`, 'manager').send({ title: 'Unauthorized', assignedTo: users.employee.id }).expect(403);
  await call('put', `/api/users/${employee.id}/role`, 'admin').send({ role: 'employee' }).expect(409);
  await call('delete', `/api/projects/${project.id}`, 'admin').expect(200);
  await call('put', `/api/users/${employee.id}/role`, 'admin').send({ role: 'employee' }).expect(200);
  await call('post', '/api/projects', 'other').send({ name: 'Denied again' }).expect(403);
  await database.User.destroy({ where: { id: employee.id } });
  await call('get', '/api/me', 'other').expect(401);
});

test('logout is stateless; invalid JSON and database roles are rejected', async () => {
  await request(app).post('/api/logout').expect(200);
  await call('get', '/api/projects', 'employee').expect(200);
  await request(app).post('/api/login').set('Content-Type', 'application/json').send('{bad').expect(400);
  await assert.rejects(database.User.create({ name: 'Bad role', email: 'bad@example.com', password: 'hash', role: 'owner' }));
});
