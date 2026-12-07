const bcrypt = require('bcryptjs');
const { createDatabase } = require('./setup');
async function seed(database) {
  if (process.env.NODE_ENV === 'production') throw new Error('Demo seeding is disabled in production.');
  const { sequelize, User, Project, Task } = database;
  await sequelize.sync();
  await sequelize.transaction(async transaction => {
    const users = [];
    for (const [name, email, role] of [['John', 'john@company.com', 'employee'], ['Sarah', 'sarah@company.com', 'manager'], ['Mike', 'mike@company.com', 'admin']]) {
      const [user] = await User.findOrCreate({ where: { email }, defaults: { name, role, password: await bcrypt.hash('password123', 12) }, transaction });
      users.push(user);
    }
    const [john, sarah] = users;
    const [project, created] = await Project.findOrCreate({ where: { name: 'Customer portal', managerId: sarah.id }, defaults: { description: 'Build the new customer portal.' }, transaction });
    if (created) await Task.create({ title: 'Test the login screen', projectId: project.id, assignedTo: john.id }, { transaction });
  });
}
if (require.main === module) {
  const database = createDatabase();
  (async () => {
    try { await seed(database); console.log('Demo users and sample project ready. All demo passwords: password123'); }
    catch (error) { console.error('Seed failed:', error.message); process.exitCode = 1; }
    finally { await database.sequelize.close(); }
  })();
}
module.exports = { seed };
