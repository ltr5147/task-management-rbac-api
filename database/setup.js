require('dotenv').config();
const path = require('node:path');
const { Sequelize, DataTypes } = require('sequelize');
function createDatabase(storage = path.resolve(__dirname, '..', process.env.DB_NAME || 'task_management.db')) {
  if (process.env.DB_TYPE && process.env.DB_TYPE !== 'sqlite') throw new Error('DB_TYPE must be sqlite.');
  const sequelize = new Sequelize({ dialect: 'sqlite', storage, logging: false });
  const User = sequelize.define('User', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    name: { type: DataTypes.STRING, allowNull: false },
    email: { type: DataTypes.STRING, allowNull: false, unique: true, validate: { isEmail: true } },
    password: { type: DataTypes.STRING, allowNull: false },
    role: { type: DataTypes.STRING, allowNull: false, defaultValue: 'employee', validate: { isIn: [['employee', 'manager', 'admin']] } }
  });
  const Project = sequelize.define('Project', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    name: { type: DataTypes.STRING, allowNull: false },
    description: { type: DataTypes.TEXT, allowNull: false, defaultValue: '' }
  });
  const Task = sequelize.define('Task', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    title: { type: DataTypes.STRING, allowNull: false },
    status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'pending', validate: { isIn: [['pending', 'in_progress', 'completed']] } }
  });
  User.hasMany(Project, { as: 'managedProjects', foreignKey: { name: 'managerId', allowNull: false }, onDelete: 'RESTRICT' });
  Project.belongsTo(User, { as: 'manager', foreignKey: 'managerId' });
  Project.hasMany(Task, { foreignKey: { name: 'projectId', allowNull: false }, onDelete: 'CASCADE' });
  Task.belongsTo(Project, { foreignKey: 'projectId' });
  User.hasMany(Task, { foreignKey: { name: 'assignedTo', allowNull: false }, onDelete: 'RESTRICT' });
  Task.belongsTo(User, { as: 'assignee', foreignKey: 'assignedTo' });
  return { sequelize, User, Project, Task };
}
if (require.main === module) {
  const { sequelize } = createDatabase();
  (async () => {
    try { await sequelize.authenticate(); await sequelize.sync(); console.log('Database ready. Existing records preserved.'); }
    catch (error) { console.error('Setup failed:', error.message); process.exitCode = 1; }
    finally { await sequelize.close(); }
  })();
}
module.exports = { createDatabase };
