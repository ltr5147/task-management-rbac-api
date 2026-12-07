const jwt = require('jsonwebtoken');
const issuer = 'task-management-rbac-api';
const audience = 'task-management-client';
const fail = (res, status, message) => res.status(status).json({ error: message });
function createAuthentication(User, secret) {
  return async function requireAuth(req, res, next) {
    const match = /^Bearer\s+(\S+)$/i.exec(req.get('Authorization') || '');
    if (!match) return fail(res, 401, 'Provide an Authorization header: Bearer <token>.');
    let decoded;
    try { decoded = jwt.verify(match[1], secret, { algorithms: ['HS256'], issuer, audience }); }
    catch { return fail(res, 401, 'Token is invalid or expired. Log in again.'); }
    if (!decoded || typeof decoded !== 'object' || !Number.isInteger(decoded.id)) return fail(res, 401, 'Invalid token payload.');
    // Refresh account information so deleted accounts and changed roles take effect immediately.
    const user = await User.findByPk(decoded.id, { attributes: ['id', 'name', 'email', 'role'] });
    if (!user) return fail(res, 401, 'Account no longer exists.');
    req.user = { ...decoded, ...user.toJSON() };
    next();
  };
}
function allowRoles(...roles) {
  return (req, res, next) => {
    if (!req.user) return fail(res, 401, 'Authentication required.');
    if (!roles.includes(req.user.role)) return fail(res, 403, 'Your role does not allow this action.');
    next();
  };
}
const requireManager = allowRoles('manager', 'admin');
const requireAdmin = allowRoles('admin');
module.exports = { createAuthentication, requireManager, requireAdmin, issuer, audience };
