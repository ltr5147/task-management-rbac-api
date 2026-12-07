# Task Management API - JWT and Roles

Logan Runyan - Application Development I: Backend

An Express, Sequelize, and SQLite API with JWT authentication and three user roles. This is a separate project from the session-based task management assignment. No starter URL was supplied, so this implementation follows the assignment independently.

## Start

Use Node.js 20 or newer.

```sh
npm install
npm run setup
npm run seed
npm start
```

The API runs at `http://localhost:3000`. The ZIP includes a private `.env` with a generated JWT secret. Git ignores `.env`, database files, and `node_modules`.

When cloning from GitHub, copy `.env.example` to `.env` and replace `JWT_SECRET` with the output of:

```sh
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Settings: `DB_NAME=task_management.db`, `DB_TYPE=sqlite`, `NODE_ENV=development`, `PORT=3000`, `JWT_SECRET`, and `JWT_EXPIRES_IN=24h`. No session secret or session middleware is used.

Setup creates this project's tables without deleting records. Seed creates the demonstration accounts and sample project; running it twice does not duplicate data. Use this project's new database, rather than copying the previous assignment's database into it.

## Demo accounts

All three development accounts use `password123`:

| Email | Role |
| --- | --- |
| john@company.com | employee |
| sarah@company.com | manager |
| mike@company.com | admin |

Passwords are stored as bcrypt hashes. Registration only creates employees; an administrator can promote accounts through the role endpoint. Users cannot register themselves as managers or admins.

## Permissions and endpoints

Every endpoint below requires a valid Bearer token, except registration, login, and logout.

| Method | Route | Permission |
| --- | --- | --- |
| POST | `/api/register` | Public, employee accounts only |
| POST | `/api/login` | Public, returns JWT and public user details |
| POST | `/api/logout` | Public, instructs client to delete token |
| GET | `/api/me` | All authenticated users |
| GET | `/api/projects` | Employees: assigned projects; managers/admins: all team projects |
| GET | `/api/projects/:id` | Employees: assigned project; managers/admins: any project |
| POST | `/api/projects` | Manager or admin |
| PUT | `/api/projects/:id` | Project's manager or admin |
| DELETE | `/api/projects/:id` | Admin only |
| GET | `/api/projects/:id/tasks` | Employees: own tasks in assigned project; managers/admins: all project tasks |
| POST | `/api/projects/:id/tasks` | Project's manager or admin; assign to employees |
| GET | `/api/tasks` | Employees: own tasks; managers/admins: all team tasks |
| PUT | `/api/tasks/:id` | Employee: own status only; project's manager/admin: edit and reassign |
| DELETE | `/api/tasks/:id` | Project's manager or admin |
| GET | `/api/users` | Admin only, no password hashes |
| PUT | `/api/users/:id/role` | Admin only |

Employees are assigned to a project through a task. After all their tasks in that project are removed or reassigned, they no longer have project access. Managers can view team progress across projects, but only edit projects/tasks they manage. Administrators can act on any project. Deleting a project cascades to its tasks.

Database relationships: User -> Project through `managerId`; Project -> Task through `projectId`; User -> Task through `assignedTo`. User roles are non-null strings, default to employee, and are validated against employee/manager/admin. Role changes are blocked while existing assignments would become inconsistent. The last admin cannot demote themselves.

## Postman walkthrough

1. Send `POST /api/login` with JSON:

```json
{"email":"sarah@company.com","password":"password123"}
```

Copy `token` from the response. In Postman's Authorization tab, choose **Bearer Token** and paste it, or set `Authorization: Bearer YOUR_TOKEN` manually. JWTs contain id, name, email, role, issued time, expiry, issuer, and audience. Never send the password as a token.

2. As Sarah, create a project with `POST /api/projects`:

```json
{"name":"Website refresh","description":"Update the company website."}
```

3. Use the returned project ID in `POST /api/projects/:id/tasks`:

```json
{"title":"Test the contact form","assignedTo":1,"status":"pending"}
```

The fresh seed gives John ID 1; use Mike's `/api/users` response to confirm IDs when working with an existing database.

4. Log in as John, use his token, and send `PUT /api/tasks/:id` with the returned task ID:

```json
{"status":"completed"}
```

Status values: `pending`, `in_progress`, `completed`. Employees cannot edit titles or reassign tasks. Managers/admins may send any combination of title, status, and assignedTo on task updates. Project updates require name and an optional description.

5. John creating a project must return 403. Sarah viewing `/api/users` or deleting a project must return 403. Mike can list users and delete the project. Missing/invalid/expired tokens return 401. Successful creates return 201; other successful operations return 200. Invalid data returns 400, missing records 404, and conflicting role changes 409. Errors use `{ "error": "Helpful message" }`.

Registration example:

```json
{"name":"Logan","email":"logan@example.com","password":"MyPassword123!","role":"employee"}
```

Admin role update example: `PUT /api/users/4/role` with `{"role":"manager"}`.

## JWT behavior and verification

Tokens are signed and verified with HS256, checked for expiration, issuer, and audience. Middleware refreshes account details from the database so deleted users and changed roles take effect immediately. Authentication is stateless: no login sessions, cookies, token blacklist, or server-side session store.

Logout returns success, and the client must discard its token. An already-issued token is still usable until expiry; the assignment's stateless logout does not revoke it.

```sh
npm test
```

Tests use a separate in-memory database. They check all three roles, hashing, safe registration, JWT signatures and expiry, denied operations, assignment boundaries, role updates, cascading deletion, repeated seeding, and logout behavior.

This is a coursework API. The seed passwords are public demonstration credentials, and demo seeding is disabled in production. Use HTTPS and appropriate deployment controls before using real account data.

Reference: [jsonwebtoken documentation](https://github.com/auth0/node-jsonwebtoken).
