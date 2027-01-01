// Reads passwords and secrets from .env, which is never committed.
require('dotenv').config({ quiet: true });
const crypto = require('crypto');

if (process.env.DB_PASSWORD === undefined) {
  console.error('DB_PASSWORD is missing. Copy .env.example to .env and fill it in.');
  process.exit(1);
}

module.exports = {
  db: {
    host: process.env.DB_HOST || 'localhost',
    port: Number(process.env.DB_PORT) || 3307,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || 'chaiconnect'
  },
  // Without SESSION_SECRET a new one is made at each start, which signs everyone out
  sessionSecret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex')
};
